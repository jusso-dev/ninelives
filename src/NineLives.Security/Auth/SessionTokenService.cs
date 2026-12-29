using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Logging;

namespace NineLives.Security.Auth;

/// <summary>
/// AES-256-GCM authenticated session and detonation chamber token service.
/// Uses Native AOT source-generated JSON serialization via <see cref="NineLivesJsonContext"/>.
/// </summary>
public sealed class SessionTokenService : ISessionTokenService, IDisposable
{
    private const int KeySizeBytes = 32; // 256-bit AES key
    private const int NonceSizeBytes = 12; // 96-bit GCM nonce
    private const int TagSizeBytes = 16; // 128-bit GCM authentication tag

    private static readonly byte[] SessionAad = "ninelives-session-v1"u8.ToArray();
    private static readonly byte[] ChamberAad = "ninelives-chamber-v1"u8.ToArray();

    private readonly byte[] _masterKey;
    private readonly ILogger<SessionTokenService> _logger;
    private readonly TimeProvider _timeProvider;
    private bool _disposed;

    public SessionTokenService(
        IOptions<NineLivesSecurityOptions> options,
        ILogger<SessionTokenService> logger,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;

        var configuredKey = options.Value.SessionEncryptionKeyBase64;
        if (string.IsNullOrWhiteSpace(configuredKey))
        {
            _masterKey = RandomNumberGenerator.GetBytes(KeySizeBytes);
            SecurityLogMessages.EphemeralSessionKeyGenerated(_logger);
        }
        else
        {
            byte[] decoded;
            try
            {
                decoded = Convert.FromBase64String(configuredKey.Trim());
            }
            catch (FormatException ex)
            {
                throw new InvalidOperationException(
                    "Security:SessionEncryptionKeyBase64 must be a valid Base64-encoded 32-byte (256-bit) key.",
                    ex);
            }

            if (decoded.Length != KeySizeBytes)
            {
                CryptographicOperations.ZeroMemory(decoded);
                throw new InvalidOperationException(
                    $"Security:SessionEncryptionKeyBase64 must decode to exactly {KeySizeBytes} bytes (256 bits), got {decoded.Length} bytes.");
            }

            _masterKey = decoded;
        }
    }

    public string IssueSessionToken(AuthenticatedPrincipal principal)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(principal);

        var plaintext = JsonSerializer.SerializeToUtf8Bytes(
            principal,
            NineLivesJsonContext.Default.AuthenticatedPrincipal);

        try
        {
            return EncryptAndEncode(plaintext, SessionAad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public AuthenticatedPrincipal? ValidateSessionToken(string token)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        if (!TryDecodeAndDecrypt(token.Trim(), SessionAad, out var plaintext))
        {
            return null;
        }

        try
        {
            var principal = JsonSerializer.Deserialize(
                plaintext,
                NineLivesJsonContext.Default.AuthenticatedPrincipal);

            if (principal is null || principal.ExpiresAtUtc <= _timeProvider.GetUtcNow())
            {
                return null;
            }

            return principal;
        }
        catch (JsonException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public string IssueChamberAccessToken(string chamberId, string subject, DateTimeOffset expiresAtUtc)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(chamberId);
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);

        var claims = new Dictionary<string, string>(4, StringComparer.Ordinal)
        {
            ["cid"] = chamberId,
            ["sub"] = subject,
            ["iat"] = _timeProvider.GetUtcNow().ToString("O", CultureInfo.InvariantCulture),
            ["exp"] = expiresAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)
        };

        var plaintext = JsonSerializer.SerializeToUtf8Bytes(
            claims,
            NineLivesJsonContext.Default.DictionaryStringString);

        try
        {
            return EncryptAndEncode(plaintext, ChamberAad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public bool ValidateChamberAccessToken(string token, string expectedChamberId, out string? subject) =>
        ValidateChamberAccessToken(token, expectedChamberId, out subject, out _);

    public bool ValidateChamberAccessToken(string token, string expectedChamberId, out string? subject, out DateTimeOffset? issuedAtUtc)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        subject = null;
        issuedAtUtc = null;

        if (string.IsNullOrWhiteSpace(token) || string.IsNullOrWhiteSpace(expectedChamberId))
        {
            return false;
        }

        if (!TryDecodeAndDecrypt(token.Trim(), ChamberAad, out var plaintext))
        {
            SecurityLogMessages.ChamberTokenValidationFailed(_logger, Redactor.Sanitize(expectedChamberId), "Decryption failed.");
            return false;
        }

        try
        {
            var claims = JsonSerializer.Deserialize(
                plaintext,
                NineLivesJsonContext.Default.DictionaryStringString);

            if (claims is null ||
                !claims.TryGetValue("cid", out var chamberId) ||
                !claims.TryGetValue("sub", out var tokenSubject) ||
                !claims.TryGetValue("exp", out var expText) ||
                string.IsNullOrWhiteSpace(tokenSubject))
            {
                SecurityLogMessages.ChamberTokenValidationFailed(_logger, Redactor.Sanitize(expectedChamberId), "Missing required token claims.");
                return false;
            }

            if (!ConstantTimeEqualsUtf8(chamberId, expectedChamberId))
            {
                SecurityLogMessages.ChamberTokenValidationFailed(_logger, Redactor.Sanitize(expectedChamberId), "Chamber ID mismatch.");
                return false;
            }

            if (!DateTimeOffset.TryParse(
                    expText,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind,
                    out var expiresAtUtc) ||
                expiresAtUtc <= _timeProvider.GetUtcNow())
            {
                SecurityLogMessages.ChamberTokenValidationFailed(_logger, Redactor.Sanitize(expectedChamberId), "Token expired.");
                return false;
            }

            if (claims.TryGetValue("iat", out var iatText) &&
                DateTimeOffset.TryParse(iatText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedIat))
            {
                issuedAtUtc = parsedIat;
            }

            subject = tokenSubject;
            return true;
        }
        catch (JsonException)
        {
            SecurityLogMessages.ChamberTokenValidationFailed(_logger, Redactor.Sanitize(expectedChamberId), "Malformed token payload.");
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private string EncryptAndEncode(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        var packed = new byte[NonceSizeBytes + TagSizeBytes + plaintext.Length];
        var nonce = packed.AsSpan(0, NonceSizeBytes);
        var tag = packed.AsSpan(NonceSizeBytes, TagSizeBytes);
        var ciphertext = packed.AsSpan(NonceSizeBytes + TagSizeBytes);

        RandomNumberGenerator.Fill(nonce);

        using var aesGcm = new AesGcm(_masterKey, TagSizeBytes);
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);

        return Base64Url.EncodeToString(packed);
    }

    private bool TryDecodeAndDecrypt(string base64UrlToken, ReadOnlySpan<byte> aad, out byte[] plaintext)
    {
        plaintext = [];

        byte[] packed;
        try
        {
            packed = Base64Url.DecodeFromChars(base64UrlToken);
        }
        catch (FormatException)
        {
            return false;
        }

        if (packed.Length <= NonceSizeBytes + TagSizeBytes)
        {
            return false;
        }

        var nonce = packed.AsSpan(0, NonceSizeBytes);
        var tag = packed.AsSpan(NonceSizeBytes, TagSizeBytes);
        var ciphertext = packed.AsSpan(NonceSizeBytes + TagSizeBytes);
        var buffer = new byte[ciphertext.Length];

        try
        {
            using var aesGcm = new AesGcm(_masterKey, TagSizeBytes);
            aesGcm.Decrypt(nonce, ciphertext, tag, buffer, aad);
            plaintext = buffer;
            return true;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(buffer);
            return false;
        }
    }

    private static bool ConstantTimeEqualsUtf8(string left, string right)
    {
        var leftBytes = Encoding.UTF8.GetBytes(left);
        var rightBytes = Encoding.UTF8.GetBytes(right);
        return leftBytes.Length == rightBytes.Length &&
               CryptographicOperations.FixedTimeEquals(leftBytes, rightBytes);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_masterKey);
        _disposed = true;
    }
}
