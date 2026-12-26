using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Security.Logging;

namespace NineLives.Security.Auth;

/// <summary>
/// Validates and computes HMAC-SHA256 webhook signatures for Microsoft Sentinel Logic App / Playbook ingestion.
/// Supports replay protection via X-NineLives-Timestamp (±5 minute window) and constant-time digest comparison.
/// </summary>
public sealed class SentinelHmacValidator : ISentinelHmacValidator
{
    private const string SignaturePrefix = "sha256=";
    private static readonly TimeSpan MaxTimestampSkew = TimeSpan.FromMinutes(5);
    private const int MaxReplayCacheEntries = 2048;

    private readonly IOptions<SentinelOptions> _options;
    private readonly ILogger<SentinelHmacValidator> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenSignatures = new(StringComparer.Ordinal);

    public SentinelHmacValidator(
        IOptions<SentinelOptions> options,
        ILogger<SentinelHmacValidator> logger,
        TimeProvider? timeProvider = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public string ComputeSignature(ReadOnlySpan<byte> requestBody, string? timestampHeader = null)
    {
        var secret = _options.Value.WebhookHmacSecret;
        if (string.IsNullOrWhiteSpace(secret))
        {
            throw new InvalidOperationException("Sentinel:WebhookHmacSecret is not configured.");
        }

        Span<byte> mac = stackalloc byte[32];
        ComputeMacBytes(secret, requestBody, timestampHeader, mac);
        return SignaturePrefix + Convert.ToHexStringLower(mac);
    }

    public bool ValidateSignature(ReadOnlySpan<byte> requestBody, string? signatureHeader, string? timestampHeader = null) =>
        FindProblem(requestBody, signatureHeader, timestampHeader) is null;

    public string? FindProblem(ReadOnlySpan<byte> requestBody, string? signatureHeader, string? timestampHeader = null)
    {
        var problem = Check(requestBody, signatureHeader, timestampHeader);
        if (problem is not null)
        {
            SecurityLogMessages.SentinelHmacFailed(_logger, problem);
        }

        return problem;
    }

    private string? Check(ReadOnlySpan<byte> requestBody, string? signatureHeader, string? timestampHeader)
    {
        var secret = _options.Value.WebhookHmacSecret;
        if (string.IsNullOrWhiteSpace(secret))
        {
            return "WebhookHmacSecret is not configured.";
        }

        if (string.IsNullOrWhiteSpace(signatureHeader))
        {
            return "Missing signature header.";
        }

        var trimmedSignature = signatureHeader.Trim();
        if (!trimmedSignature.StartsWith(SignaturePrefix, StringComparison.OrdinalIgnoreCase))
        {
            return "Signature header does not begin with 'sha256='.";
        }

        // Validate the Unix epoch or ISO-8601 timestamp header (±5 minutes skew)
        var signedAt = default(DateTimeOffset);
        if (!string.IsNullOrWhiteSpace(timestampHeader))
        {
            if (!TryParseTimestamp(timestampHeader.Trim(), out signedAt))
            {
                return "Invalid X-NineLives-Timestamp header format.";
            }

            if ((_timeProvider.GetUtcNow() - signedAt).Duration() > MaxTimestampSkew)
            {
                return "The time of the signature is more than five minutes away from the time of this server. Check both clocks.";
            }
        }
        else if (_options.Value.RequireWebhookTimestamp)
        {
            return "Missing X-NineLives-Timestamp header.";
        }

        var hexPart = trimmedSignature.AsSpan(SignaturePrefix.Length);
        if (hexPart.Length != 64)
        {
            return "Signature hex length is invalid.";
        }

        byte[] providedMac;
        try
        {
            providedMac = Convert.FromHexString(hexPart);
        }
        catch (FormatException)
        {
            return "Signature hex payload is malformed.";
        }

        Span<byte> expectedMac = stackalloc byte[32];
        ComputeMacBytes(secret, requestBody, timestampHeader, expectedMac);

        var isValid = CryptographicOperations.FixedTimeEquals(expectedMac, providedMac);
        if (!isValid)
        {
            return "The signature does not belong to this body and time. The secret differs, or something has changed the body on its way.";
        }

        // Single-use replay protection for timestamped webhooks within the ±5 minute skew window
        if (!string.IsNullOrWhiteSpace(timestampHeader))
        {
            var now = _timeProvider.GetUtcNow();
            if (_seenSignatures.Count > MaxReplayCacheEntries)
            {
                foreach (var kvp in _seenSignatures)
                {
                    if (kvp.Value <= now)
                    {
                        _seenSignatures.TryRemove(kvp.Key, out _);
                    }
                }
            }

            var providedMacHex = Convert.ToHexStringLower(providedMac);
            var replayInput = Encoding.UTF8.GetBytes($"{timestampHeader.Trim()}:{providedMacHex}");
            var replayKey = Convert.ToHexStringLower(SHA256.HashData(replayInput));

            // Remember the signature for as long as its own timestamp stays acceptable, including future-dated ones.
            if (!_seenSignatures.TryAdd(replayKey, signedAt + MaxTimestampSkew))
            {
                return "The same signature has arrived before. A repeated request needs a new time and a new signature.";
            }
        }

        return null;
    }

    /// <summary>
    /// Accepts Unix epoch seconds or an ISO-8601 instant with an explicit offset (Logic Apps <c>utcNow()</c>).
    /// </summary>
    private static bool TryParseTimestamp(string value, out DateTimeOffset timestamp)
    {
        if (long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var epochSeconds))
        {
            timestamp = default;
            if (epochSeconds < 0 || epochSeconds > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
            {
                return false;
            }

            timestamp = DateTimeOffset.FromUnixTimeSeconds(epochSeconds);
            return true;
        }

        return DateTimeOffset.TryParseExact(
            value,
            ["yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", "yyyy-MM-dd'T'HH:mm:ssK"],
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal,
            out timestamp);
    }

    private static void ComputeMacBytes(
        string secret,
        ReadOnlySpan<byte> requestBody,
        string? timestampHeader,
        Span<byte> destination)
    {
        var keyBytes = Encoding.UTF8.GetBytes(secret);
        try
        {
            if (string.IsNullOrWhiteSpace(timestampHeader))
            {
                HMACSHA256.HashData(keyBytes, requestBody, destination);
                return;
            }

            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, keyBytes);
            var tsBytes = Encoding.UTF8.GetBytes(timestampHeader.Trim());
            hmac.AppendData(tsBytes);
            hmac.AppendData("."u8);
            hmac.AppendData(requestBody);
            hmac.GetHashAndReset(destination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }
}
