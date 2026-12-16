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
    private const long MaxTimestampSkewSeconds = 300; // ±5 minutes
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

    public bool ValidateSignature(
        ReadOnlySpan<byte> requestBody,
        string? signatureHeader,
        string? timestampHeader = null)
    {
        var secret = _options.Value.WebhookHmacSecret;
        if (string.IsNullOrWhiteSpace(secret))
        {
            SecurityLogMessages.SentinelHmacFailed(_logger, "WebhookHmacSecret is not configured.");
            return false;
        }

        if (string.IsNullOrWhiteSpace(signatureHeader))
        {
            SecurityLogMessages.SentinelHmacFailed(_logger, "Missing signature header.");
            return false;
        }

        var trimmedSignature = signatureHeader.Trim();
        if (!trimmedSignature.StartsWith(SignaturePrefix, StringComparison.OrdinalIgnoreCase))
        {
            SecurityLogMessages.SentinelHmacFailed(_logger, "Signature header does not begin with 'sha256='.");
            return false;
        }

        // Validate optional Unix epoch timestamp header (±5 minutes skew)
        if (!string.IsNullOrWhiteSpace(timestampHeader))
        {
            if (!long.TryParse(
                    timestampHeader.Trim(),
                    NumberStyles.Integer,
                    CultureInfo.InvariantCulture,
                    out var timestampSeconds))
            {
                SecurityLogMessages.SentinelHmacFailed(_logger, "Invalid X-NineLives-Timestamp header format.");
                return false;
            }

            var nowSeconds = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
            if (Math.Abs(nowSeconds - timestampSeconds) > MaxTimestampSkewSeconds)
            {
                SecurityLogMessages.SentinelHmacFailed(_logger, "Webhook timestamp outside permitted ±5 minute skew window.");
                return false;
            }
        }

        var hexPart = trimmedSignature.AsSpan(SignaturePrefix.Length);
        if (hexPart.Length != 64)
        {
            SecurityLogMessages.SentinelHmacFailed(_logger, "Signature hex length is invalid.");
            return false;
        }

        byte[] providedMac;
        try
        {
            providedMac = Convert.FromHexString(hexPart);
        }
        catch (FormatException)
        {
            SecurityLogMessages.SentinelHmacFailed(_logger, "Signature hex payload is malformed.");
            return false;
        }

        Span<byte> expectedMac = stackalloc byte[32];
        ComputeMacBytes(secret, requestBody, timestampHeader, expectedMac);

        var isValid = CryptographicOperations.FixedTimeEquals(expectedMac, providedMac);
        if (!isValid)
        {
            SecurityLogMessages.SentinelHmacFailed(_logger, "HMAC-SHA256 digest mismatch.");
            return false;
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

            if (!_seenSignatures.TryAdd(replayKey, now.AddSeconds(MaxTimestampSkewSeconds)))
            {
                SecurityLogMessages.SentinelHmacFailed(_logger, "Webhook signature replay detected within skew window.");
                return false;
            }
        }

        return true;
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
