using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;

namespace NineLives.Security.Logging;

/// <summary>
/// High-performance, Native AOT-safe structured security log events using compile-time [LoggerMessage] source generation.
/// </summary>
public static partial class SecurityLogMessages
{
    [LoggerMessage(
        EventId = 1001,
        Level = LogLevel.Warning,
        Message = "SessionEncryptionKeyBase64 is not configured; generated ephemeral 256-bit AES-GCM key for this process lifetime.")]
    public static partial void EphemeralSessionKeyGenerated(ILogger logger);

    [LoggerMessage(
        EventId = 1002,
        Level = LogLevel.Information,
        Message = "SAML AuthnRequest {RequestId} created targeting IdP destination {Destination}.")]
    public static partial void SamlAuthnRequestCreated(ILogger logger, string requestId, string destination);

    [LoggerMessage(
        EventId = 1003,
        Level = LogLevel.Information,
        Message = "SAML assertion {AssertionId} validated for subject {Subject} with {RoleCount} mapped role(s).")]
    public static partial void SamlAssertionValidated(ILogger logger, string assertionId, string subject, int roleCount);

    [LoggerMessage(
        EventId = 1004,
        Level = LogLevel.Warning,
        Message = "SAML response validation failed: {Reason}")]
    public static partial void SamlValidationFailed(ILogger logger, string reason);

    [LoggerMessage(
        EventId = 1005,
        Level = LogLevel.Warning,
        Message = "Blocked SAML assertion replay attempt for assertion ID {AssertionId}.")]
    public static partial void SamlReplayBlocked(ILogger logger, string assertionId);

    [LoggerMessage(
        EventId = 1006,
        Level = LogLevel.Warning,
        Message = "SAML XMLDSig verification failed on element {ElementName}: {Reason}")]
    public static partial void SamlSignatureVerificationFailed(ILogger logger, string elementName, string reason);

    [LoggerMessage(
        EventId = 1007,
        Level = LogLevel.Warning,
        Message = "Rejected invalid or expired session token from client IP {ClientIp} via {Source}.")]
    public static partial void InvalidSessionToken(ILogger logger, string clientIp, string source);

    [LoggerMessage(
        EventId = 1008,
        Level = LogLevel.Information,
        Message = "Authenticated automation API key {KeyName} from client IP {ClientIp}.")]
    public static partial void ApiKeyAuthenticated(ILogger logger, string keyName, string clientIp);

    [LoggerMessage(
        EventId = 1009,
        Level = LogLevel.Warning,
        Message = "Rejected invalid API key attempt from client IP {ClientIp}.")]
    public static partial void InvalidApiKeyAttempt(ILogger logger, string clientIp);

    [LoggerMessage(
        EventId = 1010,
        Level = LogLevel.Warning,
        Message = "Sentinel webhook HMAC verification failed: {Reason}")]
    public static partial void SentinelHmacFailed(ILogger logger, string reason);

    [LoggerMessage(
        EventId = 1011,
        Level = LogLevel.Warning,
        Message = "Rate limit exceeded for partition {PartitionKey} ({Limit} req/min); Retry-After={RetryAfterSeconds}s.")]
    public static partial void RateLimitExceeded(ILogger logger, string partitionKey, int limit, int retryAfterSeconds);

    [LoggerMessage(
        EventId = 1012,
        Level = LogLevel.Warning,
        Message = "Chamber access token validation failed for chamber {ChamberId}: {Reason}")]
    public static partial void ChamberTokenValidationFailed(ILogger logger, string chamberId, string reason);

    [LoggerMessage(
        EventId = 1013,
        Level = LogLevel.Warning,
        Message = "Failed to load one or more configured IdP signing certificates: {Reason}")]
    public static partial void IdpCertificateLoadFailed(ILogger logger, string reason);

    [LoggerMessage(
        EventId = 1014,
        Level = LogLevel.Warning,
        Message = "Rejected state-changing cookie-authenticated request to {Path} from client IP {ClientIp}: CSRF origin validation failed.")]
    public static partial void CsrfValidationFailed(ILogger logger, string path, string clientIp);

    [LoggerMessage(
        EventId = 1016,
        Level = LogLevel.Error,
        Message = "Unhandled exception while processing {Method} {Path} (correlation {CorrelationId}).")]
    public static partial void UnhandledRequestException(ILogger logger, Exception exception, string method, string path, string correlationId);

    [LoggerMessage(
        EventId = 1017,
        Level = LogLevel.Warning,
        Message = "Upstream dependency failed while processing {Method} {Path} (correlation {CorrelationId}).")]
    public static partial void UpstreamDependencyFailed(ILogger logger, Exception exception, string method, string path, string correlationId);

    [LoggerMessage(
        EventId = 1018,
        Level = LogLevel.Warning,
        Message = "Configuration warning: {Finding}")]
    public static partial void ConfigurationWarning(ILogger logger, string finding);

    [LoggerMessage(
        EventId = 1019,
        Level = LogLevel.Critical,
        Message = "Refusing to start with an unsafe production configuration: {Finding}")]
    public static partial void UnsafeConfiguration(ILogger logger, string finding);

    [LoggerMessage(
        EventId = 1020,
        Level = LogLevel.Warning,
        Message = "Refused {Method} {Path} from {ClientIp}: unfinished requests already hold the memory set aside for request bodies.")]
    public static partial void RequestBodyBudgetExhausted(ILogger logger, string method, string path, string clientIp);

    [LoggerMessage(
        EventId = 1021,
        Level = LogLevel.Error,
        Message = "The analysis of a file stopped with an error, so it is reported as unknown. Please report this as a bug.")]
    public static partial void FileAnalysisFailed(ILogger logger, Exception exception);
}

/// <summary>
/// Redacts sensitive tokens, API keys, credentials, PEM blocks, SAML XML payloads,
/// and control characters before writing untrusted strings to logs.
/// </summary>
public static partial class Redactor
{
    private const int DefaultMaxLength = 512;

    // Parts of an anonymous request get here, which can be a thousand times as long as what is logged of them
    private const int MaxInputLength = 16 * 1024;

    [GeneratedRegex(@"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*", RegexOptions.CultureInvariant)]
    private static partial Regex AuthSchemeTokenRegex();

    [GeneratedRegex(
        @"(?i)((?:[""']?(?:api[_-]?key|x-api-key|secret|password|passwd|pwd|client_secret|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|auth[_-]?token|reset[_-]?token|verify[_-]?token|(?<![a-z0-9_-])token|(?<![a-z0-9_-])sig|(?<![a-z0-9_-])jwt|authorization|webhook[_-]?secret)[""']?\s*[:=]\s*)|(?:(?<![a-z0-9_-])(?:code|key)\s*=\s*))(?:""[^""]*""|'[^']*'|[^\s,&;]+)",
        RegexOptions.CultureInvariant)]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex(
        @"(?is)<(?:[a-zA-Z0-9_-]+:)?(?:Response|Assertion|AuthnRequest|Signature|EncryptedAssertion)\b(?:[\s\S]*?</(?:[a-zA-Z0-9_-]+:)?(?:Response|Assertion|AuthnRequest|Signature|EncryptedAssertion)>|[\s\S]*)",
        RegexOptions.CultureInvariant)]
    private static partial Regex SamlXmlBlobRegex();

    [GeneratedRegex(
        @"(?i)(SAMLResponse|SAMLRequest)\s*=\s*[^\s&;]+",
        RegexOptions.CultureInvariant)]
    private static partial Regex SamlParamRegex();

    [GeneratedRegex(
        @"-----BEGIN [A-Z0-9 ]+-----(?:[\s\S]*?-----END [A-Z0-9 ]+-----|[\s\S]*)",
        RegexOptions.CultureInvariant)]
    private static partial Regex PemBlockRegex();

    /// <summary>
    /// Strips bearer tokens, API keys, passwords, PEM blocks, SAML raw XML blobs,
    /// and log-forging control characters from untrusted text.
    /// </summary>
    public static string Sanitize(string? input, int maxLength = DefaultMaxLength)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        // What has no end, or loses it here, is redacted as a whole
        var result = SamlXmlBlobRegex().Replace(input.Length > MaxInputLength ? input[..MaxInputLength] : input, "[REDACTED_SAML_XML]");
        result = PemBlockRegex().Replace(result, "[REDACTED_PEM]");
        result = SamlParamRegex().Replace(result, "$1=[REDACTED]");
        result = AuthSchemeTokenRegex().Replace(result, "$1 [REDACTED]");
        result = KeyValueSecretRegex().Replace(result, "$1[REDACTED]");

        // Strip CR/LF/control chars to prevent log injection / forging
        result = StripControlChars(result);

        if (maxLength > 0 && result.Length > maxLength)
        {
            return string.Concat(result.AsSpan(0, maxLength), "...[TRUNCATED]");
        }

        return result;
    }

    private static string StripControlChars(string value)
    {
        var needsClean = false;
        foreach (var ch in value)
        {
            if (char.IsControl(ch))
            {
                needsClean = true;
                break;
            }
        }

        if (!needsClean)
        {
            return value;
        }

        return string.Create(value.Length, value, static (span, src) =>
        {
            for (var i = 0; i < src.Length; i++)
            {
                var ch = src[i];
                span[i] = char.IsControl(ch) ? ' ' : ch;
            }
        });
    }
}
