using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Logging;
using NineLives.Security.Auth;

namespace NineLives.Security.Middleware;

public static class NineLivesAuthKeys
{
    public const string Principal = "NineLives.AuthenticatedPrincipal";
    public const string ClientIp = "NineLives.ClientIp";
    public const string IsMonitoring = "NineLives.IsMonitoring";
    public const string IsBlockListReader = "NineLives.IsBlockListReader";
    public const string BlockListPath = "/api/v1/block-list";
    public const string ApiKeyHeaderName = "X-Api-Key";

    /// <summary>For whom a page was drawn, escaped like a part of an address.</summary>
    public const string PersonHeaderName = "X-NineLives-Person";
    public const string ChamberTokenHeaderName = "X-NineLives-Chamber-Token";
    public const string SentinelSignatureHeaderName = "X-NineLives-Signature";
    public const string SentinelTimestampHeaderName = "X-NineLives-Timestamp";
}

/// <summary>
/// Applies strict enterprise HTTP security headers including HSTS, X-Frame-Options,
/// Referrer-Policy, Permissions-Policy, and a script-safe Content-Security-Policy without 'unsafe-inline' scripts.
/// </summary>
public sealed class SecurityHeadersMiddleware
{
    private const string ContentSecurityPolicyValue =
        "default-src 'self'; " +
        "script-src 'self'; " +
        "style-src 'self' 'unsafe-inline'; " +
        "img-src 'self' data:; " +
        "font-src 'self'; " +
        "connect-src 'self' wss: ws:; " +
        "frame-src 'self'; " +
        "frame-ancestors 'none'; " +
        "base-uri 'self'; " +
        "form-action 'self'; " +
        "object-src 'none'";

    private const string PermissionsPolicyValue =
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()";

    private readonly RequestDelegate _next;

    public SecurityHeadersMiddleware(RequestDelegate next)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
    }

    public Task InvokeAsync(HttpContext context)
    {
        var headers = context.Response.Headers;
        var isCyberbroPreview = IsCyberbroPreviewPath(context.Request.Path);

        headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload";
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = isCyberbroPreview ? "SAMEORIGIN" : "DENY";
        headers["Referrer-Policy"] = "no-referrer";
        headers["Permissions-Policy"] = PermissionsPolicyValue;
        headers["Cross-Origin-Opener-Policy"] = "same-origin";
        headers["Cross-Origin-Resource-Policy"] = "same-origin";
        headers["Content-Security-Policy"] = isCyberbroPreview ? PreviewContentPolicy.Default : ContentSecurityPolicyValue;

        context.Response.OnStarting(static state =>
        {
            var httpContext = (HttpContext)state;
            httpContext.Response.Headers.Remove("Server");
            httpContext.Response.Headers.Remove("X-Powered-By");
            return Task.CompletedTask;
        }, context);

        return _next(context);
    }

    private static bool IsCyberbroPreviewPath(PathString path)
    {
        return path.StartsWithSegments("/cyberbro", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/results", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/graph", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/history", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/stats", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/about", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/analyze", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/export", StringComparison.OrdinalIgnoreCase)
            || path.StartsWithSegments("/static", StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>
/// Thread-safe per-subject / per-IP sliding window rate limiter returning 429 Too Many Requests with Retry-After.
/// </summary>
public sealed class SlidingWindowRateLimiterMiddleware
{
    private static readonly TimeSpan WindowDuration = TimeSpan.FromMinutes(1);
    private const int MaxTrackedPartitionsBeforeSweep = 10_000;

    private readonly RequestDelegate _next;
    private readonly IOptions<NineLivesSecurityOptions> _options;
    private readonly ILogger<SlidingWindowRateLimiterMiddleware> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<string, SlidingWindowBucket> _buckets = new(StringComparer.Ordinal);
    private long _lastSweepUtcTicks;

    public SlidingWindowRateLimiterMiddleware(
        RequestDelegate next,
        IOptions<NineLivesSecurityOptions> options,
        ILogger<SlidingWindowRateLimiterMiddleware> logger,
        TimeProvider? timeProvider = null)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var limit = _options.Value.RateLimitRequestsPerMinute;
        if (limit <= 0)
        {
            await _next(context);
            return;
        }

        var now = _timeProvider.GetUtcNow();
        var principal = context.GetPrincipal();

        // A script with a wrong key must not make the reverse proxy believe that NineLives is down. Both answers are cheap.
        // With a key it counts, or somebody could try keys here for ever.
        if (principal is null && context.Request.Path.Value is "/healthz" or "/readyz" && !context.Request.Headers.ContainsKey(NineLivesAuthKeys.ApiKeyHeaderName) && !context.Request.Headers.ContainsKey("Authorization"))
        {
            await _next(context);
            return;
        }

        // Each open tab of the console asks for about 20 lists a minute by itself, and a case for about 8 more. An analyst with
        // two tabs who closed newsletters quickly was locked out in the middle of it.
        const int personFactor = 3;
        limit = principal is { AuthMethod: not "ApiKey" } ? limit * personFactor : limit;
        var partitionKey = principal is not null
            ? $"sub:{principal.Subject}"
            : context.Items.ContainsKey(NineLivesAuthKeys.IsMonitoring) ? "monitoring"
            : context.Items.ContainsKey(NineLivesAuthKeys.IsBlockListReader) ? "block-list"
            : $"ip:{NetworkOf(context.GetClientIp())}";

        SweepStaleBucketsIfNeeded(now);

        var bucket = _buckets.GetOrAdd(partitionKey, static _ => new SlidingWindowBucket());
        var decision = bucket.TryAcquire(now, WindowDuration, limit);

        context.Response.Headers["X-RateLimit-Limit"] = limit.ToString(CultureInfo.InvariantCulture);
        context.Response.Headers["X-RateLimit-Remaining"] = decision.Remaining.ToString(CultureInfo.InvariantCulture);

        if (!decision.Allowed)
        {
            var retryAfter = Math.Max(1, decision.RetryAfterSeconds);
            context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            context.Response.Headers.RetryAfter = retryAfter.ToString(CultureInfo.InvariantCulture);
            context.Response.ContentType = "application/json; charset=utf-8";

            SecurityLogMessages.RateLimitExceeded(_logger, Redactor.Sanitize(partitionKey), limit, retryAfter);

            var payload = new ErrorResponse(
                Error: "RateLimitExceeded",
                Message: $"Rate limit of {limit} requests per minute exceeded. Retry after {retryAfter} seconds.",
                CorrelationId: context.TraceIdentifier);

            var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(
                payload,
                NineLivesJsonContext.Default.ErrorResponse);

            await context.Response.Body.WriteAsync(jsonBytes, context.RequestAborted);
            return;
        }

        await _next(context);
    }

    /// <summary>
    /// Providers assign each IPv6 customer at least a /64, so a single client could otherwise use a new address, and
    /// get a new allowance, for every request.
    /// </summary>
    internal static string NetworkOf(string clientIp)
    {
        if (!IPAddress.TryParse(clientIp, out var address) || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            return clientIp;
        }

        var bytes = address.GetAddressBytes();
        bytes.AsSpan(8).Clear();
        return $"{new IPAddress(bytes)}/64";
    }

    private void SweepStaleBucketsIfNeeded(DateTimeOffset now)
    {
        // At most once a second: with many active clients nothing is stale, and every request would scan them all.
        var lastSweep = Interlocked.Read(ref _lastSweepUtcTicks);
        if (_buckets.Count < MaxTrackedPartitionsBeforeSweep ||
            now.UtcTicks - lastSweep < TimeSpan.TicksPerSecond ||
            Interlocked.CompareExchange(ref _lastSweepUtcTicks, now.UtcTicks, lastSweep) != lastSweep)
        {
            return;
        }

        var cutoffTicks = (now - WindowDuration).UtcTicks;
        foreach (var kvp in _buckets)
        {
            if (kvp.Value.IsStale(cutoffTicks))
            {
                _buckets.TryRemove(kvp.Key, out _);
            }
        }
    }

    private readonly record struct RateLimitDecision(bool Allowed, int Remaining, int RetryAfterSeconds);

    private sealed class SlidingWindowBucket
    {
        private readonly Lock _gate = new();
        private readonly Queue<long> _timestampsUtcTicks = new();
        private long _lastSeenUtcTicks;

        public RateLimitDecision TryAcquire(DateTimeOffset now, TimeSpan window, int limit)
        {
            var nowTicks = now.UtcTicks;
            var cutoffTicks = nowTicks - window.Ticks;

            lock (_gate)
            {
                while (_timestampsUtcTicks.Count > 0 && _timestampsUtcTicks.Peek() <= cutoffTicks)
                {
                    _timestampsUtcTicks.Dequeue();
                }

                if (_timestampsUtcTicks.Count >= limit)
                {
                    var oldestTicks = _timestampsUtcTicks.Peek();
                    var unlockAtTicks = oldestTicks + window.Ticks;
                    var remainingTicks = Math.Max(TimeSpan.TicksPerSecond, unlockAtTicks - nowTicks);
                    var retryAfterSeconds = (int)Math.Ceiling((double)remainingTicks / TimeSpan.TicksPerSecond);
                    return new RateLimitDecision(Allowed: false, Remaining: 0, RetryAfterSeconds: retryAfterSeconds);
                }

                _timestampsUtcTicks.Enqueue(nowTicks);
                _lastSeenUtcTicks = nowTicks;
                return new RateLimitDecision(
                    Allowed: true,
                    Remaining: Math.Max(0, limit - _timestampsUtcTicks.Count),
                    RetryAfterSeconds: 0);
            }
        }

        public bool IsStale(long cutoffTicks)
        {
            lock (_gate)
            {
                return _lastSeenUtcTicks < cutoffTicks;
            }
        }
    }
}

/// <summary>
/// Resolves <see cref="AuthenticatedPrincipal"/> from encrypted session cookie, Bearer session token,
/// or constant-time verified X-Api-Key header, populating both HttpContext.Items and HttpContext.User.
/// </summary>
public sealed class NineLivesAuthMiddleware
{
    private const string BearerPrefix = "Bearer ";

    private readonly RequestDelegate _next;
    private readonly ISessionTokenService _sessionTokenService;
    private readonly IOptions<NineLivesSecurityOptions> _options;
    private readonly ILogger<NineLivesAuthMiddleware> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly ISessionRevocationStore? _revocations;
    private readonly KeyUse? _keyUse;

    public NineLivesAuthMiddleware(
        RequestDelegate next,
        ISessionTokenService sessionTokenService,
        IOptions<NineLivesSecurityOptions> options,
        ILogger<NineLivesAuthMiddleware> logger,
        TimeProvider? timeProvider = null,
        ISessionRevocationStore? revocations = null,
        KeyUse? keyUse = null)
    {
        _keyUse = keyUse;
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _sessionTokenService = sessionTokenService ?? throw new ArgumentNullException(nameof(sessionTokenService));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _revocations = revocations;
    }

    public Task InvokeAsync(HttpContext context)
    {
        var opts = _options.Value;
        var clientIp = ResolveClientIp(context, opts.TrustedProxyCidrs);
        context.Items[NineLivesAuthKeys.ClientIp] = clientIp;
        if (context.Request.Path == NineLivesAuthKeys.BlockListPath && IsBlockListToken(context.Request, opts.BlockListToken))
        {
            context.Items[NineLivesAuthKeys.IsBlockListReader] = true;
            _keyUse?.Note(KeyUse.BlockList);
            return _next(context);
        }

        if (context.Request.Path == "/metrics" && IsMetricsToken(context.Request, opts.MetricsToken))
        {
            // It belongs to no person and gives no role, so it cannot do anything else
            context.Items[NineLivesAuthKeys.IsMonitoring] = true;
            _keyUse?.Note(KeyUse.Metrics);
            return _next(context);
        }

        AuthenticatedPrincipal? principal = null;

        // 1. Encrypted session cookie
        if (!string.IsNullOrWhiteSpace(opts.SessionCookieName) &&
            context.Request.Cookies.TryGetValue(opts.SessionCookieName, out var cookieToken) &&
            !string.IsNullOrWhiteSpace(cookieToken))
        {
            principal = ValidateActiveSession(cookieToken);
            if (principal is null)
            {
                SecurityLogMessages.InvalidSessionToken(_logger, clientIp, "cookie");
            }
        }

        // 2. Authorization: Bearer <session-token>
        if (principal is null &&
            context.Request.Headers.TryGetValue("Authorization", out var authHeaderValues))
        {
            var authHeader = authHeaderValues.ToString();
            if (authHeader.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase))
            {
                var bearerToken = authHeader[BearerPrefix.Length..].Trim();
                if (!string.IsNullOrEmpty(bearerToken))
                {
                    principal = ValidateActiveSession(bearerToken);
                    if (principal is null)
                    {
                        SecurityLogMessages.InvalidSessionToken(_logger, clientIp, "bearer");
                    }
                }
            }
        }

        // 3. Scoped automation X-Api-Key (constant-time SHA-256 digest match across all configured keys)
        if (principal is null &&
            context.Request.Headers.TryGetValue(NineLivesAuthKeys.ApiKeyHeaderName, out var apiKeyHeaderValues))
        {
            var providedApiKey = apiKeyHeaderValues.ToString().Trim();
            if (!string.IsNullOrEmpty(providedApiKey))
            {
                var matchedConfig = MatchApiKeyConstantTime(providedApiKey, opts.ApiKeys);
                if (matchedConfig is not null)
                {
                    var now = _timeProvider.GetUtcNow();
                    var roles = matchedConfig.RolesInForce.ToArray();
                    _keyUse?.Note(matchedConfig.Name);

                    principal = new AuthenticatedPrincipal(
                        Subject: $"apikey:{matchedConfig.Name}",
                        DisplayName: matchedConfig.Name,
                        Email: $"{matchedConfig.Name}{Automation.ApiKeyDomain}",
                        Roles: roles,
                        AuthMethod: "ApiKey",
                        SessionId: $"ak-{matchedConfig.Name}",
                        IssuedAtUtc: now,
                        ExpiresAtUtc: now.AddMinutes(5))
                    {
                        OnlyPermissions = matchedConfig.Permissions is { Count: > 0 } only ? [.. only.Select(p => p.Trim())] : null
                    };

                    SecurityLogMessages.ApiKeyAuthenticated(_logger, Redactor.Sanitize(matchedConfig.Name), clientIp);
                }
                else
                {
                    SecurityLogMessages.InvalidApiKeyAttempt(_logger, clientIp);
                }
            }
        }

        // All tabs of a browser share one session. Whoever has signed in with another account in one of them would act with it
        // in the others as well, which still show the first name.
        if (principal is not null && context.Request.Path != "/api/v1/auth/logout" && context.Request.Headers.TryGetValue(NineLivesAuthKeys.PersonHeaderName, out var person) &&
            !string.Equals(Uri.UnescapeDataString(person.ToString()), principal.Email, StringComparison.OrdinalIgnoreCase))
        {
            return ExceptionHandlingMiddleware.RefuseAsync(context, StatusCodes.Status409Conflict, "SessionChanged", $"This browser is now signed in as {principal.Email}. Nothing was changed.");
        }

        if (principal is not null)
        {
            context.Items[NineLivesAuthKeys.Principal] = principal;
            context.User = BuildClaimsPrincipal(principal);
        }

        return _next(context);
    }

    private static bool IsMetricsToken(HttpRequest request, string? expected)
    {
        var header = request.Headers.Authorization.ToString();
        return header.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase) && IsSecret(header[BearerPrefix.Length..].Trim(), expected);
    }

    private static bool IsBlockListToken(HttpRequest request, string? expected)
    {
        const string basicPrefix = "Basic ";
        var header = request.Headers.Authorization.ToString();
        if (!header.StartsWith(basicPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return IsMetricsToken(request, expected);
        }

        var encoded = header[basicPrefix.Length..].Trim();
        var decoded = new byte[encoded.Length];
        return Convert.TryFromBase64String(encoded, decoded, out var length) && Encoding.UTF8.GetString(decoded, 0, length) is var pair && pair.IndexOf(':') is >= 0 and var colon &&
            IsSecret(pair[(colon + 1)..], expected);
    }

    private static bool IsSecret(string given, string? expected) => !string.IsNullOrWhiteSpace(expected) &&
        CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(given)), SHA256.HashData(Encoding.UTF8.GetBytes(expected.Trim())));

    private AuthenticatedPrincipal? ValidateActiveSession(string token)
    {
        var principal = _sessionTokenService.ValidateSessionToken(token);
        if (principal is null)
        {
            return null;
        }

        if (_revocations is not null && _revocations.Deadline(principal) <= _timeProvider.GetUtcNow())
        {
            return null;
        }

        if (_revocations?.GetSessionsEndedBefore(principal.Email) is { } endedAt && principal.IssuedAtUtc <= endedAt)
        {
            return null;
        }

        return principal;
    }

    private static ScopedApiKeyConfig? MatchApiKeyConstantTime(
        string providedSecret,
        IReadOnlyList<ScopedApiKeyConfig>? configuredKeys)
    {
        if (configuredKeys is null || configuredKeys.Count == 0)
        {
            return null;
        }

        // Hash provided secret with SHA-256 so all FixedTimeEquals comparisons operate on fixed 32-byte buffers
        // regardless of key length, and evaluate every configured key to avoid timing leaks on list position.
        Span<byte> providedHash = stackalloc byte[32];
        var providedBytes = Encoding.UTF8.GetBytes(providedSecret);
        SHA256.HashData(providedBytes, providedHash);
        CryptographicOperations.ZeroMemory(providedBytes);

        Span<byte> candidateHash = stackalloc byte[32];
        ScopedApiKeyConfig? matched = null;

        foreach (var candidate in configuredKeys)
        {
            if (string.IsNullOrWhiteSpace(candidate.Secret))
            {
                continue;
            }

            var candidateBytes = Encoding.UTF8.GetBytes(candidate.Secret);
            SHA256.HashData(candidateBytes, candidateHash);
            CryptographicOperations.ZeroMemory(candidateBytes);

            if (CryptographicOperations.FixedTimeEquals(providedHash, candidateHash) && matched is null)
            {
                matched = candidate;
            }
        }

        CryptographicOperations.ZeroMemory(providedHash);
        CryptographicOperations.ZeroMemory(candidateHash);
        return matched;
    }

    private static ClaimsPrincipal BuildClaimsPrincipal(AuthenticatedPrincipal principal)
    {
        var claims = new List<Claim>(principal.Roles.Count + 5)
        {
            new(ClaimTypes.NameIdentifier, principal.Subject),
            new(ClaimTypes.Name, principal.DisplayName),
            new(ClaimTypes.Email, principal.Email),
            new("sid", principal.SessionId),
            new("amr", principal.AuthMethod)
        };

        foreach (var role in principal.Roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        var identity = new ClaimsIdentity(claims, authenticationType: principal.AuthMethod);
        return new ClaimsPrincipal(identity);
    }

    /// <summary>
    /// Resolves the authoritative client IP address. Forwarded headers (X-Forwarded-For, X-Real-IP)
    /// are honored ONLY when the immediate TCP peer (RemoteIpAddress) belongs to a configured TrustedProxyCidrs range.
    /// X-Forwarded-For is read right to left and stops at the first untrusted hop: proxies append to it, so
    /// everything further left is supplied by the client and can be forged.
    /// </summary>
    public static string ResolveClientIp(HttpContext context, IReadOnlyList<string>? trustedProxyCidrs)
    {
        ArgumentNullException.ThrowIfNull(context);

        var remoteIp = context.Connection.RemoteIpAddress;
        if (remoteIp is null)
        {
            return "unknown";
        }

        if (remoteIp.IsIPv4MappedToIPv6)
        {
            remoteIp = remoteIp.MapToIPv4();
        }

        if (IsTrustedProxy(remoteIp, trustedProxyCidrs))
        {
            if (context.Request.Headers.TryGetValue("X-Forwarded-For", out var xffValues) &&
                ResolveForwardedFor(xffValues.ToString(), trustedProxyCidrs) is { } forwardedIp)
            {
                return forwardedIp;
            }

            if (context.Request.Headers.TryGetValue("X-Real-IP", out var realIpValues) &&
                IPAddress.TryParse(realIpValues.ToString().Trim(), out var realIp))
            {
                return Normalize(realIp).ToString();
            }
        }

        return remoteIp.ToString();
    }

    public static bool IsTrustedProxy(IPAddress remoteIp, IReadOnlyList<string>? trustedProxyCidrs)
    {
        if (trustedProxyCidrs is null || trustedProxyCidrs.Count == 0)
        {
            return false;
        }

        var normalizedRemote = remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp;
        var remoteBytes = normalizedRemote.GetAddressBytes();

        foreach (var cidr in trustedProxyCidrs)
        {
            if (MatchesCidr(remoteBytes, cidr))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesCidr(byte[] remoteBytes, string? cidr)
    {
        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        var trimmed = cidr.Trim();
        var slashIdx = trimmed.IndexOf('/');

        string ipPart;
        int? explicitPrefix = null;
        if (slashIdx >= 0)
        {
            ipPart = trimmed[..slashIdx];
            if (!int.TryParse(trimmed[(slashIdx + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedPrefix))
            {
                return false;
            }

            explicitPrefix = parsedPrefix;
        }
        else
        {
            ipPart = trimmed;
        }

        if (!IPAddress.TryParse(ipPart, out var networkIp))
        {
            return false;
        }

        var prefixLength = explicitPrefix ?? (networkIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128);
        if (networkIp.IsIPv4MappedToIPv6 && prefixLength >= 96)
        {
            networkIp = networkIp.MapToIPv4();
            prefixLength -= 96;
        }

        var networkBytes = networkIp.GetAddressBytes();
        if (networkBytes.Length != remoteBytes.Length)
        {
            return false;
        }

        var maxBits = networkBytes.Length * 8;
        if (prefixLength < 0 || prefixLength > maxBits)
        {
            return false;
        }

        var fullBytes = prefixLength / 8;
        var remainingBits = prefixLength % 8;

        for (var i = 0; i < fullBytes; i++)
        {
            if (remoteBytes[i] != networkBytes[i])
            {
                return false;
            }
        }

        if (remainingBits > 0)
        {
            var mask = (byte)(0xFF << (8 - remainingBits));
            if ((remoteBytes[fullBytes] & mask) != (networkBytes[fullBytes] & mask))
            {
                return false;
            }
        }

        return true;
    }

    private static string? ResolveForwardedFor(string forwardedFor, IReadOnlyList<string>? trustedProxyCidrs)
    {
        var hops = forwardedFor.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        string? furthestTrustedHop = null;

        for (var i = hops.Length - 1; i >= 0; i--)
        {
            // Some proxies, such as Azure Application Gateway, append the client's port
            if (!IPEndPoint.TryParse(hops[i], out var endpoint))
            {
                break;
            }

            var hop = endpoint.Address;
            furthestTrustedHop = Normalize(hop).ToString();
            if (!IsTrustedProxy(hop, trustedProxyCidrs))
            {
                break;
            }
        }

        return furthestTrustedHop;
    }

    private static IPAddress Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
}

/// <summary>
/// Defense-in-depth CSRF protection for cookie-authenticated state-changing browser requests (SameSite=Lax hardening).
/// Requires either X-Requested-With: NineLives, Sec-Fetch-Site: same-origin, or a matching Origin host header.
/// </summary>
public sealed class CsrfOriginValidationMiddleware
{
    private const string BearerPrefix = "Bearer ";
    private const string ExpectedRequestedWithValue = "NineLives";

    private readonly RequestDelegate _next;
    private readonly IOptions<NineLivesSecurityOptions> _options;
    private readonly ILogger<CsrfOriginValidationMiddleware> _logger;

    public CsrfOriginValidationMiddleware(
        RequestDelegate next,
        IOptions<NineLivesSecurityOptions> options,
        ILogger<CsrfOriginValidationMiddleware> logger)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var isForeignRead = IsForeignRead(context.Request);
        if ((!IsUnsafeMethod(context.Request.Method) && !isForeignRead) ||
            IsExemptPath(context.Request.Path) ||
            HasNonCookieApiAuthentication(context.Request))
        {
            await _next(context);
            return;
        }

        var opts = _options.Value;
        var hasSessionCookie = !string.IsNullOrWhiteSpace(opts.SessionCookieName) &&
                               context.Request.Cookies.ContainsKey(opts.SessionCookieName);

        var principal = context.GetPrincipal();
        var isCookieBrowserPrincipal = principal is not null &&
                                       (string.Equals(principal.AuthMethod, "SAML2", StringComparison.OrdinalIgnoreCase) ||
                                        string.Equals(principal.AuthMethod, "DevBootstrap", StringComparison.OrdinalIgnoreCase));

        if (!hasSessionCookie && !isCookieBrowserPrincipal)
        {
            await _next(context);
            return;
        }

        if (!isForeignRead && HasValidCsrfProof(context))
        {
            await _next(context);
            return;
        }

        var clientIp = context.GetClientIp();
        SecurityLogMessages.CsrfValidationFailed(_logger, Redactor.Sanitize(context.Request.Path.Value), clientIp);

        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        context.Response.ContentType = "application/json; charset=utf-8";

        var payload = new ErrorResponse(
            Error: "CsrfValidationFailed",
            Message: isForeignRead ? "Another site has sent the browser here. Open the console and try again." : "Cross-origin state-changing request rejected. Provide a matching Origin, Sec-Fetch-Site: same-origin, or X-Requested-With: NineLives header.",
            CorrelationId: context.TraceIdentifier);

        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(
            payload,
            NineLivesJsonContext.Default.ErrorResponse);

        await context.Response.Body.WriteAsync(jsonBytes, context.RequestAborted);
    }

    /// <summary>
    /// True when another site sends the browser to the API. It cannot see the answer, but exports are recorded in the audit
    /// log, in the name of whoever is signed in. Links to cases do not go there. A link to a chamber or to Cyberbro does,
    /// and whoever follows it sees what opens, unlike the visitors of a page with a hidden picture or frame.
    /// </summary>
    private static bool IsForeignRead(HttpRequest request)
    {
        if (IsUnsafeMethod(request.Method) || request.Headers["Sec-Fetch-Site"].ToString().Trim().ToLowerInvariant() is not ("cross-site" or "same-site"))
        {
            return false;
        }

        // The reverse proxy asks whether a chamber may be opened with the headers of the browser
        var isForVisitors = request.Path.StartsWithSegments("/cyberbro", StringComparison.OrdinalIgnoreCase) ||
            (request.Path.StartsWithSegments("/api/v1/chambers", StringComparison.OrdinalIgnoreCase) && request.Path.Value!.EndsWith("/authorize", StringComparison.OrdinalIgnoreCase));
        var isVisit = request.Headers["Sec-Fetch-Mode"].ToString().Trim().Equals("navigate", StringComparison.OrdinalIgnoreCase) &&
            request.Headers["Sec-Fetch-Dest"].ToString().Trim().Equals("document", StringComparison.OrdinalIgnoreCase);
        return isForVisitors ? !isVisit : request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase) || request.Path.StartsWithSegments("/export", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsUnsafeMethod(string method) =>
        HttpMethods.IsPost(method) ||
        HttpMethods.IsPut(method) ||
        HttpMethods.IsPatch(method) ||
        HttpMethods.IsDelete(method);

    private static bool IsExemptPath(PathString path)
    {
        var value = path.Value;
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        return value.StartsWith("/saml/", StringComparison.OrdinalIgnoreCase) ||
               value.StartsWith("/api/auth/saml/", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(value, "/api/v1/auth/dev-login", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(value, "/api/v1/sentinel/incidents/ingest", StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasNonCookieApiAuthentication(HttpRequest request)
    {
        if (request.Headers.TryGetValue(NineLivesAuthKeys.ApiKeyHeaderName, out var apiKeyValues) &&
            !string.IsNullOrWhiteSpace(apiKeyValues.ToString()))
        {
            return true;
        }

        if (request.Headers.TryGetValue("Authorization", out var authValues))
        {
            var authHeader = authValues.ToString().Trim();
            if (authHeader.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase) &&
                authHeader.Length > BearerPrefix.Length)
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasValidCsrfProof(HttpContext context)
    {
        var headers = context.Request.Headers;

        // 1. Non-simple custom header (triggers CORS preflight on cross-origin browser requests)
        if (headers.TryGetValue("X-Requested-With", out var requestedWith) &&
            string.Equals(requestedWith.ToString().Trim(), ExpectedRequestedWithValue, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // 2. Fetch Metadata same-origin proof
        if (headers.TryGetValue("Sec-Fetch-Site", out var fetchSite) &&
            string.Equals(fetchSite.ToString().Trim(), "same-origin", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // 3. Explicit Origin header host matches Request.Host (case-insensitive)
        if (headers.TryGetValue("Origin", out var originValues))
        {
            var originRaw = originValues.ToString().Trim();
            if (Uri.TryCreate(originRaw, UriKind.Absolute, out var originUri) &&
                (string.Equals(originUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(originUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) &&
                context.Request.Host.HasValue)
            {
                var requestHost = context.Request.Host;
                // Another port is another site, but the browser sends it the same cookies
                if (string.Equals(originUri.Host, requestHost.Host, StringComparison.OrdinalIgnoreCase) &&
                    (requestHost.Port is { } port ? originUri.Port == port : originUri.IsDefaultPort))
                {
                    return true;
                }
            }
        }

        return false;
    }
}

public static class NineLivesHttpContextExtensions
{
    public static AuthenticatedPrincipal? GetPrincipal(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Items.TryGetValue(NineLivesAuthKeys.Principal, out var value)
            ? value as AuthenticatedPrincipal
            : null;
    }

    public static string GetClientIp(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.Items.TryGetValue(NineLivesAuthKeys.ClientIp, out var cached) &&
            cached is string cachedIp &&
            !string.IsNullOrWhiteSpace(cachedIp))
        {
            return cachedIp;
        }

        var remoteIp = context.Connection.RemoteIpAddress;
        if (remoteIp is not null)
        {
            var normalized = remoteIp.IsIPv4MappedToIPv6
                ? remoteIp.MapToIPv4().ToString()
                : remoteIp.ToString();

            context.Items[NineLivesAuthKeys.ClientIp] = normalized;
            return normalized;
        }

        return "unknown";
    }
}
