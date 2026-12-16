using System.Collections.Concurrent;
using System.Globalization;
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

namespace NineLives.Security.Middleware;

public static class NineLivesAuthKeys
{
    public const string Principal = "NineLives.AuthenticatedPrincipal";
    public const string ClientIp = "NineLives.ClientIp";
    public const string ApiKeyHeaderName = "X-Api-Key";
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
        "frame-ancestors 'none'; " +
        "base-uri 'self'; " +
        "form-action 'self'; " +
        "object-src 'none'";

    private const string PermissionsPolicyValue =
        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()";

    private readonly RequestDelegate _next;

    public SecurityHeadersMiddleware(RequestDelegate next)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
    }

    public Task InvokeAsync(HttpContext context)
    {
        var headers = context.Response.Headers;
        headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload";
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        headers["Referrer-Policy"] = "no-referrer";
        headers["Permissions-Policy"] = PermissionsPolicyValue;
        headers["Cross-Origin-Opener-Policy"] = "same-origin";
        headers["Cross-Origin-Resource-Policy"] = "same-origin";
        headers["Content-Security-Policy"] = ContentSecurityPolicyValue;

        context.Response.OnStarting(static state =>
        {
            var httpContext = (HttpContext)state;
            httpContext.Response.Headers.Remove("Server");
            httpContext.Response.Headers.Remove("X-Powered-By");
            return Task.CompletedTask;
        }, context);

        return _next(context);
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
        var partitionKey = principal is not null
            ? $"sub:{principal.Subject}"
            : $"ip:{context.GetClientIp()}";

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
                Error: "rate_limit_exceeded",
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

    private void SweepStaleBucketsIfNeeded(DateTimeOffset now)
    {
        if (_buckets.Count < MaxTrackedPartitionsBeforeSweep)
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

    public NineLivesAuthMiddleware(
        RequestDelegate next,
        ISessionTokenService sessionTokenService,
        IOptions<NineLivesSecurityOptions> options,
        ILogger<NineLivesAuthMiddleware> logger,
        TimeProvider? timeProvider = null)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _sessionTokenService = sessionTokenService ?? throw new ArgumentNullException(nameof(sessionTokenService));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public Task InvokeAsync(HttpContext context)
    {
        var opts = _options.Value;
        var clientIp = context.GetClientIp();
        AuthenticatedPrincipal? principal = null;

        // 1. Encrypted session cookie
        if (!string.IsNullOrWhiteSpace(opts.SessionCookieName) &&
            context.Request.Cookies.TryGetValue(opts.SessionCookieName, out var cookieToken) &&
            !string.IsNullOrWhiteSpace(cookieToken))
        {
            principal = _sessionTokenService.ValidateSessionToken(cookieToken);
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
                    principal = _sessionTokenService.ValidateSessionToken(bearerToken);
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
                    var roles = matchedConfig.Roles is { Count: > 0 }
                        ? matchedConfig.Roles.ToArray()
                        : [NineLivesRoles.SoarAutomation];

                    principal = new AuthenticatedPrincipal(
                        Subject: $"apikey:{matchedConfig.Name}",
                        DisplayName: matchedConfig.Name,
                        Email: $"{matchedConfig.Name}@automation.ninelives.local",
                        Roles: roles,
                        AuthMethod: "ApiKey",
                        SessionId: $"ak-{matchedConfig.Name}",
                        IssuedAtUtc: now,
                        ExpiresAtUtc: now.AddMinutes(5));

                    SecurityLogMessages.ApiKeyAuthenticated(_logger, Redactor.Sanitize(matchedConfig.Name), clientIp);
                }
                else
                {
                    SecurityLogMessages.InvalidApiKeyAttempt(_logger, clientIp);
                }
            }
        }

        if (principal is not null)
        {
            context.Items[NineLivesAuthKeys.Principal] = principal;
            context.User = BuildClaimsPrincipal(principal);
        }

        return _next(context);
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
