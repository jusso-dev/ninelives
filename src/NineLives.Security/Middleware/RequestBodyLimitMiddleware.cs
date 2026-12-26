using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Logging;
using BadHttpRequestException = Microsoft.AspNetCore.Http.BadHttpRequestException;

namespace NineLives.Security.Middleware;

/// <summary>
/// Bodies are read into memory, and most of them before the endpoint checks permissions. Limits how large a body may be
/// for each kind of caller, and how much memory the bodies of all callers may take up at the same time.
/// </summary>
public sealed class RequestBodyLimitMiddleware : IDisposable
{
    public const string SampleUploadPath = "/api/v1/artifacts/analyze";
    public const string SentinelIngestPath = "/api/v1/sentinel/incidents/ingest";

    /// <summary>Enough for a SAML response, which is the largest thing an anonymous browser sends.</summary>
    public const long AnonymousLimit = Mebibyte;

    /// <summary>Holds a million characters of case input, however the client escapes them.</summary>
    public const long StandardLimit = 8 * Mebibyte;

    private const long Mebibyte = 1024 * 1024;
    private const string RetryAfterSeconds = "10";

    // Reading and analysing a sample takes up to about ten times the size of its body
    private const int UploadShareOfMemory = 12;

    // Once for signed incidents and once for everything else, so that neither can be used to block the other
    private const int AnonymousShareOfMemory = 32;
    private const int NetworkShareOfBudget = 8;

    private static readonly object LeaseKey = new();

    private readonly RequestDelegate _next;
    private readonly ILogger<RequestBodyLimitMiddleware> _logger;
    private readonly long _sampleLimit;
    private readonly ConcurrencyLimiter _uploads;
    private readonly PartitionedRateLimiter<HttpContext> _anonymous;

    public RequestBodyLimitMiddleware(
        RequestDelegate next,
        IOptions<NineLivesSecurityOptions> options,
        ILogger<RequestBodyLimitMiddleware> logger)
        : this(next, options, logger, GC.GetGCMemoryInfo().TotalAvailableMemoryBytes)
    {
    }

    internal RequestBodyLimitMiddleware(
        RequestDelegate next,
        IOptions<NineLivesSecurityOptions> options,
        ILogger<RequestBodyLimitMiddleware> logger,
        long availableMemory)
    {
        ArgumentNullException.ThrowIfNull(options);
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        // Base64 adds a third, and some JSON encoders write each "+" as six characters
        _sampleLimit = Math.Max(StandardLimit + 1, options.Value.EffectiveMaxSampleSizeBytes * 3 / 2);

        var uploads = Kibibytes(Math.Max(_sampleLimit, availableMemory / UploadShareOfMemory));
        _uploads = new ConcurrencyLimiter(Budget(uploads, queue: (int)Math.Min(int.MaxValue, uploads * 8L)));

        // Never waits: whoever holds this budget with unfinished requests must not keep others waiting as well. The
        // budget is taken by the declared size, before anything has arrived, so one network gets only a part of it.
        var anonymous = Math.Max(StandardLimit, availableMemory / AnonymousShareOfMemory);
        var network = Math.Max(StandardLimit, anonymous / NetworkShareOfBudget);
        _anonymous = PartitionedRateLimiter.CreateChained(
            PartitionedRateLimiter.Create<HttpContext, string>(context => RateLimitPartition.GetConcurrencyLimiter(
                SlidingWindowRateLimiterMiddleware.NetworkOf(context.GetClientIp()), _ => Budget(Kibibytes(network), queue: 0))),
            PartitionedRateLimiter.Create<HttpContext, bool>(context => RateLimitPartition.GetConcurrencyLimiter(
                IsSentinelIngest(context), _ => Budget(Kibibytes(anonymous), queue: 0))));
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var principal = context.GetPrincipal();
        var limit = LimitFor(context, principal);
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } size)
        {
            size.MaxRequestBodySize = limit;
        }

        // Without a declared length, a body can be as large as the limit
        var mayHaveBody = context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody ?? true;
        var length = context.Request.ContentLength ?? (mayHaveBody ? limit : 0);
        if (length > limit)
        {
            throw new BadHttpRequestException("Request body is too large.", StatusCodes.Status413PayloadTooLarge);
        }

        // The framework would answer this with a server error, and before the endpoint checks permissions
        if (length > 0 && !TryGetCharset(context.Request.ContentType, out _))
        {
            throw new InvalidRequestException("The character set of the body is not known.", statusCode: StatusCodes.Status415UnsupportedMediaType);
        }

        // Ordinary requests of an analyst never wait for uploads: ending a chamber cannot be put off
        if (length == 0 || (principal is not null && limit <= StandardLimit))
        {
            await _next(context);
            return;
        }

        if (principal is null)
        {
            RequireSteadyUpload(context);
        }

        using var lease = principal is null
            ? _anonymous.AttemptAcquire(context, Kibibytes(length))
            : await _uploads.AcquireAsync(Kibibytes(length), context.RequestAborted);
        if (!lease.IsAcquired)
        {
            await RefuseAsync(context);
            return;
        }

        context.Items[LeaseKey] = lease;
        await _next(context);
    }

    /// <summary>Returns false when the character set of a body is not known, and null as the character set when none is named.</summary>
    public static bool TryGetCharset(string? contentType, out Encoding? charset)
    {
        charset = null;
        if (!MediaTypeHeaderValue.TryParse(contentType, out var type) || HeaderUtilities.RemoveQuotes(type.Charset) is not { Length: > 0 } name)
        {
            return true;
        }

        try
        {
            charset = Encoding.GetEncoding(name.ToString());
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    /// <summary>Lets the next upload start once this one no longer needs its content.</summary>
    public static void Release(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Items.Remove(LeaseKey, out var lease))
        {
            (lease as IDisposable)?.Dispose();
        }
    }

    public void Dispose()
    {
        _uploads.Dispose();
        _anonymous.Dispose();
    }

    private long LimitFor(HttpContext context, AuthenticatedPrincipal? principal)
    {
        if (principal is not null)
        {
            return IsAt(context, SampleUploadPath) && principal.HasPermission(NineLivesPermissions.ArtifactsAnalyze) ? _sampleLimit : StandardLimit;
        }

        // Sentinel signs the body instead of signing in, so the signature can only be checked after reading all of it
        return IsSentinelIngest(context) ? StandardLimit : AnonymousLimit;
    }

    private static bool IsSentinelIngest(HttpContext context) => IsAt(context, SentinelIngestPath);

    private static bool IsAt(HttpContext context, string path) => context.Request.Path.Equals(path, StringComparison.OrdinalIgnoreCase);

    private static void RequireSteadyUpload(HttpContext context)
    {
        // Kestrel supports this for HTTP/1.1 only
        if (HttpProtocol.IsHttp11(context.Request.Protocol) && context.Features.Get<IHttpMinRequestBodyDataRateFeature>() is { } rate)
        {
            rate.MinDataRate = new MinDataRate(bytesPerSecond: 16 * 1024, gracePeriod: TimeSpan.FromSeconds(10));
        }
    }

    private async Task RefuseAsync(HttpContext context)
    {
        SecurityLogMessages.RequestBodyBudgetExhausted(_logger, context.Request.Method, Redactor.Sanitize(context.Request.Path.Value), context.GetClientIp());
        context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        context.Response.Headers.RetryAfter = RetryAfterSeconds;
        context.Response.ContentType = "application/json; charset=utf-8";
        await context.Response.Body.WriteAsync(
            JsonSerializer.SerializeToUtf8Bytes(
                new ErrorResponse("Busy", "NineLives is processing as many large requests as its memory allows. Try again in a few seconds.", context.TraceIdentifier),
                NineLivesJsonContext.Default.ErrorResponse),
            context.RequestAborted);
    }

    private static int Kibibytes(long bytes) => (int)Math.Min(int.MaxValue, (bytes + 1023) / 1024);

    private static ConcurrencyLimiterOptions Budget(int kibibytes, int queue) => new()
    {
        PermitLimit = kibibytes,
        QueueLimit = queue,
        QueueProcessingOrder = QueueProcessingOrder.OldestFirst
    };
}
