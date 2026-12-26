using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Kasm;

/// <summary>
/// Runs chambers as sessions of Kasm Workspaces Community Edition, through its Developer API (<c>/api/public/request_kasm</c>,
/// <c>/api/public/get_kasm_status</c>, <c>/api/public/destroy_kasm</c>, <c>/api/public/get_images</c>, <c>/api/public/get_kasms</c>).
/// </summary>
public sealed class KasmChamberOrchestrator : ChamberOrchestrator
{
    private static readonly TimeSpan ImageCacheTtl = TimeSpan.FromMinutes(5);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly KasmOptions _options;
    private readonly NekoOptions _legacyOptions;
    private readonly ILogger<KasmChamberOrchestrator> _logger;

    private IReadOnlyList<KasmImageDto>? _cachedImages;
    private DateTimeOffset _cachedImagesExpiresUtc = DateTimeOffset.MinValue;

    public KasmChamberOrchestrator(
        IHttpClientFactory httpClientFactory,
        IOptions<KasmOptions> options,
        IAuditAndCaseStore store,
        ISsrfGuard ssrfGuard,
        ILogger<KasmChamberOrchestrator> logger,
        IOptions<NekoOptions>? legacyOptions = null)
        : base(store, ssrfGuard, logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _legacyOptions = legacyOptions?.Value ?? new NekoOptions();
        _logger = logger;
    }

    protected override string Provider => "KasmCE";

    protected override string Product => "Kasm";

    protected override string UpstreamIdName => "kasmId";

    protected override bool IsDryRun =>
        _options.DryRunMode ||
        (_legacyOptions.DryRunMode && string.IsNullOrWhiteSpace(_options.ApiKey));

    protected override (int DefaultMinutes, int MaxMinutes, int MaxConcurrent) Limits => (_options.DefaultTtlMinutes, _options.MaxTtlMinutes, _options.MaxConcurrentChambers);

    protected override TimeSpan QuarantineHold => TimeSpan.FromHours(Math.Clamp(_options.QuarantineHoldHours, 0, 24 * 30));

    protected override TimeSpan ReadyTimeout => TimeSpan.FromSeconds(Math.Clamp(_options.PollReadyTimeoutSeconds, 1, 180));

    protected override string HoldFailedWarning => "Kasm did not confirm the hold, so a session that is already open may still work. Burn the chamber to end it.";

    protected override string OnlyHeldWarning => "Kasm did not end the session, but its earlier link no longer works.";

    public override bool Owns(DetonationChamber chamber) => chamber.AllocatedUdpStart == 0;

    protected override async Task<string> ResolveImageAsync(NekoBrowserProfile profile, CancellationToken ct)
    {
        EnsureCredentialsConfigured();
        return await ResolveImageIdAsync(profile, ct).ConfigureAwait(false);
    }

    protected override DetonationChamber Simulate(DetonationChamber chamber)
    {
        var sessionId = $"kasm-dryrun-{Guid.NewGuid():N}";
        var userId = NullIfBlank(_options.DefaultUserId)?.Trim() ?? "kasm-dryrun-user";
        var token = GenerateEphemeralToken();
        _logger.LogInformation(
            "DryRunMode active: simulated Kasm CE session {ChamberId} ({Profile}, kasm_id={KasmId}) for case {CaseId}",
            chamber.ChamberId, chamber.BrowserProfile, sessionId, chamber.CaseId);
        return WithSession(chamber, sessionId, userId, $"/#/connect/kasm/{sessionId}/{userId}/{token}", token) with { Status = ChamberStatus.Running };
    }

    protected override async Task<DetonationChamber> StartAsync(DetonationChamber chamber, string image, AuditActor actor)
    {
        var session = await RequestKasmSessionAsync(chamber.ChamberId, chamber.CaseId, image, chamber.TargetUrl, CancellationToken.None).ConfigureAwait(false);
        var userId = NullIfBlank(session.UserId) ?? _options.DefaultUserId.Trim();
        return WithSession(chamber, session.KasmId!, userId, session.KasmUrl ?? $"/#/connect/kasm/{session.KasmId}/{userId}/{session.SessionToken}", session.SessionToken ?? session.KasmId!);
    }

    private DetonationChamber WithSession(DetonationChamber chamber, string sessionId, string userId, string link, string token) => chamber with
    {
        ContainerId = sessionId,
        ContainerName = userId,
        InternalEndpoint = $"{_options.BaseUrl.TrimEnd('/')}/api/public/get_kasm_status",
        AccessUrl = BuildFullAccessUrl(link),
        RoomPasswordHash = ComputeSha256Hex(token)
    };

    protected override async Task<string?> WaitUntilReadyAsync(DetonationChamber chamber, CancellationToken ct)
    {
        // Every status call issues a new session token, so the link from request_kasm is stale after polling.
        return await WaitUntilRunningAsync(chamber.ContainerId, chamber.ContainerName, ct).ConfigureAwait(false) is { } link ? BuildFullAccessUrl(link) : null;
    }

    protected override Task<bool> TryEndAsync(DetonationChamber chamber) => TryDestroyKasmSessionAsync(chamber.ContainerId, chamber.ContainerName);

    /// <summary>
    /// Kasm issues a new session token on every status call and invalidates the previous link, which cuts off
    /// links handed out before a quarantine. The new link is stored for release and is never returned to callers.
    /// </summary>
    protected override async Task<(DetonationChamber Chamber, bool IsHeld)> TryHoldAsync(DetonationChamber chamber)
    {
        try
        {
            var status = await GetKasmStatusAsync(chamber.ContainerId, chamber.ContainerName, CancellationToken.None).ConfigureAwait(false);
            return NullIfBlank(status?.KasmUrl) is { } link ? (chamber with { AccessUrl = BuildFullAccessUrl(link) }, true) : (chamber, false);
        }
        catch (UpstreamServiceException ex)
        {
            _logger.LogWarning(ex, "Could not rotate the Kasm link for quarantined chamber {ChamberId}; terminate the upstream session if it must be cut off.", chamber.ChamberId);
            return (chamber, false);
        }
    }

    protected override async Task KeepAsync(DetonationChamber chamber, CancellationToken ct)
    {
        string? problem;
        try
        {
            var answer = await PostKasmAsync(
                "keepalive",
                new KasmKeepAliveRequest { ApiKey = _options.ApiKey, ApiKeySecret = _options.ApiKeySecret, KasmId = chamber.ContainerId },
                OrchestratorJsonContext.Default.KasmKeepAliveRequest,
                OrchestratorJsonContext.Default.KasmKeepAliveResponse,
                ct).ConfigureAwait(false);
            problem = answer is { UsageReached: true } ? "The usage limit of its user in Kasm is reached." : NullIfBlank(answer?.ErrorMessage);
        }
        catch (UpstreamServiceException ex)
        {
            problem = ex.Message;
        }

        if (problem is not null)
        {
            _logger.LogWarning("Kasm did not extend the time of the quarantined chamber {ChamberId}, so it can end the session and the evidence with it: {Problem}", chamber.ChamberId, problem);
        }
    }

    /// <summary>Only when its answer was lost, Kasm can have replaced the link without NineLives knowing the new one.</summary>
    protected override async Task<DetonationChamber> ResumeAsync(DetonationChamber chamber)
    {
        if (chamber.QuarantineWarning is null)
        {
            return chamber;
        }

        try
        {
            var status = await GetKasmStatusAsync(chamber.ContainerId, chamber.ContainerName, CancellationToken.None).ConfigureAwait(false);
            return NullIfBlank(status?.KasmUrl) is { } link ? chamber with { AccessUrl = BuildFullAccessUrl(link) } : chamber;
        }
        catch (UpstreamServiceException ex)
        {
            throw new UpstreamServiceException($"Kasm did not give the link of chamber '{chamber.ChamberId}', so it stays quarantined. Try again or burn it.", ex);
        }
    }

    protected override async Task<bool> IsGoneAsync(DetonationChamber chamber)
    {
        try
        {
            // While a session starts, Kasm also answers with an error, but it says which state the session is in
            return await GetKasmStatusAsync(chamber.ContainerId, chamber.ContainerName, CancellationToken.None).ConfigureAwait(false) is { ErrorMessage.Length: > 0, Kasm: null, OperationalStatus: null or "" };
        }
        catch (UpstreamServiceException ex)
        {
            return ex.InnerException is HttpRequestException { StatusCode: HttpStatusCode.NotFound };
        }
    }

    /// <summary>Needs the permission "Sessions View", which a launch does not.</summary>
    protected override async Task<IReadOnlyList<UpstreamSession>?> ListSessionsAsync(CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(_options.ApiKey) || string.IsNullOrWhiteSpace(_options.ApiKeySecret))
        {
            return null;
        }

        var answer = await PostKasmAsync(
            "get_kasms",
            new KasmAuthRequest { ApiKey = _options.ApiKey, ApiKeySecret = _options.ApiKeySecret },
            OrchestratorJsonContext.Default.KasmAuthRequest,
            OrchestratorJsonContext.Default.KasmGetSessionsResponse,
            ct).ConfigureAwait(false);
        return answer switch
        {
            { ErrorMessage: { Length: > 0 } error } => throw new InvalidOperationException($"Kasm Workspaces get_kasms error: {error}"),
            { Kasms: { } sessions } => [.. sessions.Where(s => s.KasmId is { Length: > 0 }).Select(s => new UpstreamSession(s.KasmId!))],
            _ => throw new InvalidOperationException("Kasm Workspaces get_kasms returned no list.")
        };
    }

    /// <summary>For an administrator who has just set it up: is the key right, are the browsers there, and can sessions be listed?</summary>
    public async Task<string?> FindProblemAsync(CancellationToken ct)
    {
        EnsureCredentialsConfigured();
        var missing = Enum.GetValues<NekoBrowserProfile>().Where(profile => ConfiguredImage(profile) is null).ToList();
        if (missing.Count > 0)
        {
            _cachedImages = null;
            var images = await GetCatalogImagesAsync(ct).ConfigureAwait(false);
            missing.RemoveAll(profile => FindImage(images, profile) is not null);
        }

        if (missing.Count > 0)
        {
            return $"Kasm has no enabled image for {string.Join(", ", missing)}. Install it under Workspaces, or give the API key the permission Images View.";
        }

        try
        {
            await ListSessionsAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or UpstreamServiceException)
        {
            return "The API key may not list sessions (permission Sessions View), so a session that has ended in Kasm keeps its place until its time is over.";
        }

        return null;
    }

    private void EnsureCredentialsConfigured()
    {
        if (string.IsNullOrWhiteSpace(_options.BaseUrl))
        {
            throw new InvalidOperationException("Kasm:BaseUrl is not configured.");
        }

        if (string.IsNullOrWhiteSpace(_options.ApiKey) || string.IsNullOrWhiteSpace(_options.ApiKeySecret))
        {
            throw new InvalidOperationException(
                "Kasm Workspaces Developer API credentials (Kasm:ApiKey and Kasm:ApiKeySecret) are required. Generate them under Kasm Settings -> Developers.");
        }
    }

    private string? ConfiguredImage(NekoBrowserProfile profile) => NullIfBlank(profile switch
    {
        NekoBrowserProfile.Chromium => _options.ChromiumImageId,
        NekoBrowserProfile.TorBrowser => _options.TorImageId,
        _ => _options.FirefoxImageId
    })?.Trim();

    private async Task<string> ResolveImageIdAsync(NekoBrowserProfile profile, CancellationToken ct) =>
        ConfiguredImage(profile) ?? FindImage(await GetCatalogImagesAsync(ct).ConfigureAwait(false), profile) ?? throw new InvalidOperationException(
            $"No enabled Kasm Workspaces image matched browser profile '{profile}'. Configure Kasm:{profile}ImageId or enable the image in Kasm Workspaces.");

    private static string? FindImage(IReadOnlyList<KasmImageDto> images, NekoBrowserProfile profile)
    {
        string[] keywords = profile switch
        {
            NekoBrowserProfile.Chromium => ["chromium", "chrome", "brave"],
            NekoBrowserProfile.TorBrowser => ["tor-browser", "tor browser", "tor"],
            _ => ["firefox"]
        };

        return keywords.Select(keyword => images.FirstOrDefault(img =>
            img.Enabled && !string.IsNullOrWhiteSpace(img.ImageId) && (ContainsIgnoreCase(img.FriendlyName, keyword) || ContainsIgnoreCase(img.Name, keyword)))?.ImageId).FirstOrDefault(id => id is not null);
    }

    private async Task<IReadOnlyList<KasmImageDto>> GetCatalogImagesAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        if (_cachedImages is not null && now < _cachedImagesExpiresUtc)
        {
            return _cachedImages;
        }

        var parsed = await PostKasmAsync(
            "get_images",
            new KasmAuthRequest
            {
                ApiKey = _options.ApiKey,
                ApiKeySecret = _options.ApiKeySecret
            },
            OrchestratorJsonContext.Default.KasmAuthRequest,
            OrchestratorJsonContext.Default.KasmGetImagesResponse,
            ct).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(parsed?.ErrorMessage))
        {
            throw new InvalidOperationException($"Kasm Workspaces get_images error: {parsed.ErrorMessage}");
        }

        // An administrator who has just enabled the first image should not have to wait
        var images = parsed?.Images ?? [];
        (_cachedImages, _cachedImagesExpiresUtc) = (images, images.Count > 0 ? now.Add(ImageCacheTtl) : DateTimeOffset.MinValue);
        return images;
    }

    private async Task<KasmRequestSessionResponse> RequestKasmSessionAsync(
        string chamberId,
        string caseId,
        string imageId,
        string? targetUrl,
        CancellationToken ct)
    {
        var request = new KasmRequestSessionPayload
        {
            ApiKey = _options.ApiKey,
            ApiKeySecret = _options.ApiKeySecret,
            ImageId = imageId,
            UserId = string.IsNullOrWhiteSpace(_options.DefaultUserId) ? null : _options.DefaultUserId.Trim(),
            EnableSharing = _options.EnableSharing,
            KasmUrl = string.IsNullOrWhiteSpace(targetUrl) ? null : targetUrl.Trim(),
            Environment = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["NINELIVES_CHAMBER_ID"] = chamberId,
                ["NINELIVES_CASE_ID"] = caseId
            }
        };

        var parsed = await PostKasmAsync(
            "request_kasm",
            request,
            OrchestratorJsonContext.Default.KasmRequestSessionPayload,
            OrchestratorJsonContext.Default.KasmRequestSessionResponse,
            ct).ConfigureAwait(false);

        if (parsed is null || !string.IsNullOrWhiteSpace(parsed.ErrorMessage))
        {
            throw new InvalidOperationException(
                $"Kasm Workspaces rejected session launch: {parsed?.ErrorMessage ?? "Empty response"}");
        }

        if (string.IsNullOrWhiteSpace(parsed.KasmId))
        {
            throw new UpstreamServiceException("Kasm Workspaces returned an empty kasm_id.");
        }

        return parsed;
    }

    /// <summary>Polls until the session is running and returns the most recent link Kasm issued, if any. Kasm says that nobody should be sent to it before.</summary>
    private async Task<string?> WaitUntilRunningAsync(string kasmId, string? userId, CancellationToken ct)
    {
        var pollDelayMs = Math.Clamp(_options.PollIntervalMs, 100, 5000);
        var deadline = DateTimeOffset.UtcNow + ReadyTimeout;
        string? latestKasmUrl = null;

        while (DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                var status = await GetKasmStatusAsync(kasmId, userId, ct).ConfigureAwait(false);
                latestKasmUrl = NullIfBlank(status?.KasmUrl) ?? latestKasmUrl;

                var opStatus = status?.Kasm?.OperationalStatus ?? status?.OperationalStatus;
                if (string.Equals(opStatus, "running", StringComparison.OrdinalIgnoreCase))
                {
                    return latestKasmUrl;
                }

                if (string.Equals(opStatus, "failed", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(opStatus, "stopped", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(opStatus, "deleting", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        $"Kasm session '{kasmId}' entered terminal state '{opStatus}' before becoming ready.");
                }
            }
            catch (UpstreamServiceException ex)
            {
                _logger.LogDebug(ex, "Transient Kasm status failure for session {KasmId}; polling again.", kasmId);
            }

            await Task.Delay(pollDelayMs, ct).ConfigureAwait(false);
        }

        throw new UpstreamServiceException(
            $"Kasm did not report the session as running within {ReadyTimeout.TotalSeconds:F0} seconds, so it was ended. Raise Kasm:PollReadyTimeoutSeconds if your server needs longer.");
    }

    private Task<KasmStatusResponse?> GetKasmStatusAsync(string kasmId, string? userId, CancellationToken ct) =>
        PostKasmAsync(
            "get_kasm_status",
            new KasmStatusRequest
            {
                ApiKey = _options.ApiKey,
                ApiKeySecret = _options.ApiKeySecret,
                KasmId = kasmId,
                UserId = NullIfBlank(userId)
            },
            OrchestratorJsonContext.Default.KasmStatusRequest,
            OrchestratorJsonContext.Default.KasmStatusResponse,
            ct);

    /// <summary>Returns true only when Kasm accepted the deletion or reports that the session no longer exists.</summary>
    private async Task<bool> TryDestroyKasmSessionAsync(string kasmId, string? userId)
    {
        if (string.IsNullOrWhiteSpace(_options.ApiKey) || string.IsNullOrWhiteSpace(_options.ApiKeySecret))
        {
            _logger.LogError("Cannot destroy Kasm session {KasmId}: Kasm API credentials are not configured.", kasmId);
            return false;
        }

        try
        {
            // The HTTP client timeout bounds this call. Caller cancellation must not abandon a teardown.
            var response = await PostKasmAsync(
                "destroy_kasm",
                new KasmDestroyRequest
                {
                    ApiKey = _options.ApiKey,
                    ApiKeySecret = _options.ApiKeySecret,
                    KasmId = kasmId,
                    UserId = NullIfBlank(userId),
                    Force = true
                },
                OrchestratorJsonContext.Default.KasmDestroyRequest,
                OrchestratorJsonContext.Default.KasmDestroyResponse,
                CancellationToken.None).ConfigureAwait(false);

            var error = response?.ErrorMessage;
            if (string.IsNullOrWhiteSpace(error) || error.Contains("Invalid kasm_id", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            _logger.LogError("Kasm refused to destroy session {KasmId}: {Error}", kasmId, error);
            return false;
        }
        catch (UpstreamServiceException ex) when (ex.InnerException is HttpRequestException { StatusCode: HttpStatusCode.NotFound })
        {
            return true;
        }
        catch (UpstreamServiceException ex)
        {
            _logger.LogError(ex, "Failed to call Kasm destroy_kasm for session {KasmId}.", kasmId);
            return false;
        }
    }

    private async Task<TResponse?> PostKasmAsync<TRequest, TResponse>(
        string operation,
        TRequest payload,
        JsonTypeInfo<TRequest> requestTypeInfo,
        JsonTypeInfo<TResponse> responseTypeInfo,
        CancellationToken ct)
        where TResponse : class
    {
        try
        {
            var client = CreateKasmHttpClient();
            using var content = CreateBufferedJsonContent(payload, requestTypeInfo);
            using var response = await client.PostAsync($"api/public/{operation}", content, ct).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                _logger.LogWarning(
                    "Kasm {Operation} returned HTTP {StatusCode}: {Body}",
                    operation,
                    (int)response.StatusCode,
                    body.Length > 500 ? body[..500] : body);
                throw new HttpRequestException(
                    $"Kasm returned HTTP {(int)response.StatusCode}.",
                    inner: null,
                    response.StatusCode);
            }

            return await response.Content.ReadFromJsonAsync(responseTypeInfo, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException ||
                                   (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            var cause = ex switch
            {
                HttpRequestException { StatusCode: { } status } => $"returned HTTP {(int)status}",
                JsonException => "returned a response that is not valid JSON; check Kasm:BaseUrl",
                OperationCanceledException => "timed out",
                // Says whether the certificate is not trusted or is for another name
                HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } =>
                    $"gave no secure connection. {ex.GetBaseException().Message.TrimEnd('.')}",
                _ => "could not be reached"
            };
            throw new UpstreamServiceException($"Kasm Workspaces API {cause} ({operation}).", ex);
        }
    }

    private static string? NullIfBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    private static ByteArrayContent CreateBufferedJsonContent<T>(T value, JsonTypeInfo<T> typeInfo)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, typeInfo);
        var content = new ByteArrayContent(bytes);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json")
        {
            CharSet = "utf-8"
        };
        content.Headers.ContentLength = bytes.Length;
        return content;
    }

    private HttpClient CreateKasmHttpClient()
    {
        var client = _httpClientFactory.CreateClient("kasm");
        if (client.BaseAddress is null && !string.IsNullOrWhiteSpace(_options.BaseUrl))
        {
            client.BaseAddress = new Uri(_options.BaseUrl.TrimEnd('/') + "/");
        }

        return client;
    }

    private string ResolvePublicBaseUrl()
    {
        var configured = !string.IsNullOrWhiteSpace(_options.PublicBaseUrl)
            ? _options.PublicBaseUrl
            : _options.BaseUrl;
        return configured.TrimEnd('/');
    }

    private string BuildFullAccessUrl(string relativeOrFull)
    {
        if (Uri.TryCreate(relativeOrFull, UriKind.Absolute, out var parsed) &&
            (string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            return relativeOrFull;
        }

        var path = relativeOrFull.StartsWith('/') ? relativeOrFull : "/" + relativeOrFull;
        return ResolvePublicBaseUrl() + path;
    }

    private static bool ContainsIgnoreCase(string? source, string value) =>
        !string.IsNullOrWhiteSpace(source) &&
        source.Contains(value, StringComparison.OrdinalIgnoreCase);

    private static string GenerateEphemeralToken()
    {
        Span<byte> bytes = stackalloc byte[24];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToBase64String(bytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
    }

    private static string ComputeSha256Hex(string value)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexStringLower(hash);
    }
}
