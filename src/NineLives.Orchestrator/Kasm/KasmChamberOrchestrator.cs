using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Kasm;

/// <summary>
/// Provisions and destroys ephemeral isolated browser chambers via the
/// Kasm Workspaces Community Edition Developer API (<c>/api/public/request_kasm</c>,
/// <c>/api/public/get_kasm_status</c>, <c>/api/public/destroy_kasm</c>, <c>/api/public/get_images</c>).
/// </summary>
public sealed class KasmChamberOrchestrator : INekoChamberOrchestrator, IDisposable
{
    private static readonly TimeSpan ImageCacheTtl = TimeSpan.FromMinutes(5);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly KasmOptions _options;
    private readonly NekoOptions _legacyOptions;
    private readonly IAuditAndCaseStore _store;
    private readonly ISsrfGuard _ssrfGuard;
    private readonly ILogger<KasmChamberOrchestrator> _logger;
    private readonly SemaphoreSlim _allocationLock = new(1, 1);

    private IReadOnlyList<KasmImageDto>? _cachedImages;
    private DateTimeOffset _cachedImagesExpiresUtc = DateTimeOffset.MinValue;

    public KasmChamberOrchestrator(
        IHttpClientFactory httpClientFactory,
        IOptions<KasmOptions> options,
        IAuditAndCaseStore store,
        ISsrfGuard ssrfGuard,
        ILogger<KasmChamberOrchestrator> logger,
        IOptions<NekoOptions>? legacyOptions = null)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _legacyOptions = legacyOptions?.Value ?? new NekoOptions();
        _store = store;
        _ssrfGuard = ssrfGuard;
        _logger = logger;
    }

    private bool IsDryRun =>
        _options.DryRunMode ||
        (_legacyOptions.DryRunMode && string.IsNullOrWhiteSpace(_options.ApiKey));

    public async Task<DetonationChamber> LaunchChamberAsync(
        string caseId,
        string? targetUrl,
        string? sampleSha256,
        NekoBrowserProfile profile,
        int? ttlMinutes,
        string actor,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(caseId);
        var normalizedActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor;

        if (targetUrl is not null && targetUrl.AsSpan().IndexOfAny('\r', '\n', '\0') >= 0)
        {
            throw new ArgumentException(
                "Target URL must not contain CR, LF, or NUL control characters.",
                nameof(targetUrl));
        }

        // Fail-closed SSRF validation before contacting Kasm Workspaces API.
        if (!string.IsNullOrWhiteSpace(targetUrl))
        {
            var ssrfResult = await _ssrfGuard.ValidateUrlAsync(targetUrl, ct).ConfigureAwait(false);
            if (!ssrfResult.IsAllowed)
            {
                var blockedDetails = JsonSerializer.Serialize(
                    new Dictionary<string, string>
                    {
                        ["caseId"] = caseId,
                        ["targetUrl"] = targetUrl,
                        ["provider"] = "KasmCE",
                        ["reason"] = ssrfResult.Reason ?? "Blocked by SSRF policy"
                    },
                    OrchestratorJsonContext.Default.DictionaryStringString);

                await _store.AppendAuditAsync(
                    actor: normalizedActor,
                    actorRole: NineLivesRoles.DetonationOperator,
                    authMethod: "Internal",
                    sourceIp: "127.0.0.1",
                    action: "chamber.launch.blocked_ssrf",
                    resourceType: "DetonationChamber",
                    resourceId: caseId,
                    outcome: "Denied",
                    detailsJson: blockedDetails,
                    ct: ct).ConfigureAwait(false);

                throw new InvalidOperationException(
                    $"Target URL rejected by SSRF guard: {ssrfResult.Reason ?? "Disallowed target"}");
            }
        }

        var maxTtl = Math.Max(1, _options.MaxTtlMinutes);
        var defaultTtl = Math.Clamp(_options.DefaultTtlMinutes, 1, maxTtl);
        var effectiveTtlMinutes = Math.Clamp(ttlMinutes ?? defaultTtl, 1, maxTtl);

        DetonationChamber chamber;

        await _allocationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var activeChambers = await _store.ListChambersAsync(activeOnly: true, ct).ConfigureAwait(false);
            var maxConcurrent = Math.Max(1, _options.MaxConcurrentChambers);
            if (activeChambers.Count >= maxConcurrent)
            {
                throw new InvalidOperationException(
                    $"Maximum concurrent detonation chambers ({maxConcurrent}) reached. Burn an existing chamber before launching another.");
            }

            var chamberId = $"chm-{Guid.NewGuid():N}"[..16];
            var createdAtUtc = DateTimeOffset.UtcNow;
            var expiresAtUtc = createdAtUtc.AddMinutes(effectiveTtlMinutes);

            string kasmSessionId;
            string kasmUserId;
            string accessUrl;
            string internalEndpoint;
            string sessionTokenHash;

            if (IsDryRun)
            {
                kasmSessionId = $"kasm-dryrun-{Guid.NewGuid():N}";
                kasmUserId = string.IsNullOrWhiteSpace(_options.DefaultUserId)
                    ? "kasm-dryrun-user"
                    : _options.DefaultUserId.Trim();
                var dryToken = GenerateEphemeralToken();
                sessionTokenHash = ComputeSha256Hex(dryToken);
                var publicBase = ResolvePublicBaseUrl();
                accessUrl = $"{publicBase}/#/connect/kasm/{kasmSessionId}/{kasmUserId}/{dryToken}";
                internalEndpoint = $"{_options.BaseUrl.TrimEnd('/')}/api/public/get_kasm_status";

                _logger.LogInformation(
                    "DryRunMode active: simulated Kasm CE session {ChamberId} ({Profile}, kasm_id={KasmId}) for case {CaseId}",
                    chamberId,
                    profile,
                    kasmSessionId,
                    caseId);
            }
            else
            {
                EnsureCredentialsConfigured();
                var imageId = await ResolveImageIdAsync(profile, ct).ConfigureAwait(false);
                var session = await RequestKasmSessionAsync(chamberId, caseId, imageId, targetUrl, ct)
                    .ConfigureAwait(false);

                kasmSessionId = session.KasmId!;
                kasmUserId = !string.IsNullOrWhiteSpace(session.UserId)
                    ? session.UserId!
                    : _options.DefaultUserId.Trim();

                try
                {
                    await WaitUntilRunningAsync(kasmSessionId, kasmUserId, ct).ConfigureAwait(false);
                }
                catch
                {
                    await TryDestroyKasmSessionAsync(kasmSessionId, kasmUserId, CancellationToken.None)
                        .ConfigureAwait(false);
                    throw;
                }

                var relativeOrFullUrl = session.KasmUrl ?? $"/#/connect/kasm/{kasmSessionId}/{kasmUserId}/{session.SessionToken}";
                accessUrl = BuildFullAccessUrl(relativeOrFullUrl);
                internalEndpoint = $"{_options.BaseUrl.TrimEnd('/')}/api/public/get_kasm_status";
                sessionTokenHash = ComputeSha256Hex(session.SessionToken ?? kasmSessionId);
            }

            chamber = new DetonationChamber(
                ChamberId: chamberId,
                CaseId: caseId,
                ContainerId: kasmSessionId,
                ContainerName: kasmUserId,
                BrowserProfile: profile,
                TargetUrl: targetUrl,
                SampleSha256: sampleSha256,
                AllocatedUdpStart: 0,
                AllocatedUdpEnd: 0,
                InternalEndpoint: internalEndpoint,
                AccessUrl: accessUrl,
                RoomPasswordHash: sessionTokenHash,
                Status: ChamberStatus.Running,
                CreatedBy: normalizedActor,
                CreatedAtUtc: createdAtUtc,
                ExpiresAtUtc: expiresAtUtc);

            await _store.SaveChamberAsync(chamber, ct).ConfigureAwait(false);
        }
        finally
        {
            _allocationLock.Release();
        }

        var detailsJson = JsonSerializer.Serialize(
            new Dictionary<string, string>
            {
                ["provider"] = "KasmCE",
                ["caseId"] = caseId,
                ["kasmId"] = chamber.ContainerId,
                ["profile"] = chamber.BrowserProfile.ToString(),
                ["expiresAtUtc"] = chamber.ExpiresAtUtc.ToString("O", CultureInfo.InvariantCulture),
                ["dryRun"] = IsDryRun ? "true" : "false"
            },
            OrchestratorJsonContext.Default.DictionaryStringString);

        await _store.AppendAuditAsync(
            actor: normalizedActor,
            actorRole: NineLivesRoles.DetonationOperator,
            authMethod: "Internal",
            sourceIp: "127.0.0.1",
            action: "chamber.launch",
            resourceType: "DetonationChamber",
            resourceId: chamber.ChamberId,
            outcome: "Success",
            detailsJson: detailsJson,
            ct: ct).ConfigureAwait(false);

        return chamber;
    }

    public async Task<DetonationChamber?> BurnChamberAsync(
        string chamberId,
        string reason,
        string actor,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(chamberId);

        var chamber = await _store.GetChamberAsync(chamberId, ct).ConfigureAwait(false);
        if (chamber is null)
        {
            return null;
        }

        if (chamber.Status == ChamberStatus.Burned)
        {
            return chamber;
        }

        var effectiveReason = string.IsNullOrWhiteSpace(reason) ? "Manual chamber burn" : reason;
        var normalizedActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor;

        var isSimulated = IsDryRun ||
                          chamber.ContainerId.StartsWith("kasm-dryrun-", StringComparison.OrdinalIgnoreCase) ||
                          chamber.ContainerId.StartsWith("dryrun-", StringComparison.OrdinalIgnoreCase);

        if (!isSimulated)
        {
            await TryDestroyKasmSessionAsync(chamber.ContainerId, chamber.ContainerName, ct)
                .ConfigureAwait(false);
        }

        var burnedChamber = chamber with
        {
            Status = ChamberStatus.Burned,
            BurnedAtUtc = DateTimeOffset.UtcNow,
            BurnReason = effectiveReason
        };

        await _store.SaveChamberAsync(burnedChamber, ct).ConfigureAwait(false);
        await TryUpdateCaseChamberStateAsync(burnedChamber, ct).ConfigureAwait(false);

        var detailsJson = JsonSerializer.Serialize(
            new Dictionary<string, string>
            {
                ["provider"] = "KasmCE",
                ["caseId"] = burnedChamber.CaseId,
                ["kasmId"] = burnedChamber.ContainerId,
                ["reason"] = effectiveReason,
                ["dryRun"] = isSimulated ? "true" : "false"
            },
            OrchestratorJsonContext.Default.DictionaryStringString);

        await _store.AppendAuditAsync(
            actor: normalizedActor,
            actorRole: NineLivesRoles.DetonationOperator,
            authMethod: "Internal",
            sourceIp: "127.0.0.1",
            action: "chamber.burn",
            resourceType: "DetonationChamber",
            resourceId: burnedChamber.ChamberId,
            outcome: "Success",
            detailsJson: detailsJson,
            ct: ct).ConfigureAwait(false);

        _logger.LogInformation(
            "Burned Kasm CE detonation chamber {ChamberId} (kasm_id {KasmId}): {Reason}",
            burnedChamber.ChamberId,
            burnedChamber.ContainerId,
            effectiveReason);

        return burnedChamber;
    }

    public async Task<DetonationChamber?> QuarantineChamberAsync(
        string chamberId,
        string reason,
        string actor,
        bool terminateUpstreamSession = false,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(chamberId);

        var chamber = await _store.GetChamberAsync(chamberId, ct).ConfigureAwait(false);
        if (chamber is null)
        {
            return null;
        }

        if (chamber.Status == ChamberStatus.Burned)
        {
            throw new InvalidOperationException("Cannot quarantine a chamber that has already been burned.");
        }

        if (chamber.Status == ChamberStatus.Quarantined)
        {
            return chamber;
        }

        var effectiveReason = string.IsNullOrWhiteSpace(reason)
            ? "Administrator quarantined workspace for containment"
            : reason.Trim();
        var normalizedActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor;

        var isSimulated = IsDryRun ||
                          chamber.ContainerId.StartsWith("kasm-dryrun-", StringComparison.OrdinalIgnoreCase) ||
                          chamber.ContainerId.StartsWith("dryrun-", StringComparison.OrdinalIgnoreCase);

        if (!isSimulated && terminateUpstreamSession)
        {
            await TryDestroyKasmSessionAsync(chamber.ContainerId, chamber.ContainerName, ct)
                .ConfigureAwait(false);
        }

        var quarantinedChamber = chamber with
        {
            Status = ChamberStatus.Quarantined,
            QuarantinedAtUtc = DateTimeOffset.UtcNow,
            QuarantinedBy = normalizedActor,
            QuarantineReason = effectiveReason
        };

        await _store.SaveChamberAsync(quarantinedChamber, ct).ConfigureAwait(false);
        await TryUpdateCaseChamberStateAsync(quarantinedChamber, ct).ConfigureAwait(false);

        var detailsJson = JsonSerializer.Serialize(
            new Dictionary<string, string>
            {
                ["provider"] = "KasmCE",
                ["caseId"] = quarantinedChamber.CaseId,
                ["kasmId"] = quarantinedChamber.ContainerId,
                ["reason"] = effectiveReason,
                ["terminateUpstreamSession"] = terminateUpstreamSession ? "true" : "false",
                ["dryRun"] = isSimulated ? "true" : "false"
            },
            OrchestratorJsonContext.Default.DictionaryStringString);

        await _store.AppendAuditAsync(
            actor: normalizedActor,
            actorRole: NineLivesRoles.PlatformAdmin,
            authMethod: "Internal",
            sourceIp: "127.0.0.1",
            action: "chamber.quarantine",
            resourceType: "DetonationChamber",
            resourceId: quarantinedChamber.ChamberId,
            outcome: "Success",
            detailsJson: detailsJson,
            ct: ct).ConfigureAwait(false);

        _logger.LogWarning(
            "Quarantined Kasm CE detonation chamber {ChamberId} (kasm_id {KasmId}) by {Actor}: {Reason}",
            quarantinedChamber.ChamberId,
            quarantinedChamber.ContainerId,
            normalizedActor,
            effectiveReason);

        return quarantinedChamber;
    }

    public async Task<DetonationChamber?> ReleaseChamberAsync(
        string chamberId,
        string reason,
        string actor,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(chamberId);

        var chamber = await _store.GetChamberAsync(chamberId, ct).ConfigureAwait(false);
        if (chamber is null)
        {
            return null;
        }

        if (chamber.Status != ChamberStatus.Quarantined)
        {
            throw new InvalidOperationException("Only quarantined chambers can be released back to running state.");
        }

        if (chamber.ExpiresAtUtc <= DateTimeOffset.UtcNow)
        {
            throw new InvalidOperationException("Cannot release an expired chamber; burn it instead.");
        }

        var effectiveReason = string.IsNullOrWhiteSpace(reason)
            ? "Administrator released workspace from quarantine"
            : reason.Trim();
        var normalizedActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor;

        var releasedChamber = chamber with
        {
            Status = ChamberStatus.Running,
            QuarantinedAtUtc = null,
            QuarantinedBy = null,
            QuarantineReason = null
        };

        await _store.SaveChamberAsync(releasedChamber, ct).ConfigureAwait(false);
        await TryUpdateCaseChamberStateAsync(releasedChamber, ct).ConfigureAwait(false);

        var detailsJson = JsonSerializer.Serialize(
            new Dictionary<string, string>
            {
                ["provider"] = "KasmCE",
                ["caseId"] = releasedChamber.CaseId,
                ["kasmId"] = releasedChamber.ContainerId,
                ["reason"] = effectiveReason
            },
            OrchestratorJsonContext.Default.DictionaryStringString);

        await _store.AppendAuditAsync(
            actor: normalizedActor,
            actorRole: NineLivesRoles.PlatformAdmin,
            authMethod: "Internal",
            sourceIp: "127.0.0.1",
            action: "chamber.quarantine.released",
            resourceType: "DetonationChamber",
            resourceId: releasedChamber.ChamberId,
            outcome: "Success",
            detailsJson: detailsJson,
            ct: ct).ConfigureAwait(false);

        _logger.LogInformation(
            "Released Kasm CE detonation chamber {ChamberId} from quarantine by {Actor}: {Reason}",
            releasedChamber.ChamberId,
            normalizedActor,
            effectiveReason);

        return releasedChamber;
    }

    public async Task<int> ReapExpiredChambersAsync(CancellationToken ct = default)
    {
        var activeChambers = await _store.ListChambersAsync(activeOnly: true, ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        var reapedCount = 0;

        foreach (var chamber in activeChambers)
        {
            if (chamber.ExpiresAtUtc > now)
            {
                continue;
            }

            try
            {
                await BurnChamberAsync(
                    chamber.ChamberId,
                    "TTL expired: Kasm session burned automatically",
                    "system:chamber-reaper",
                    ct).ConfigureAwait(false);
                reapedCount++;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(
                    ex,
                    "Failed to reap expired Kasm chamber {ChamberId} (expired at {ExpiresAtUtc})",
                    chamber.ChamberId,
                    chamber.ExpiresAtUtc);
            }
        }

        return reapedCount;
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

    private async Task<string> ResolveImageIdAsync(NekoBrowserProfile profile, CancellationToken ct)
    {
        var configured = profile switch
        {
            NekoBrowserProfile.Firefox => _options.FirefoxImageId,
            NekoBrowserProfile.Chromium => _options.ChromiumImageId,
            NekoBrowserProfile.TorBrowser => _options.TorImageId,
            _ => _options.FirefoxImageId
        };

        if (!string.IsNullOrWhiteSpace(configured))
        {
            return configured.Trim();
        }

        var images = await GetCatalogImagesAsync(ct).ConfigureAwait(false);
        string[] keywords = profile switch
        {
            NekoBrowserProfile.Firefox => ["firefox"],
            NekoBrowserProfile.Chromium => ["chromium", "chrome", "brave"],
            NekoBrowserProfile.TorBrowser => ["tor-browser", "tor browser", "tor"],
            _ => ["firefox"]
        };

        foreach (var keyword in keywords)
        {
            var match = images.FirstOrDefault(img =>
                img.Enabled &&
                !string.IsNullOrWhiteSpace(img.ImageId) &&
                (ContainsIgnoreCase(img.FriendlyName, keyword) || ContainsIgnoreCase(img.Name, keyword)));

            if (match is not null)
            {
                return match.ImageId!;
            }
        }

        throw new InvalidOperationException(
            $"No enabled Kasm Workspaces image matched browser profile '{profile}'. Configure Kasm:{profile}ImageId or enable the image in Kasm Workspaces.");
    }

    private async Task<IReadOnlyList<KasmImageDto>> GetCatalogImagesAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        if (_cachedImages is not null && now < _cachedImagesExpiresUtc)
        {
            return _cachedImages;
        }

        var client = CreateKasmHttpClient();
        var payload = new KasmAuthRequest
        {
            ApiKey = _options.ApiKey,
            ApiKeySecret = _options.ApiKeySecret
        };

        using var content = CreateBufferedJsonContent(payload, OrchestratorJsonContext.Default.KasmAuthRequest);
        using var response = await client.PostAsync("api/public/get_images", content, ct).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new InvalidOperationException(
                $"Kasm Workspaces get_images failed (HTTP {(int)response.StatusCode}): {body}");
        }

        var parsed = await response.Content.ReadFromJsonAsync(
            OrchestratorJsonContext.Default.KasmGetImagesResponse,
            ct).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(parsed?.ErrorMessage))
        {
            throw new InvalidOperationException($"Kasm Workspaces get_images error: {parsed.ErrorMessage}");
        }

        _cachedImages = parsed?.Images ?? [];
        _cachedImagesExpiresUtc = now.Add(ImageCacheTtl);
        return _cachedImages;
    }

    private async Task<KasmRequestSessionResponse> RequestKasmSessionAsync(
        string chamberId,
        string caseId,
        string imageId,
        string? targetUrl,
        CancellationToken ct)
    {
        var client = CreateKasmHttpClient();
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

        using var content = CreateBufferedJsonContent(request, OrchestratorJsonContext.Default.KasmRequestSessionPayload);
        using var response = await client.PostAsync("api/public/request_kasm", content, ct).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new InvalidOperationException(
                $"Kasm Workspaces request_kasm failed (HTTP {(int)response.StatusCode}): {body}");
        }

        var parsed = await response.Content.ReadFromJsonAsync(
            OrchestratorJsonContext.Default.KasmRequestSessionResponse,
            ct).ConfigureAwait(false);

        if (parsed is null || !string.IsNullOrWhiteSpace(parsed.ErrorMessage))
        {
            throw new InvalidOperationException(
                $"Kasm Workspaces rejected session launch: {parsed?.ErrorMessage ?? "Empty response"}");
        }

        if (string.IsNullOrWhiteSpace(parsed.KasmId))
        {
            throw new InvalidOperationException("Kasm Workspaces returned an empty kasm_id.");
        }

        return parsed;
    }

    private async Task WaitUntilRunningAsync(string kasmId, string? userId, CancellationToken ct)
    {
        var timeoutSec = Math.Clamp(_options.PollReadyTimeoutSeconds, 1, 180);
        var pollDelayMs = Math.Clamp(_options.PollIntervalMs, 100, 5000);
        var deadline = DateTimeOffset.UtcNow.AddSeconds(timeoutSec);
        var client = CreateKasmHttpClient();

        while (DateTimeOffset.UtcNow < deadline)
        {
            var payload = new KasmStatusRequest
            {
                ApiKey = _options.ApiKey,
                ApiKeySecret = _options.ApiKeySecret,
                KasmId = kasmId,
                UserId = string.IsNullOrWhiteSpace(userId) ? null : userId
            };

            using var content = CreateBufferedJsonContent(payload, OrchestratorJsonContext.Default.KasmStatusRequest);
            using var response = await client.PostAsync("api/public/get_kasm_status", content, ct).ConfigureAwait(false);

            if (response.IsSuccessStatusCode)
            {
                var status = await response.Content.ReadFromJsonAsync(
                    OrchestratorJsonContext.Default.KasmStatusResponse,
                    ct).ConfigureAwait(false);

                var opStatus = status?.Kasm?.OperationalStatus ?? status?.OperationalStatus;
                if (string.Equals(opStatus, "running", StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }

                if (string.Equals(opStatus, "failed", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(opStatus, "stopped", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(opStatus, "deleting", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        $"Kasm session '{kasmId}' entered terminal state '{opStatus}' before becoming ready.");
                }
            }

            await Task.Delay(pollDelayMs, ct).ConfigureAwait(false);
        }

        _logger.LogWarning(
            "Timed out waiting {TimeoutSeconds}s for Kasm session {KasmId} to report running; returning session handle.",
            timeoutSec,
            kasmId);
    }

    private async Task TryDestroyKasmSessionAsync(string kasmId, string? userId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(_options.ApiKey) || string.IsNullOrWhiteSpace(_options.ApiKeySecret))
        {
            return;
        }

        try
        {
            var client = CreateKasmHttpClient();
            var payload = new KasmDestroyRequest
            {
                ApiKey = _options.ApiKey,
                ApiKeySecret = _options.ApiKeySecret,
                KasmId = kasmId,
                UserId = string.IsNullOrWhiteSpace(userId) ? null : userId,
                Force = true
            };

            using var content = CreateBufferedJsonContent(payload, OrchestratorJsonContext.Default.KasmDestroyRequest);
            using var response = await client.PostAsync("api/public/destroy_kasm", content, ct).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode && response.StatusCode != HttpStatusCode.NotFound)
            {
                var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                _logger.LogWarning(
                    "Kasm destroy_kasm for session {KasmId} returned HTTP {StatusCode}: {Body}",
                    kasmId,
                    (int)response.StatusCode,
                    body);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Failed to call Kasm destroy_kasm for session {KasmId}.", kasmId);
        }
    }

    private async Task TryUpdateCaseChamberStateAsync(DetonationChamber updatedChamber, CancellationToken ct)
    {
        try
        {
            var existingCase = await _store.GetCaseAsync(updatedChamber.CaseId, ct).ConfigureAwait(false);
            if (existingCase is null)
            {
                return;
            }

            var updatedChambers = new List<DetonationChamber>(existingCase.Chambers.Count);
            var replaced = false;
            foreach (var c in existingCase.Chambers)
            {
                if (string.Equals(c.ChamberId, updatedChamber.ChamberId, StringComparison.Ordinal))
                {
                    updatedChambers.Add(updatedChamber);
                    replaced = true;
                }
                else
                {
                    updatedChambers.Add(c);
                }
            }

            if (!replaced)
            {
                updatedChambers.Add(updatedChamber);
            }

            var updatedCase = existingCase with
            {
                Chambers = updatedChambers,
                UpdatedAtUtc = DateTimeOffset.UtcNow
            };

            await _store.SaveCaseAsync(updatedCase, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(
                ex,
                "Failed to sync burned Kasm chamber {ChamberId} back onto parent case {CaseId}.",
                updatedChamber.ChamberId,
                updatedChamber.CaseId);
        }
    }

    private static ByteArrayContent CreateBufferedJsonContent<T>(
        T value,
        System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo)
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

    public void Dispose()
    {
        _allocationLock.Dispose();
    }
}
