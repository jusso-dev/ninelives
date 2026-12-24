using System.Globalization;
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
/// Provisions and destroys ephemeral isolated browser chambers via the
/// Kasm Workspaces Community Edition Developer API (<c>/api/public/request_kasm</c>,
/// <c>/api/public/get_kasm_status</c>, <c>/api/public/destroy_kasm</c>, <c>/api/public/get_images</c>).
/// </summary>
public sealed class KasmChamberOrchestrator : INekoChamberOrchestrator, IDisposable
{
    private static readonly TimeSpan ImageCacheTtl = TimeSpan.FromMinutes(5);

    // For the calls before and after the wait, each of which has its own time limit
    private static readonly TimeSpan LaunchGrace = TimeSpan.FromMinutes(3);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly KasmOptions _options;
    private readonly NekoOptions _legacyOptions;
    private readonly IAuditAndCaseStore _store;
    private readonly ISsrfGuard _ssrfGuard;
    private readonly ILogger<KasmChamberOrchestrator> _logger;
    private readonly SemaphoreSlim _allocationLock = new(1, 1);
    private readonly KeyedLocks _transitions = new();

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

    private TimeSpan PollReadyTimeout => TimeSpan.FromSeconds(Math.Clamp(_options.PollReadyTimeoutSeconds, 1, 180));

    private bool IsDryRun =>
        _options.DryRunMode ||
        (_legacyOptions.DryRunMode && string.IsNullOrWhiteSpace(_options.ApiKey));

    public async Task<DetonationChamber> LaunchChamberAsync(
        string caseId,
        string? targetUrl,
        string? sampleSha256,
        NekoBrowserProfile profile,
        int? ttlMinutes,
        AuditActor actor,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(caseId);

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
            if (ssrfResult.HostNotFound)
            {
                throw new InvalidOperationException($"The target cannot be opened. {ssrfResult.Reason}");
            }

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
                    actor: actor.Name,
                    actorRole: actor.Role,
                    authMethod: actor.AuthMethod,
                    sourceIp: actor.SourceIp,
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
                ct.ThrowIfCancellationRequested();

                // Not cancellable: abandoning the call after Kasm accepts it would leave a session we have no ID for.
                KasmRequestSessionResponse session;
                try
                {
                    session = await RequestKasmSessionAsync(chamberId, caseId, imageId, targetUrl, CancellationToken.None).ConfigureAwait(false);
                }
                catch (UpstreamServiceException ex) when (ex.InnerException is OperationCanceledException or JsonException or HttpRequestException { HttpRequestError: HttpRequestError.ResponseEnded })
                {
                    // Without an answer there is no ID to end the session with, so all we can do is tell someone
                    await AuditFailedLaunchAsync(
                        chamberId, caseId, "unknown", actor,
                        $"{ex.Message} Kasm may have started the session. Look there for one with NINELIVES_CHAMBER_ID={chamberId} and delete it.").ConfigureAwait(false);
                    throw;
                }

                kasmSessionId = session.KasmId!;
                kasmUserId = !string.IsNullOrWhiteSpace(session.UserId)
                    ? session.UserId!
                    : _options.DefaultUserId.Trim();

                accessUrl = BuildFullAccessUrl(session.KasmUrl ?? $"/#/connect/kasm/{kasmSessionId}/{kasmUserId}/{session.SessionToken}");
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
                Status: IsDryRun ? ChamberStatus.Running : ChamberStatus.Provisioning,
                CreatedBy: actor.Name,
                CreatedAtUtc: createdAtUtc,
                ExpiresAtUtc: expiresAtUtc);

            // Stored before the session is ready, so that it is still tracked and ended if NineLives stops meanwhile
            try
            {
                await _store.SaveChamberAsync(chamber, CancellationToken.None).ConfigureAwait(false);
            }
            catch when (!IsDryRun)
            {
                // An untracked session would never be reaped.
                await TryDestroyKasmSessionAsync(kasmSessionId, kasmUserId).ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            _allocationLock.Release();
        }

        if (chamber.Status == ChamberStatus.Provisioning)
        {
            chamber = await FinishLaunchAsync(chamber, actor, ct).ConfigureAwait(false);
        }

        await ChamberCaseLink.SyncAsync(_store, chamber, _logger).ConfigureAwait(false);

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
            actor: actor.Name,
            actorRole: actor.Role,
            authMethod: actor.AuthMethod,
            sourceIp: actor.SourceIp,
            action: "chamber.launch",
            resourceType: "DetonationChamber",
            resourceId: chamber.ChamberId,
            outcome: "Success",
            detailsJson: detailsJson,
            ct: ct).ConfigureAwait(false);

        return chamber;
    }

    /// <summary>Waits until the session is ready. Others may burn or quarantine the chamber in the meantime.</summary>
    private async Task<DetonationChamber> FinishLaunchAsync(DetonationChamber chamber, AuditActor actor, CancellationToken ct)
    {
        string? currentKasmUrl;
        try
        {
            currentKasmUrl = await WaitUntilRunningAsync(chamber.ContainerId, chamber.ContainerName, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await AbandonLaunchAsync(chamber, actor, ex is OperationCanceledException ? "The caller stopped waiting." : ex.Message).ConfigureAwait(false);
            throw;
        }

        using var transition = await _transitions.AcquireAsync(chamber.ChamberId, CancellationToken.None).ConfigureAwait(false);
        var current = await _store.GetChamberAsync(chamber.ChamberId, CancellationToken.None).ConfigureAwait(false) ?? chamber;
        if (HasEnded(current))
        {
            throw new InvalidOperationException("The chamber was burned while it was starting.");
        }

        var ready = current with
        {
            Status = current.Status == ChamberStatus.Provisioning ? ChamberStatus.Running : current.Status,

            // Every status call issues a new session token, so the link from request_kasm is stale after polling.
            AccessUrl = currentKasmUrl is null ? current.AccessUrl : BuildFullAccessUrl(currentKasmUrl)
        };
        await _store.SaveChamberAsync(ready, CancellationToken.None).ConfigureAwait(false);
        return ready;
    }

    /// <summary>An administrator can also hold a chamber that is still starting, and release it again.</summary>
    private static bool HasEnded(DetonationChamber chamber) =>
        chamber.Status is not (ChamberStatus.Provisioning or ChamberStatus.Running or ChamberStatus.Quarantined);

    private async Task AbandonLaunchAsync(DetonationChamber chamber, AuditActor actor, string reason)
    {
        using var transition = await _transitions.AcquireAsync(chamber.ChamberId, CancellationToken.None).ConfigureAwait(false);
        var current = await _store.GetChamberAsync(chamber.ChamberId, CancellationToken.None).ConfigureAwait(false);
        if (current is null || HasEnded(current))
        {
            return;
        }

        DetonationChamber ended;
        if (await TryDestroyKasmSessionAsync(chamber.ContainerId, chamber.ContainerName).ConfigureAwait(false))
        {
            ended = current with { Status = ChamberStatus.Failed, BurnedAtUtc = DateTimeOffset.UtcNow, BurnReason = reason };
            await _store.SaveChamberAsync(ended, CancellationToken.None).ConfigureAwait(false);
        }
        else
        {
            ended = await ChamberTeardown.RecordFailureAsync(_store, current, "KasmCE", reason, actor).ConfigureAwait(false);
        }

        await ChamberCaseLink.SyncAsync(_store, ended, _logger).ConfigureAwait(false);
        await AuditFailedLaunchAsync(chamber.ChamberId, chamber.CaseId, chamber.ContainerId, actor, reason).ConfigureAwait(false);
    }

    private Task<AuditEntry> AuditFailedLaunchAsync(string chamberId, string caseId, string kasmId, AuditActor actor, string reason) =>
        _store.AppendAuditAsync(
            actor: actor.Name,
            actorRole: actor.Role,
            authMethod: actor.AuthMethod,
            sourceIp: actor.SourceIp,
            action: "chamber.launch",
            resourceType: "DetonationChamber",
            resourceId: chamberId,
            outcome: "Failed",
            detailsJson: JsonSerializer.Serialize(
                new Dictionary<string, string> { ["provider"] = "KasmCE", ["caseId"] = caseId, ["kasmId"] = kasmId, ["reason"] = reason },
                OrchestratorJsonContext.Default.DictionaryStringString));

    public async Task<DetonationChamber?> BurnChamberAsync(
        string chamberId,
        string reason,
        AuditActor actor,
        CancellationToken ct = default)
    {
        using var transition = await _transitions.AcquireAsync(chamberId, ct).ConfigureAwait(false);
        var chamber = await _store.GetChamberAsync(chamberId, ct).ConfigureAwait(false);
        if (chamber is null)
        {
            return null;
        }

        if (chamber.Status == ChamberStatus.Burned)
        {
            return chamber;
        }

        // From here on, finish even if the caller disconnects; stopping half-way would leave state and upstream apart.
        ct = CancellationToken.None;

        var effectiveReason = string.IsNullOrWhiteSpace(reason) ? "Manual chamber burn" : reason;

        var isSimulated = IsDryRun ||
                          chamber.ContainerId.StartsWith("kasm-dryrun-", StringComparison.OrdinalIgnoreCase) ||
                          chamber.ContainerId.StartsWith("dryrun-", StringComparison.OrdinalIgnoreCase);

        if (!isSimulated && !chamber.UpstreamTerminated &&
            !await TryDestroyKasmSessionAsync(chamber.ContainerId, chamber.ContainerName).ConfigureAwait(false))
        {
            var terminating = await ChamberTeardown
                .RecordFailureAsync(_store, chamber, "KasmCE", effectiveReason, actor)
                .ConfigureAwait(false);
            await ChamberCaseLink.SyncAsync(_store, terminating, _logger).ConfigureAwait(false);
            throw ChamberTeardown.Failure(terminating);
        }

        var burnedChamber = chamber with
        {
            Status = ChamberStatus.Burned,
            BurnedAtUtc = DateTimeOffset.UtcNow,
            BurnReason = effectiveReason
        };

        await _store.SaveChamberAsync(burnedChamber, ct).ConfigureAwait(false);
        await ChamberCaseLink.SyncAsync(_store, burnedChamber, _logger).ConfigureAwait(false);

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
            actor: actor.Name,
            actorRole: actor.Role,
            authMethod: actor.AuthMethod,
            sourceIp: actor.SourceIp,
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
        AuditActor actor,
        bool terminateUpstreamSession = false,
        CancellationToken ct = default)
    {
        using var transition = await _transitions.AcquireAsync(chamberId, ct).ConfigureAwait(false);
        var chamber = await _store.GetChamberAsync(chamberId, ct).ConfigureAwait(false);
        if (chamber is null)
        {
            return null;
        }

        if (chamber.Status is not (ChamberStatus.Running or ChamberStatus.Provisioning or ChamberStatus.Quarantined))
        {
            throw new InvalidOperationException(
                $"Cannot quarantine a chamber that is already {chamber.Status.ToString().ToLowerInvariant()}.");
        }

        // An existing hold can still be escalated to terminate the upstream session.
        if (chamber.Status == ChamberStatus.Quarantined && (!terminateUpstreamSession || chamber.UpstreamTerminated))
        {
            return chamber;
        }

        // From here on, finish even if the caller disconnects; stopping half-way would leave state and upstream apart.
        ct = CancellationToken.None;

        var effectiveReason = string.IsNullOrWhiteSpace(reason)
            ? "Administrator quarantined workspace for containment"
            : reason.Trim();

        var isSimulated = IsDryRun ||
                          chamber.ContainerId.StartsWith("kasm-dryrun-", StringComparison.OrdinalIgnoreCase) ||
                          chamber.ContainerId.StartsWith("dryrun-", StringComparison.OrdinalIgnoreCase);

        var upstreamTerminated = terminateUpstreamSession;
        string? rotatedAccessUrl = null;
        string? warning = null;
        if (!isSimulated)
        {
            upstreamTerminated = terminateUpstreamSession &&
                                 await TryDestroyKasmSessionAsync(chamber.ContainerId, chamber.ContainerName).ConfigureAwait(false);
            if (!upstreamTerminated)
            {
                rotatedAccessUrl = await TryRotateAccessUrlAsync(chamber).ConfigureAwait(false);
                warning = rotatedAccessUrl is null
                    ? "Kasm did not confirm the hold, so a session that is already open may still work. Burn the chamber to end it."
                    : terminateUpstreamSession ? "Kasm did not end the session, but its earlier link no longer works." : null;
            }
        }

        var quarantinedChamber = chamber with
        {
            Status = ChamberStatus.Quarantined,
            AccessUrl = rotatedAccessUrl ?? chamber.AccessUrl,
            QuarantinedAtUtc = chamber.QuarantinedAtUtc ?? DateTimeOffset.UtcNow,
            QuarantinedBy = chamber.QuarantinedBy ?? actor.Name,
            QuarantineReason = chamber.QuarantineReason ?? effectiveReason,
            UpstreamTerminated = upstreamTerminated,
            QuarantineWarning = warning
        };

        await _store.SaveChamberAsync(quarantinedChamber, ct).ConfigureAwait(false);
        await ChamberCaseLink.SyncAsync(_store, quarantinedChamber, _logger).ConfigureAwait(false);

        var detailsJson = JsonSerializer.Serialize(
            new Dictionary<string, string>
            {
                ["provider"] = "KasmCE",
                ["caseId"] = quarantinedChamber.CaseId,
                ["kasmId"] = quarantinedChamber.ContainerId,
                ["reason"] = effectiveReason,
                ["terminateUpstreamSession"] = terminateUpstreamSession ? "true" : "false",
                ["upstreamTerminated"] = quarantinedChamber.UpstreamTerminated ? "true" : "false",
                ["accessLinkRotated"] = rotatedAccessUrl is not null ? "true" : "false",
                ["warning"] = warning ?? string.Empty,
                ["dryRun"] = isSimulated ? "true" : "false"
            },
            OrchestratorJsonContext.Default.DictionaryStringString);

        await _store.AppendAuditAsync(
            actor: actor.Name,
            actorRole: actor.Role,
            authMethod: actor.AuthMethod,
            sourceIp: actor.SourceIp,
            action: "chamber.quarantine",
            resourceType: "DetonationChamber",
            resourceId: quarantinedChamber.ChamberId,
            outcome: warning is null ? "Success" : "Degraded",
            detailsJson: detailsJson,
            ct: ct).ConfigureAwait(false);

        _logger.LogWarning(
            "Quarantined Kasm CE detonation chamber {ChamberId} (kasm_id {KasmId}) by {Actor}: {Reason}",
            quarantinedChamber.ChamberId,
            quarantinedChamber.ContainerId,
            actor.Name,
            effectiveReason);

        return quarantinedChamber;
    }

    public async Task<DetonationChamber?> ReleaseChamberAsync(
        string chamberId,
        string reason,
        AuditActor actor,
        CancellationToken ct = default)
    {
        using var transition = await _transitions.AcquireAsync(chamberId, ct).ConfigureAwait(false);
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

        if (chamber.UpstreamTerminated)
        {
            throw new InvalidOperationException("Cannot release a chamber whose upstream session was terminated; burn it instead.");
        }

        // From here on, finish even if the caller disconnects; stopping half-way would leave state and upstream apart.
        ct = CancellationToken.None;

        var effectiveReason = string.IsNullOrWhiteSpace(reason)
            ? "Administrator released workspace from quarantine"
            : reason.Trim();

        var releasedChamber = chamber with
        {
            Status = ChamberStatus.Running,
            QuarantinedAtUtc = null,
            QuarantinedBy = null,
            QuarantineReason = null,
            QuarantineWarning = null
        };

        await _store.SaveChamberAsync(releasedChamber, ct).ConfigureAwait(false);
        await ChamberCaseLink.SyncAsync(_store, releasedChamber, _logger).ConfigureAwait(false);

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
            actor: actor.Name,
            actorRole: actor.Role,
            authMethod: actor.AuthMethod,
            sourceIp: actor.SourceIp,
            action: "chamber.quarantine.released",
            resourceType: "DetonationChamber",
            resourceId: releasedChamber.ChamberId,
            outcome: "Success",
            detailsJson: detailsJson,
            ct: ct).ConfigureAwait(false);

        _logger.LogInformation(
            "Released Kasm CE detonation chamber {ChamberId} from quarantine by {Actor}: {Reason}",
            releasedChamber.ChamberId,
            actor.Name,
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
            // Nothing waits for this session any more, for example because NineLives was restarted.
            var launchInterrupted = chamber.Status == ChamberStatus.Provisioning &&
                                    now - chamber.CreatedAtUtc > PollReadyTimeout + LaunchGrace;

            // Terminating chambers are burns whose upstream teardown failed; keep retrying regardless of TTL.
            if (chamber.ExpiresAtUtc > now && chamber.Status != ChamberStatus.Terminating && !launchInterrupted)
            {
                continue;
            }

            try
            {
                await BurnChamberAsync(
                    chamber.ChamberId,
                    chamber.Status == ChamberStatus.Terminating && chamber.BurnReason is not null
                        ? chamber.BurnReason
                        : launchInterrupted
                            ? "The launch was interrupted before the session was ready"
                            : "TTL expired: Kasm session burned automatically",
                    AuditActor.System("chamber-reaper"),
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
            throw new InvalidOperationException("Kasm Workspaces returned an empty kasm_id.");
        }

        return parsed;
    }

    /// <summary>Polls until the session is running and returns the most recent link Kasm issued, if any.</summary>
    private async Task<string?> WaitUntilRunningAsync(string kasmId, string? userId, CancellationToken ct)
    {
        var pollDelayMs = Math.Clamp(_options.PollIntervalMs, 100, 5000);
        var deadline = DateTimeOffset.UtcNow + PollReadyTimeout;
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

        _logger.LogWarning(
            "Timed out waiting {TimeoutSeconds}s for Kasm session {KasmId} to report running; returning session handle.",
            PollReadyTimeout.TotalSeconds,
            kasmId);
        return latestKasmUrl;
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

    /// <summary>
    /// Kasm issues a new session token on every status call and invalidates the previous link, which cuts off
    /// links handed out before a quarantine. The new link is stored for release and is never returned to callers.
    /// </summary>
    private async Task<string?> TryRotateAccessUrlAsync(DetonationChamber chamber)
    {
        try
        {
            var status = await GetKasmStatusAsync(chamber.ContainerId, chamber.ContainerName, CancellationToken.None)
                .ConfigureAwait(false);
            return NullIfBlank(status?.KasmUrl) is { } url ? BuildFullAccessUrl(url) : null;
        }
        catch (UpstreamServiceException ex)
        {
            _logger.LogWarning(
                ex,
                "Could not rotate the Kasm link for quarantined chamber {ChamberId}; terminate the upstream session if it must be cut off.",
                chamber.ChamberId);
            return null;
        }
    }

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

    public void Dispose()
    {
        _allocationLock.Dispose();
        _transitions.Dispose();
    }
}
