using System.Collections.Concurrent;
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

namespace NineLives.Orchestrator.Neko;

public sealed class NekoChamberOrchestrator : INekoChamberOrchestrator, IDisposable
{
    private const string DockerApiVersionPrefix = "/v1.47";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly NekoOptions _options;
    private readonly IAuditAndCaseStore _store;
    private readonly ISsrfGuard _ssrfGuard;
    private readonly ILogger<NekoChamberOrchestrator> _logger;
    private readonly SemaphoreSlim _allocationLock = new(1, 1);
    private readonly ChamberTransitionLocks _transitions = new();
    private readonly ConcurrentDictionary<string, string> _ephemeralRoomPasswords = new(StringComparer.Ordinal);

    public string? TryGetEphemeralRoomPassword(string chamberId)
    {
        return _ephemeralRoomPasswords.TryGetValue(chamberId, out var pwd) ? pwd : null;
    }

    public NekoChamberOrchestrator(
        IHttpClientFactory httpClientFactory,
        IOptions<NekoOptions> options,
        IAuditAndCaseStore store,
        ISsrfGuard ssrfGuard,
        ILogger<NekoChamberOrchestrator> logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _store = store;
        _ssrfGuard = ssrfGuard;
        _logger = logger;
    }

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

        // Validate target URL against SSRF guard before allocating any resources or containers.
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
            if (activeChambers.Count >= _options.MaxConcurrentChambers)
            {
                throw new InvalidOperationException(
                    $"Maximum concurrent detonation chambers ({_options.MaxConcurrentChambers}) reached. Burn an existing chamber before launching another.");
            }

            var (udpStart, udpEnd) = AllocateUdpPortBlock(activeChambers);
            var chamberId = $"chm-{Guid.NewGuid():N}"[..16];
            var containerName = $"ninelives-{chamberId}";
            var createdAtUtc = DateTimeOffset.UtcNow;
            var expiresAtUtc = createdAtUtc.AddMinutes(effectiveTtlMinutes);

            var adminPassword = GenerateEphemeralPassword();
            var userPassword = GenerateEphemeralPassword();
            var roomPasswordHash = ComputeSha256Hex(adminPassword);

            var containerSpec = BuildHardenedContainerSpec(
                chamberId,
                caseId,
                profile,
                targetUrl,
                udpStart,
                udpEnd,
                adminPassword,
                userPassword,
                normalizedActor,
                expiresAtUtc);

            string containerId;
            string internalEndpoint;

            if (_options.DryRunMode)
            {
                containerId = $"dryrun-{Guid.NewGuid():N}";
                internalEndpoint = $"http://{containerName}:8080";
                _logger.LogInformation(
                    "DryRunMode active: simulated Neko chamber {ChamberId} ({Profile}) for case {CaseId}, UDP {UdpStart}-{UdpEnd}",
                    chamberId,
                    profile,
                    caseId,
                    udpStart,
                    udpEnd);
            }
            else
            {
                ct.ThrowIfCancellationRequested();
                (containerId, internalEndpoint) = await CreateAndStartDockerContainerAsync(
                    containerName,
                    containerSpec,
                    ct).ConfigureAwait(false);
            }

            var publicBase = _options.PublicBaseUrl.TrimEnd('/');
            var accessUrl = $"{publicBase}/{chamberId}/";
            _ephemeralRoomPasswords[chamberId] = adminPassword;

            chamber = new DetonationChamber(
                ChamberId: chamberId,
                CaseId: caseId,
                ContainerId: containerId,
                ContainerName: containerName,
                BrowserProfile: profile,
                TargetUrl: targetUrl,
                SampleSha256: sampleSha256,
                AllocatedUdpStart: udpStart,
                AllocatedUdpEnd: udpEnd,
                InternalEndpoint: internalEndpoint,
                AccessUrl: accessUrl,
                RoomPasswordHash: roomPasswordHash,
                Status: ChamberStatus.Running,
                CreatedBy: normalizedActor,
                CreatedAtUtc: createdAtUtc,
                ExpiresAtUtc: expiresAtUtc);

            try
            {
                await _store.SaveChamberAsync(chamber, CancellationToken.None).ConfigureAwait(false);
            }
            catch when (!_options.DryRunMode)
            {
                // An untracked container would never be reaped.
                await TryRemoveDockerContainerAsync(containerId).ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            _allocationLock.Release();
        }

        var detailsJson = JsonSerializer.Serialize(
            new Dictionary<string, string>
            {
                ["caseId"] = caseId,
                ["containerId"] = chamber.ContainerId,
                ["profile"] = chamber.BrowserProfile.ToString(),
                ["udpRange"] = $"{chamber.AllocatedUdpStart}-{chamber.AllocatedUdpEnd}",
                ["expiresAtUtc"] = chamber.ExpiresAtUtc.ToString("O", CultureInfo.InvariantCulture),
                ["dryRun"] = _options.DryRunMode ? "true" : "false"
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
        var normalizedActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor;

        var isSimulated = _options.DryRunMode ||
                          chamber.ContainerId.StartsWith("dryrun-", StringComparison.OrdinalIgnoreCase);

        _ephemeralRoomPasswords.TryRemove(chamber.ChamberId, out _);

        if (!isSimulated && !chamber.UpstreamTerminated &&
            !await TryRemoveDockerContainerAsync(chamber.ContainerId).ConfigureAwait(false))
        {
            var terminating = await ChamberTeardown
                .RecordFailureAsync(_store, chamber, "NekoDocker", effectiveReason, normalizedActor)
                .ConfigureAwait(false);
            await TryUpdateCaseChamberStateAsync(terminating, ct).ConfigureAwait(false);
            throw ChamberTeardown.Failure(terminating);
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
                ["caseId"] = burnedChamber.CaseId,
                ["containerId"] = burnedChamber.ContainerId,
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
            "Burned Neko detonation chamber {ChamberId} (container {ContainerId}): {Reason}",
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
        var normalizedActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor;

        var isSimulated = _options.DryRunMode ||
                          chamber.ContainerId.StartsWith("dryrun-", StringComparison.OrdinalIgnoreCase);

        var upstreamTerminated = terminateUpstreamSession;
        if (!isSimulated)
        {
            upstreamTerminated = terminateUpstreamSession &&
                                 await TryRemoveDockerContainerAsync(chamber.ContainerId).ConfigureAwait(false);
            if (!upstreamTerminated)
            {
                await TryToggleDockerPauseAsync(chamber.ContainerId, pause: true, ct).ConfigureAwait(false);
            }
        }

        _ephemeralRoomPasswords.TryRemove(chamber.ChamberId, out _);

        var quarantinedChamber = chamber with
        {
            Status = ChamberStatus.Quarantined,
            QuarantinedAtUtc = chamber.QuarantinedAtUtc ?? DateTimeOffset.UtcNow,
            QuarantinedBy = chamber.QuarantinedBy ?? normalizedActor,
            QuarantineReason = chamber.QuarantineReason ?? effectiveReason,
            UpstreamTerminated = upstreamTerminated
        };

        await _store.SaveChamberAsync(quarantinedChamber, ct).ConfigureAwait(false);
        await TryUpdateCaseChamberStateAsync(quarantinedChamber, ct).ConfigureAwait(false);

        var detailsJson = JsonSerializer.Serialize(
            new Dictionary<string, string>
            {
                ["caseId"] = quarantinedChamber.CaseId,
                ["containerId"] = quarantinedChamber.ContainerId,
                ["reason"] = effectiveReason,
                ["terminateUpstreamSession"] = terminateUpstreamSession ? "true" : "false",
                ["upstreamTerminated"] = quarantinedChamber.UpstreamTerminated ? "true" : "false",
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

        return quarantinedChamber;
    }

    public async Task<DetonationChamber?> ReleaseChamberAsync(
        string chamberId,
        string reason,
        string actor,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(chamberId);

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
        var normalizedActor = string.IsNullOrWhiteSpace(actor) ? "system" : actor;

        var isSimulated = _options.DryRunMode ||
                          chamber.ContainerId.StartsWith("dryrun-", StringComparison.OrdinalIgnoreCase);

        if (!isSimulated)
        {
            await TryToggleDockerPauseAsync(chamber.ContainerId, pause: false, ct).ConfigureAwait(false);
        }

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
                ["caseId"] = releasedChamber.CaseId,
                ["containerId"] = releasedChamber.ContainerId,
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

        return releasedChamber;
    }

    public async Task<int> ReapExpiredChambersAsync(CancellationToken ct = default)
    {
        var activeChambers = await _store.ListChambersAsync(activeOnly: true, ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        var reapedCount = 0;

        foreach (var chamber in activeChambers)
        {
            // Terminating chambers are burns whose upstream teardown failed; keep retrying regardless of TTL.
            if (chamber.ExpiresAtUtc > now && chamber.Status != ChamberStatus.Terminating)
            {
                continue;
            }

            try
            {
                await BurnChamberAsync(
                    chamber.ChamberId,
                    chamber.Status == ChamberStatus.Terminating && chamber.BurnReason is not null
                        ? chamber.BurnReason
                        : "TTL expired: life burned automatically",
                    "system:chamber-reaper",
                    ct).ConfigureAwait(false);
                reapedCount++;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(
                    ex,
                    "Failed to reap expired detonation chamber {ChamberId} (expired at {ExpiresAtUtc})",
                    chamber.ChamberId,
                    chamber.ExpiresAtUtc);
            }
        }

        return reapedCount;
    }

    public DockerCreateContainerRequest BuildHardenedContainerSpec(
        string chamberId,
        string caseId,
        NekoBrowserProfile profile,
        string? targetUrl,
        int udpPortStart,
        int udpPortEnd,
        string adminPassword,
        string userPassword,
        string createdBy,
        DateTimeOffset expiresAtUtc)
    {
        if (targetUrl is not null && targetUrl.AsSpan().IndexOfAny('\r', '\n', '\0') >= 0)
        {
            throw new ArgumentException(
                "Target URL must not contain CR, LF, or NUL control characters.",
                nameof(targetUrl));
        }

        var image = profile switch
        {
            NekoBrowserProfile.Firefox => _options.FirefoxImage,
            NekoBrowserProfile.Chromium => _options.ChromiumImage,
            NekoBrowserProfile.TorBrowser => _options.TorImage,
            _ => _options.FirefoxImage
        };

        var env = new List<string>
        {
            "NEKO_DESKTOP_SCREEN=1920x1080@30",
            $"NEKO_WEBRTC_EPR={udpPortStart}-{udpPortEnd}",
            $"NEKO_WEBRTC_NAT1TO1={_options.WebRtcNat1To1}",
            "NEKO_MEMBER_PROVIDER=multiuser",
            $"NEKO_MEMBER_MULTIUSER_ADMIN_PASSWORD={adminPassword}",
            $"NEKO_MEMBER_MULTIUSER_USER_PASSWORD={userPassword}",
            "NEKO_SERVER_BIND=0.0.0.0:8080",
            "NEKO_SERVER_PROXY=true",
            $"NEKO_SERVER_PATH_PREFIX=/chambers/{chamberId}",
            "NEKO_SESSION_COOKIE_ENABLED=true",
            $"NEKO_SESSION_COOKIE_PATH=/chambers/{chamberId}",
            "NEKO_SESSION_IMPLICIT_HOSTING=true",
            "NO_PROXY=localhost,127.0.0.1",
            "no_proxy=localhost,127.0.0.1"
        };

        if (!string.IsNullOrWhiteSpace(_options.EgressProxyUrl))
        {
            env.Add($"HTTP_PROXY={_options.EgressProxyUrl}");
            env.Add($"HTTPS_PROXY={_options.EgressProxyUrl}");
            env.Add($"http_proxy={_options.EgressProxyUrl}");
            env.Add($"https_proxy={_options.EgressProxyUrl}");
        }

        if (!string.IsNullOrWhiteSpace(targetUrl))
        {
            env.Add($"NEKO_TARGET_URL={targetUrl}");
        }

        var exposedPorts = new Dictionary<string, DockerEmptyObject>
        {
            ["8080/tcp"] = new DockerEmptyObject()
        };

        var portBindings = new Dictionary<string, List<DockerPortBinding>>();

        for (var port = udpPortStart; port <= udpPortEnd; port++)
        {
            var portKey = $"{port}/udp";
            var portStr = port.ToString(CultureInfo.InvariantCulture);
            exposedPorts[portKey] = new DockerEmptyObject();
            portBindings[portKey] =
            [
                new DockerPortBinding
                {
                    HostIp = "0.0.0.0",
                    HostPort = portStr
                }
            ];
        }

        return new DockerCreateContainerRequest
        {
            Image = image,
            Env = env,
            Labels = new Dictionary<string, string>
            {
                ["ninelives.managed"] = "true",
                ["ninelives.chamber_id"] = chamberId,
                ["ninelives.case_id"] = caseId,
                ["ninelives.created_by"] = createdBy,
                ["ninelives.expires_at"] = expiresAtUtc.ToString("O", CultureInfo.InvariantCulture)
            },
            ExposedPorts = exposedPorts,
            HostConfig = new DockerHostConfig
            {
                CapDrop = ["ALL"],
                CapAdd = ["SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE"],
                SecurityOpt = ["no-new-privileges:true"],
                Memory = _options.ContainerMemoryLimitBytes,
                MemorySwap = _options.ContainerMemoryLimitBytes, // Disables swap leakage of malware memory
                NanoCpus = _options.ContainerNanoCpus,
                PidsLimit = _options.ContainerPidsLimit,
                ShmSize = _options.ShmSizeBytes,
                AutoRemove = false, // Explicit force-remove with ?force=true&v=true on burn
                NetworkMode = _options.NetworkName,
                // Sinkhole container UDP/53 DNS when egress proxy is enforced so malware cannot exfiltrate via DNS tunneling
                Dns = !string.IsNullOrWhiteSpace(_options.EgressProxyUrl) ? ["127.0.0.1"] : null,
                PortBindings = portBindings
            }
        };
    }

    private (int Start, int End) AllocateUdpPortBlock(IReadOnlyList<DetonationChamber> activeChambers)
    {
        var stride = Math.Max(1, _options.UdpPortsPerChamber);
        var poolStart = _options.UdpPortPoolStart;
        var poolEnd = _options.UdpPortPoolEnd;

        for (var candidateStart = poolStart; candidateStart + stride - 1 <= poolEnd; candidateStart += stride)
        {
            var candidateEnd = candidateStart + stride - 1;
            var overlaps = false;

            foreach (var active in activeChambers)
            {
                if (candidateStart <= active.AllocatedUdpEnd && candidateEnd >= active.AllocatedUdpStart)
                {
                    overlaps = true;
                    break;
                }
            }

            if (!overlaps)
            {
                return (candidateStart, candidateEnd);
            }
        }

        throw new InvalidOperationException(
            $"No free UDP WebRTC port block of size {stride} available in range {poolStart}-{poolEnd}.");
    }

    private async Task<(string ContainerId, string InternalEndpoint)> CreateAndStartDockerContainerAsync(
        string containerName,
        DockerCreateContainerRequest spec,
        CancellationToken ct)
    {
        var client = CreateDockerHttpClient();

        var createUri = $"{DockerApiVersionPrefix}/containers/create?name={Uri.EscapeDataString(containerName)}";
        using var createContent = JsonContent.Create(spec, OrchestratorJsonContext.Default.DockerCreateContainerRequest);
        // Not cancellable: abandoning the call after Docker accepts it would leave a container we have no ID for.
        using var createResponse = await SendDockerAsync(
            () => client.PostAsync(createUri, createContent, CancellationToken.None)).ConfigureAwait(false);

        if (!createResponse.IsSuccessStatusCode)
        {
            var body = await createResponse.Content.ReadAsStringAsync(CancellationToken.None).ConfigureAwait(false);
            throw new InvalidOperationException(
                $"Docker Engine failed to create Neko container '{containerName}' (HTTP {(int)createResponse.StatusCode}): {body}");
        }

        var created = await createResponse.Content.ReadFromJsonAsync(
            OrchestratorJsonContext.Default.DockerCreateContainerResponse,
            CancellationToken.None).ConfigureAwait(false);

        if (created is null || string.IsNullOrWhiteSpace(created.Id))
        {
            throw new InvalidOperationException("Docker Engine returned an empty container ID.");
        }

        var containerId = created.Id;

        try
        {
            var startUri = $"{DockerApiVersionPrefix}/containers/{Uri.EscapeDataString(containerId)}/start";
            using var startResponse = await SendDockerAsync(
                () => client.PostAsync(startUri, content: null, CancellationToken.None)).ConfigureAwait(false);

            if (!startResponse.IsSuccessStatusCode && startResponse.StatusCode != HttpStatusCode.NotModified)
            {
                var body = await startResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                throw new InvalidOperationException(
                    $"Docker Engine failed to start container '{containerId}' (HTTP {(int)startResponse.StatusCode}): {body}");
            }
        }
        catch
        {
            await TryRemoveDockerContainerAsync(containerId).ConfigureAwait(false);
            throw;
        }

        var internalEndpoint = await ResolveContainerInternalEndpointAsync(client, containerId, containerName, CancellationToken.None)
            .ConfigureAwait(false);

        return (containerId, internalEndpoint);
    }

    private async Task<string> ResolveContainerInternalEndpointAsync(
        HttpClient client,
        string containerId,
        string containerName,
        CancellationToken ct)
    {
        try
        {
            var inspectUri = $"{DockerApiVersionPrefix}/containers/{Uri.EscapeDataString(containerId)}/json";
            using var inspectResponse = await client.GetAsync(inspectUri, ct).ConfigureAwait(false);
            if (inspectResponse.IsSuccessStatusCode)
            {
                var info = await inspectResponse.Content.ReadFromJsonAsync(
                    OrchestratorJsonContext.Default.DockerInspectContainerResponse,
                    ct).ConfigureAwait(false);

                if (info?.NetworkSettings?.Networks is not null &&
                    info.NetworkSettings.Networks.TryGetValue(_options.NetworkName, out var endpoint) &&
                    !string.IsNullOrWhiteSpace(endpoint.IPAddress))
                {
                    return $"http://{endpoint.IPAddress}:8080";
                }

                if (!string.IsNullOrWhiteSpace(info?.NetworkSettings?.IPAddress))
                {
                    return $"http://{info.NetworkSettings.IPAddress}:8080";
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(
                ex,
                "Could not inspect container {ContainerId} IP; falling back to container DNS name {ContainerName}.",
                containerId,
                containerName);
        }

        return $"http://{containerName}:8080";
    }

    private async Task TryToggleDockerPauseAsync(string containerId, bool pause, CancellationToken ct)
    {
        try
        {
            var client = CreateDockerHttpClient();
            var escapedId = Uri.EscapeDataString(containerId);
            var action = pause ? "pause" : "unpause";
            using var resp = await client.PostAsync(
                $"{DockerApiVersionPrefix}/containers/{escapedId}/{action}",
                content: null,
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Best-effort Docker {Action} failed for container {ContainerId}.", pause ? "pause" : "unpause", containerId);
        }
    }

    /// <summary>Returns true only when Docker removed the container or reports that it no longer exists.</summary>
    private async Task<bool> TryRemoveDockerContainerAsync(string containerId)
    {
        try
        {
            // force=true sends SIGKILL before removal; v=true purges anonymous volumes. The HTTP client timeout
            // bounds this call. Caller cancellation must not abandon a teardown.
            using var response = await CreateDockerHttpClient().DeleteAsync(
                $"{DockerApiVersionPrefix}/containers/{Uri.EscapeDataString(containerId)}?force=true&v=true",
                CancellationToken.None).ConfigureAwait(false);

            if (response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.NotFound)
            {
                return true;
            }

            var body = await response.Content.ReadAsStringAsync(CancellationToken.None).ConfigureAwait(false);
            _logger.LogError(
                "Docker force-remove for container {ContainerId} returned HTTP {StatusCode}: {Body}",
                containerId,
                (int)response.StatusCode,
                body);
            return false;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            _logger.LogError(ex, "Docker force-remove failed for container {ContainerId}.", containerId);
            return false;
        }
    }

    private static async Task<HttpResponseMessage> SendDockerAsync(Func<Task<HttpResponseMessage>> send)
    {
        try
        {
            return await send().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            throw new UpstreamServiceException("Docker Engine API could not be reached; check Neko:DockerApiBaseUrl.", ex);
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
                "Failed to sync burned chamber {ChamberId} back onto parent case {CaseId}.",
                updatedChamber.ChamberId,
                updatedChamber.CaseId);
        }
    }

    private HttpClient CreateDockerHttpClient()
    {
        var client = _httpClientFactory.CreateClient("docker");
        if (client.BaseAddress is null && !string.IsNullOrWhiteSpace(_options.DockerApiBaseUrl))
        {
            client.BaseAddress = new Uri(_options.DockerApiBaseUrl.TrimEnd('/') + "/");
        }

        return client;
    }

    private static string GenerateEphemeralPassword()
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
