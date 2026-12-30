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

namespace NineLives.Orchestrator.Neko;

/// <summary>Runs chambers as containers of m1k1o/neko on a Docker host.</summary>
public sealed class NekoChamberOrchestrator : ChamberOrchestrator
{
    private const string DockerApiVersionPrefix = "/v1.47";
    private const string ManagedLabel = "ninelives.managed";
    private const string ChamberLabel = "ninelives.chamber_id";
    private const string ExpiryLabel = "ninelives.expires_at";
    private const string PasswordSetting = "NEKO_MEMBER_MULTIUSER_ADMIN_PASSWORD=";

    /// <summary>
    /// Neko has no setting for the first page, so this adds it to the command of the browser, and then starts what the image
    /// starts. It also leaves out the extensions that the image installs: one opens a page of its own in front, and the
    /// other hides what a hostile page does.
    /// </summary>
    private const string StartScript = """
        import glob, json, os, re, shlex
        link = os.environ.pop('NINELIVES_TARGET_URL', '')
        try:
            for path in glob.glob('/etc/neko/supervisord/*.conf'):
                programs = re.split(r'(?m)^(?=\[program:)', open(path).read())
                for i, program in enumerate(programs):
                    if link and program.startswith('[program:') and not program.startswith('[program:openbox]'):
                        programs[i] = re.sub(r'(?m)^command=.*$', lambda m: m[0] + ' ' + shlex.quote(link).replace('%', '%%'), program, count=1)
                open(path, 'w').write(''.join(programs))
            for path in (glob.glob('/usr/lib/firefox*/distribution/policies.json')
                         + glob.glob('/usr/lib/tor-browser*/distribution/policies.json')
                         + glob.glob('/opt/tor-browser*/Browser/distribution/policies.json')
                         + glob.glob('/home/neko/tor-browser*/Browser/distribution/policies.json')
                         + glob.glob('/etc/chromium/policies/managed/*.json')):
                content = json.load(open(path))
                is_firefox = 'policies' in content
                policies = content.get('policies', content)
                policies.pop('ExtensionInstallForcelist', None)
                if 'ExtensionSettings' in policies:
                    policies['ExtensionSettings'] = {'*': {'installation_mode': 'blocked'}}
                if is_firefox:
                    policies['PopupBlocking'] = {'Default': True, 'Locked': True}
                    policies.setdefault('Permissions', {})['Notifications'] = {'BlockNewRequests': True, 'Locked': True}
                    policies['OfferToSaveLogins'] = False
                    policies['PasswordManagerEnabled'] = False
                else:
                    policies['DownloadRestrictions'] = 3
                    policies['DefaultPopupsSetting'] = 2
                    policies['DefaultNotificationsSetting'] = 2
                    policies['PasswordManagerEnabled'] = False
                    policies['BrowserAddPersonEnabled'] = False
                json.dump(content, open(path, 'w'))
        except Exception as error:
            print('NineLives could not prepare the browser:', error, flush=True)
        os.execv('/usr/bin/supervisord', ['/usr/bin/supervisord', '-c', '/etc/neko/supervisord.conf'])
        """;

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly NekoOptions _options;
    private readonly IAuditAndCaseStore _store;
    private readonly NekoFirewallChecker? _firewallChecker;
    private readonly ILogger<NekoChamberOrchestrator> _logger;

    public NekoChamberOrchestrator(
        IHttpClientFactory httpClientFactory,
        IOptions<NekoOptions> options,
        IAuditAndCaseStore store,
        ISsrfGuard ssrfGuard,
        ILogger<NekoChamberOrchestrator> logger,
        NekoFirewallChecker? firewallChecker = null)
        : base(store, ssrfGuard, logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _store = store;
        _firewallChecker = firewallChecker;
        _logger = logger;
    }

    protected override string Provider => "NekoDocker";

    protected override string Product => "Docker";

    protected override string UpstreamIdName => "containerId";

    protected override bool IsDryRun => _options.DryRunMode;

    protected override (int DefaultMinutes, int MaxMinutes, int MaxConcurrent) Limits => (_options.DefaultTtlMinutes, _options.MaxTtlMinutes, _options.MaxConcurrentChambers);

    protected override TimeSpan QuarantineHold => TimeSpan.FromHours(Math.Clamp(_options.QuarantineHoldHours, 0, 24 * 30));

    protected override string HoldFailedWarning => "Docker did not pause the container, so it is still running. Burn the chamber to stop it.";

    protected override string OnlyHeldWarning => "Docker did not remove the container, but it is paused.";

    /// <summary>Only these chambers have ports of the host.</summary>
    public override bool Owns(DetonationChamber chamber) => chamber.AllocatedUdpStart > 0;

    protected override Task<string> ResolveImageAsync(NekoBrowserProfile profile, CancellationToken ct) => Task.FromResult(ImageFor(profile));

    protected override async Task EnsureSafeToLaunchAsync(string caseId, AuditActor actor, CancellationToken ct)
    {
        if (_firewallChecker is null || !_firewallChecker.IsApplicable || _options.AllowUnverifiedFirewall)
        {
            return;
        }

        var warning = await _firewallChecker.EnsureIsolatedAsync(ct).ConfigureAwait(false);
        if (warning is null)
        {
            return;
        }

        await _store.AppendAuditAsync(
            actor: actor.Name,
            actorRole: actor.Role,
            authMethod: actor.AuthMethod,
            sourceIp: actor.SourceIp,
            action: "chamber.launch.blocked",
            resourceType: "DetonationChamber",
            resourceId: caseId,
            outcome: "Denied",
            detailsJson: JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["reason"] = "SandboxNotIsolated",
                ["provider"] = Provider
            }, OrchestratorJsonContext.Default.DictionaryStringString),
            ct: ct).ConfigureAwait(false);
        throw new SandboxNotIsolatedException(warning);
    }

    private string ImageFor(NekoBrowserProfile profile) => profile switch
    {
        NekoBrowserProfile.Chromium => _options.ChromiumImage,
        NekoBrowserProfile.TorBrowser => _options.TorImage,
        _ => _options.FirefoxImage
    };

    protected override DetonationChamber Reserve(DetonationChamber chamber, IReadOnlyList<DetonationChamber> active)
    {
        var (start, end) = AllocateUdpPortBlock(active);
        var name = $"ninelives-{chamber.ChamberId}";

        // Docker also knows a container by its name, which is certain before there is an ID
        return chamber with { ContainerId = name, ContainerName = name, AllocatedUdpStart = start, AllocatedUdpEnd = end };
    }

    protected override DetonationChamber Simulate(DetonationChamber chamber)
    {
        _logger.LogInformation(
            "DryRunMode active: simulated Neko chamber {ChamberId} ({Profile}) for case {CaseId}, UDP {UdpStart}-{UdpEnd}",
            chamber.ChamberId, chamber.BrowserProfile, chamber.CaseId, chamber.AllocatedUdpStart, chamber.AllocatedUdpEnd);
        return AsRunning(chamber, $"dryrun-{Guid.NewGuid():N}", $"http://{chamber.ContainerName}:8080", GenerateEphemeralPassword());
    }

    protected override async Task<DetonationChamber> StartAsync(DetonationChamber chamber, string image, AuditActor actor)
    {
        var password = GenerateEphemeralPassword();
        var spec = BuildHardenedContainerSpec(
            chamber.ChamberId, chamber.CaseId, chamber.BrowserProfile, chamber.TargetUrl, chamber.AllocatedUdpStart, chamber.AllocatedUdpEnd,
            password, GenerateEphemeralPassword(), actor.Name, chamber.ExpiresAtUtc);

        using var content = JsonContent.Create(spec, OrchestratorJsonContext.Default.DockerCreateContainerRequest);
        using var created = await SendDockerAsync(client => client.PostAsync(
            $"{DockerApiVersionPrefix}/containers/create?name={Uri.EscapeDataString(chamber.ContainerName)}", content, CancellationToken.None)).ConfigureAwait(false);
        if (!created.IsSuccessStatusCode)
        {
            // Docker answers a missing image like this, too. There is no container then.
            throw new InvalidOperationException($"Docker could not create the container (HTTP {(int)created.StatusCode}): {await ReadErrorAsync(created).ConfigureAwait(false)}");
        }

        var id = await ReadAsync(created, OrchestratorJsonContext.Default.DockerCreateContainerResponse).ConfigureAwait(false) is { Id: { Length: > 0 } containerId }
            ? containerId : throw new UpstreamServiceException("Docker created a container without telling its ID.");
        using var started = await SendDockerAsync(client => client.PostAsync(
            $"{DockerApiVersionPrefix}/containers/{Uri.EscapeDataString(id)}/start", content: null, CancellationToken.None)).ConfigureAwait(false);
        if (!started.IsSuccessStatusCode && started.StatusCode != HttpStatusCode.NotModified)
        {
            throw new UpstreamServiceException($"Docker could not start the container (HTTP {(int)started.StatusCode}): {await ReadErrorAsync(started).ConfigureAwait(false)}");
        }

        return AsRunning(chamber, id, await FindEndpointAsync(id).ConfigureAwait(false) ?? $"http://{chamber.ContainerName}:8080", password);
    }

    private DetonationChamber AsRunning(DetonationChamber chamber, string containerId, string endpoint, string password) => chamber with
    {
        ContainerId = containerId,
        InternalEndpoint = endpoint,
        AccessUrl = $"{_options.PublicBaseUrl.TrimEnd('/')}/{chamber.ChamberId}/",
        RoomPasswordHash = ComputeSha256Hex(password),
        Status = ChamberStatus.Running
    };

    protected override Task<bool> TryEndAsync(DetonationChamber chamber) => TryRemoveDockerContainerAsync(chamber.ContainerId);

    protected override async Task<(DetonationChamber Chamber, bool IsHeld)> TryHoldAsync(DetonationChamber chamber) =>
        (chamber, await TryToggleDockerPauseAsync(chamber.ContainerId, pause: true).ConfigureAwait(false));

    protected override async Task<DetonationChamber> ResumeAsync(DetonationChamber chamber) =>
        await TryToggleDockerPauseAsync(chamber.ContainerId, pause: false).ConfigureAwait(false) ? chamber
        : throw new UpstreamServiceException($"Docker did not resume the container of chamber '{chamber.ChamberId}', so it stays quarantined. Try again or burn it.");

    protected override async Task<bool> IsGoneAsync(DetonationChamber chamber)
    {
        try
        {
            using var response = await SendDockerAsync(client => client.GetAsync($"{DockerApiVersionPrefix}/containers/{Uri.EscapeDataString(chamber.ContainerId)}/json", CancellationToken.None)).ConfigureAwait(false);
            return response.StatusCode == HttpStatusCode.NotFound;
        }
        catch (UpstreamServiceException)
        {
            return false;
        }
    }

    protected override async Task<IReadOnlyList<UpstreamSession>?> ListSessionsAsync(CancellationToken ct)
    {
        var filter = Uri.EscapeDataString($$"""{"label":["{{ManagedLabel}}=true"]}""");
        using var response = await SendDockerAsync(client => client.GetAsync($"{DockerApiVersionPrefix}/containers/json?all=true&filters={filter}", ct)).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"Docker did not list the containers (HTTP {(int)response.StatusCode}).");
        }

        var containers = await ReadAsync(response, OrchestratorJsonContext.Default.ListDockerContainerSummary).ConfigureAwait(false) ?? [];
        return [.. containers.Where(c => c.Id is { Length: > 0 }).Select(c => new UpstreamSession(
            c.Id!,
            c.Labels?.GetValueOrDefault(ChamberLabel),
            DateTimeOffset.TryParse(c.Labels?.GetValueOrDefault(ExpiryLabel), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expires) ? expires : null))];
    }

    /// <summary>The container knows its password, so this also works after a restart, and it is stored nowhere else.</summary>
    public override async Task<string?> GetRoomPasswordAsync(DetonationChamber chamber, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(chamber);
        var container = _options.DryRunMode ? null : await InspectAsync(chamber.ContainerId).ConfigureAwait(false);
        return container?.Config?.Env?.FirstOrDefault(setting => setting.StartsWith(PasswordSetting, StringComparison.Ordinal))?[PasswordSetting.Length..];
    }

    private async Task<string?> FindEndpointAsync(string containerId)
    {
        var network = (await InspectAsync(containerId).ConfigureAwait(false))?.NetworkSettings;
        var address = network?.Networks?.GetValueOrDefault(_options.NetworkName)?.IPAddress is { Length: > 0 } own ? own : network?.IPAddress;
        return string.IsNullOrWhiteSpace(address) ? null : $"http://{address}:8080";
    }

    private async Task<DockerInspectContainerResponse?> InspectAsync(string containerId)
    {
        try
        {
            using var response = await SendDockerAsync(client => client.GetAsync($"{DockerApiVersionPrefix}/containers/{Uri.EscapeDataString(containerId)}/json", CancellationToken.None)).ConfigureAwait(false);
            return response.IsSuccessStatusCode ? await ReadAsync(response, OrchestratorJsonContext.Default.DockerInspectContainerResponse).ConfigureAwait(false) : null;
        }
        catch (UpstreamServiceException ex)
        {
            _logger.LogWarning(ex, "Could not look up container {ContainerId}.", containerId);
            return null;
        }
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

        var env = new List<string>
        {
            "NEKO_DESKTOP_SCREEN=1920x1080@30",
            $"NEKO_WEBRTC_EPR={udpPortStart}-{udpPortEnd}",
            $"NEKO_WEBRTC_NAT1TO1={_options.WebRtcNat1To1}",
            "NEKO_MEMBER_PROVIDER=multiuser",
            $"{PasswordSetting}{adminPassword}",
            $"NEKO_MEMBER_MULTIUSER_USER_PASSWORD={userPassword}",
            "NEKO_SERVER_BIND=0.0.0.0:8080",
            "NEKO_SERVER_PROXY=true",
            $"NEKO_SERVER_PATH_PREFIX=/chambers/{chamberId}",
            // The proxy passes no cookies on, so its page keeps the session itself
            "NEKO_SESSION_COOKIE_ENABLED=false",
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
            // Without anything that has a meaning in a command
            env.Add($"NINELIVES_TARGET_URL={(Uri.TryCreate(targetUrl, UriKind.Absolute, out var target) ? target.AbsoluteUri : targetUrl)}");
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
            Image = ImageFor(profile),
            Cmd = ["python3", "-I", "-c", StartScript],
            Env = env,
            Labels = new Dictionary<string, string>
            {
                [ManagedLabel] = "true",
                [ChamberLabel] = chamberId,
                ["ninelives.case_id"] = caseId,
                ["ninelives.created_by"] = createdBy,
                [ExpiryLabel] = expiresAtUtc.ToString("O", CultureInfo.InvariantCulture)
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

    /// <summary>Returns true only when the container is in the wanted state.</summary>
    private async Task<bool> TryToggleDockerPauseAsync(string containerId, bool pause)
    {
        var action = pause ? "pause" : "unpause";
        try
        {
            using var response = await CreateDockerHttpClient().PostAsync(
                $"{DockerApiVersionPrefix}/containers/{Uri.EscapeDataString(containerId)}/{action}",
                content: null,
                CancellationToken.None).ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
            {
                return true;
            }

            // Docker reports an error when there is nothing to change
            var body = await response.Content.ReadAsStringAsync(CancellationToken.None).ConfigureAwait(false);
            if (body.Contains(pause ? "is already paused" : "is not paused", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            _logger.LogError("Docker {Action} for container {ContainerId} returned HTTP {StatusCode}: {Body}", action, containerId, (int)response.StatusCode, body);
            return false;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            _logger.LogError(ex, "Docker {Action} failed for container {ContainerId}.", action, containerId);
            return false;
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

    private async Task<HttpResponseMessage> SendDockerAsync(Func<HttpClient, Task<HttpResponseMessage>> send)
    {
        try
        {
            return await send(CreateDockerHttpClient()).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            throw new UpstreamServiceException($"Docker Engine API {(ex is OperationCanceledException ? "timed out" : "could not be reached; check Neko:DockerApiBaseUrl")}.", ex);
        }
    }

    private static async Task<T?> ReadAsync<T>(HttpResponseMessage response, JsonTypeInfo<T> type) where T : class
    {
        try
        {
            return await response.Content.ReadFromJsonAsync(type, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is JsonException or HttpRequestException or IOException)
        {
            throw new UpstreamServiceException("Docker Engine API returned a response that is not valid JSON; check Neko:DockerApiBaseUrl.", ex);
        }
    }

    private static async Task<string> ReadErrorAsync(HttpResponseMessage response)
    {
        const int maxLength = 500;
        var body = await response.Content.ReadAsStringAsync(CancellationToken.None).ConfigureAwait(false);
        return body.Length > maxLength ? body[..maxLength] : body;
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
}
