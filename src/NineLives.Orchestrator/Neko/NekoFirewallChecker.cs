using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Neko;

/// <summary>
/// Verifies at start-up (and on demand) whether the host firewall rules for legacy Neko chambers are in place:
/// (1) host <c>INPUT</c> drops new connections from the detonation bridge to host services, and
/// (2) <c>DOCKER-USER</c> drops direct outbound connections from chambers bypassing Squid.
/// Runs a short-lived hardened probe container on <see cref="NekoOptions.NetworkName"/> without any proxy environment
/// variables and removes it immediately afterwards. Concurrent callers share one in-flight probe.
/// </summary>
public sealed class NekoFirewallChecker(
    IHttpClientFactory httpClientFactory,
    IOptions<KasmOptions> kasmOptions,
    IOptions<NekoOptions> nekoOptions,
    ILogger<NekoFirewallChecker> logger)
{
    private const string DockerApiVersionPrefix = "/v1.47";
    private const string ProbeLabel = "ninelives.firewall_probe";
    private const string ExpiryLabel = "ninelives.expires_at";
    public const string DocsAnchor = "Architecture -> Neko chambers";
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(12);
    private static readonly TimeSpan PositiveCacheTtl = TimeSpan.FromMinutes(5);

    internal const int ExitCodeOk = 0;
    internal const int ExitCodeMissingEgressRule = 10;
    internal const int ExitCodeMissingHostRule = 11;
    internal const int ExitCodeMissingBothRules = 12;

    private readonly Lock _flightLock = new();
    private Task<string?>? _inFlight;
    private long _sequence;
    private long _lastAppliedSequence;
    private bool _lastChecked;
    private string? _lastWarning;
    private DateTimeOffset _lastVerifiedUtc;

    /// <summary>Raised whenever a probe finishes, with its monotonic sequence number and warning (or null if rules held).</summary>
    public event Action<long, string?>? ProbeCompleted;

    /// <summary>
    /// Probe script run inside a hardened container on <c>detonation_net</c> with no proxy configured.
    /// Runs all socket probes concurrently (~1.5s total on a properly firewalled host):
    /// <list type="bullet">
    /// <item>Connects to the bridge gateway (host) on ports 443, 80, and 1: any SYN-ACK or immediate RST
    /// (<c>ECONNREFUSED</c>) means the host <c>INPUT</c> DROP rule is missing; a timeout means packets are dropped.</item>
    /// <item>When the network is not <c>internal</c>, connects directly to cloud IMDS (<c>169.254.169.254:80</c>,
    /// treating both connect and <c>ECONNREFUSED</c> as reachable) and public IPs (<c>1.1.1.1:443</c>, <c>8.8.8.8:443</c>):
    /// any direct reachability means <c>DOCKER-USER</c> is not blocking egress outside Squid.</item>
    /// </list>
    /// </summary>
    internal const string ProbeScript = """
        import errno, os, socket, sys, threading

        host_open = False
        egress_open = False

        def probe(host, port, count_refused, kind):
            global host_open, egress_open
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            try:
                s.connect((host, port))
                reachable = True
            except OSError as err:
                reachable = count_refused and err.errno == errno.ECONNREFUSED
            finally:
                s.close()
            if reachable:
                if kind == 'host':
                    host_open = True
                else:
                    egress_open = True

        threads = []
        gateway = os.environ.get('NL_GATEWAY', '')
        if gateway:
            for port in (443, 80, 1):
                threads.append(threading.Thread(target=probe, args=(gateway, port, True, 'host')))
        if os.environ.get('NL_CHECK_EGRESS') == '1':
            threads.append(threading.Thread(target=probe, args=('169.254.169.254', 80, True, 'egress')))
            for ip in ('1.1.1.1', '8.8.8.8'):
                threads.append(threading.Thread(target=probe, args=(ip, 443, False, 'egress')))

        for t in threads:
            t.start()
        for t in threads:
            t.join(2.0)

        if host_open and egress_open:
            sys.exit(12)
        if host_open:
            sys.exit(11)
        if egress_open:
            sys.exit(10)
        sys.exit(0)
        """;

    public bool IsApplicable => !kasmOptions.Value.Enabled && !nekoOptions.Value.DryRunMode;

    /// <summary>
    /// Returns null when the check is not applicable or when the host firewall rules block both direct egress and
    /// host-service access; otherwise returns a clear administrator warning explaining what is exposed and how to fix it.
    /// Runs with its own bounded timeout so caller disconnects cannot poison cached firewall state, and coalesces
    /// concurrent calls into a single probe.
    /// </summary>
    public Task<string?> CheckAsync(CancellationToken ct = default)
    {
        if (!IsApplicable)
        {
            return Task.FromResult<string?>(null);
        }

        Task<string?> shared;
        lock (_flightLock)
        {
            if (_inFlight is { IsCompleted: false } existing)
            {
                shared = existing;
            }
            else
            {
                var sequence = ++_sequence;
                shared = RunSingleFlightAsync(sequence);
                if (!shared.IsCompleted)
                {
                    _inFlight = shared;
                }
            }
        }

        return ct.CanBeCanceled ? shared.WaitAsync(ct) : shared;
    }

    /// <summary>
    /// Fast gate for chamber launches: returns immediately with null if a recent completed probe (within 5 minutes)
    /// confirmed host firewall rules are in place; otherwise runs a coalesced live probe so applying iptables rules
    /// takes effect without restarting NineLives and flushed rules are detected promptly.
    /// </summary>
    public Task<string?> EnsureIsolatedAsync(CancellationToken ct = default)
    {
        if (!IsApplicable)
        {
            return Task.FromResult<string?>(null);
        }

        lock (_flightLock)
        {
            if (_lastChecked && _lastWarning is null && DateTimeOffset.UtcNow - _lastVerifiedUtc < PositiveCacheTtl)
            {
                return Task.FromResult<string?>(null);
            }
        }

        return CheckAsync(ct);
    }

    private async Task<string?> RunSingleFlightAsync(long sequence)
    {
        using var limit = new CancellationTokenSource(ProbeTimeout);
        var warning = await RunProbeAsync(limit.Token).ConfigureAwait(false);
        lock (_flightLock)
        {
            if (sequence >= _lastAppliedSequence)
            {
                _lastAppliedSequence = sequence;
                _lastChecked = true;
                _lastWarning = warning;
                _lastVerifiedUtc = warning is null ? DateTimeOffset.UtcNow : default;
            }
        }

        ProbeCompleted?.Invoke(sequence, warning);
        return warning;
    }

    private async Task<string?> RunProbeAsync(CancellationToken ct)
    {
        var options = nekoOptions.Value;
        var networkName = string.IsNullOrWhiteSpace(options.NetworkName) ? "ninelives_detonation_net" : options.NetworkName.Trim();

        DockerInspectNetworkResponse? network;
        try
        {
            network = await InspectNetworkAsync(networkName, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException or JsonException or InvalidOperationException)
        {
            if (ct.IsCancellationRequested)
            {
                return $"NineLives could not check the host firewall rules for Neko chambers in time. Confirm the INPUT and DOCKER-USER iptables rules in {DocsAnchor} before launching chambers.";
            }

            logger.LogWarning(ex, "Could not inspect Docker network {NetworkName} for Neko firewall check.", networkName);
            return $"NineLives could not check the host firewall rules for Neko chambers because Docker ({options.DockerApiBaseUrl}) did not answer. Confirm the INPUT and DOCKER-USER iptables rules in {DocsAnchor} before launching chambers.";
        }

        if (network is null)
        {
            return $"NineLives could not check the host firewall rules for Neko chambers because Docker network '{networkName}' was not found. Confirm the INPUT and DOCKER-USER iptables rules in {DocsAnchor}.";
        }

        var bridgeName = network.Id is { Length: >= 12 } networkId ? $"br-{networkId[..12]}" : networkName;
        var gateway = network.Ipam?.Config?.Select(c => c.Gateway).FirstOrDefault(g => !string.IsNullOrWhiteSpace(g));
        if (string.IsNullOrWhiteSpace(gateway))
        {
            return $"NineLives could not verify the host INPUT firewall rule for Neko chambers on {bridgeName} because Docker did not report a gateway address for '{networkName}'. Confirm the INPUT and DOCKER-USER iptables rules in {DocsAnchor}.";
        }

        var checkEgress = !network.Internal;

        await SweepExpiredProbesAsync(options, ct).ConfigureAwait(false);

        string? containerId = null;
        try
        {
            var (probeId, createError) = await TryCreateProbeContainerAsync(options, networkName, gateway, checkEgress, ct).ConfigureAwait(false);
            if (probeId is null)
            {
                return $"NineLives could not check the host firewall rules for Neko chambers on {bridgeName} ({createError}). Confirm the INPUT and DOCKER-USER iptables rules in {DocsAnchor} before launching chambers.";
            }

            containerId = probeId;
            using var startResponse = await CreateDockerClient(options).PostAsync(
                $"{DockerApiVersionPrefix}/containers/{Uri.EscapeDataString(containerId)}/start", content: null, ct).ConfigureAwait(false);
            if (!startResponse.IsSuccessStatusCode && startResponse.StatusCode != HttpStatusCode.NotModified)
            {
                return $"NineLives could not run the Neko firewall probe on {bridgeName} (Docker HTTP {(int)startResponse.StatusCode}). Confirm the INPUT and DOCKER-USER iptables rules in {DocsAnchor}.";
            }

            using var waitResponse = await CreateDockerClient(options).PostAsync(
                $"{DockerApiVersionPrefix}/containers/{Uri.EscapeDataString(containerId)}/wait", content: null, ct).ConfigureAwait(false);
            if (!waitResponse.IsSuccessStatusCode)
            {
                return $"NineLives could not read the result of the Neko firewall probe on {bridgeName} (Docker HTTP {(int)waitResponse.StatusCode}). Confirm the INPUT and DOCKER-USER iptables rules in {DocsAnchor}.";
            }

            var waitResult = await waitResponse.Content.ReadFromJsonAsync(OrchestratorJsonContext.Default.DockerWaitContainerResponse, ct).ConfigureAwait(false);
            return DescribeExitCode(waitResult?.StatusCode ?? -1, bridgeName);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException or JsonException or InvalidOperationException)
        {
            logger.LogWarning(ex, "Neko firewall check failed on bridge {BridgeName}.", bridgeName);
            return $"NineLives could not finish checking the host firewall rules for Neko chambers on {bridgeName}. Confirm the INPUT and DOCKER-USER iptables rules in {DocsAnchor} before launching chambers.";
        }
        finally
        {
            if (containerId is not null)
            {
                await TryRemoveContainerAsync(options, containerId).ConfigureAwait(false);
            }
        }
    }

    internal static string? DescribeExitCode(int exitCode, string bridgeName) => exitCode switch
    {
        ExitCodeOk => null,
        ExitCodeMissingBothRules =>
            $"Host firewall rules for Neko chambers are missing on {bridgeName}: a compromised chamber can bypass Squid to reach private networks or the internet directly and can reach services on the Docker host. Apply the INPUT and DOCKER-USER iptables rules in {DocsAnchor}, then run Check Connections.",
        ExitCodeMissingEgressRule =>
            $"The DOCKER-USER egress firewall rule for Neko chambers is missing on {bridgeName}: a compromised chamber can bypass Squid and open direct connections to private networks or the internet. Apply the DOCKER-USER iptables rules in {DocsAnchor}, then run Check Connections.",
        ExitCodeMissingHostRule =>
            $"The host INPUT firewall rule for Neko chambers is missing on {bridgeName}: a compromised chamber can reach services listening on the Docker host. Apply the INPUT iptables rule in {DocsAnchor}, then run Check Connections.",
        _ =>
            $"NineLives could not verify the host firewall rules for Neko chambers on {bridgeName} (probe exited with code {exitCode.ToString(CultureInfo.InvariantCulture)}). Confirm the INPUT and DOCKER-USER iptables rules in {DocsAnchor} before launching chambers."
    };

    internal static DockerCreateContainerRequest BuildProbeSpec(
        string image,
        string networkName,
        string? gateway,
        bool checkEgress,
        DateTimeOffset expiresAtUtc)
    {
        var env = new List<string>
        {
            $"NL_CHECK_EGRESS={(checkEgress ? "1" : "0")}"
        };
        if (!string.IsNullOrWhiteSpace(gateway))
        {
            env.Add($"NL_GATEWAY={gateway}");
        }

        return new DockerCreateContainerRequest
        {
            Image = image,
            Cmd = ["python3", "-I", "-c", ProbeScript],
            Env = env,
            Labels = new Dictionary<string, string>
            {
                [ProbeLabel] = "true",
                [ExpiryLabel] = expiresAtUtc.ToString("O", CultureInfo.InvariantCulture)
            },
            HostConfig = new DockerHostConfig
            {
                CapDrop = ["ALL"],
                SecurityOpt = ["no-new-privileges:true"],
                ReadonlyRootfs = true,
                Memory = 64L * 1024 * 1024,
                MemorySwap = 64L * 1024 * 1024,
                PidsLimit = 32,
                AutoRemove = false,
                NetworkMode = networkName,
                Dns = ["127.0.0.1"]
            }
        };
    }

    private async Task SweepExpiredProbesAsync(NekoOptions options, CancellationToken ct)
    {
        try
        {
            var filter = Uri.EscapeDataString($$"""{"label":["{{ProbeLabel}}=true"]}""");
            using var response = await CreateDockerClient(options).GetAsync(
                $"{DockerApiVersionPrefix}/containers/json?all=true&filters={filter}", ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return;
            }

            var containers = await response.Content.ReadFromJsonAsync(OrchestratorJsonContext.Default.ListDockerContainerSummary, ct).ConfigureAwait(false) ?? [];
            var now = DateTimeOffset.UtcNow;
            foreach (var container in containers)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                if (container.Id is not { Length: > 0 } id)
                {
                    continue;
                }

                if (container.Labels?.TryGetValue(ExpiryLabel, out var text) == true &&
                    DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expiresAt) &&
                    expiresAt > now)
                {
                    continue;
                }

                await TryRemoveContainerAsync(options, id, ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException or JsonException)
        {
            // Best-effort cleanup of leftover probes from an earlier crash
        }
    }

    private async Task<DockerInspectNetworkResponse?> InspectNetworkAsync(string networkName, CancellationToken ct)
    {
        using var response = await CreateDockerClient(nekoOptions.Value).GetAsync(
            $"{DockerApiVersionPrefix}/networks/{Uri.EscapeDataString(networkName)}", ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }

        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"Docker returned HTTP {(int)response.StatusCode} inspecting network '{networkName}'.");
        }

        return await response.Content.ReadFromJsonAsync(OrchestratorJsonContext.Default.DockerInspectNetworkResponse, ct).ConfigureAwait(false);
    }

    private async Task<(string? Id, string? Error)> TryCreateProbeContainerAsync(
        NekoOptions options,
        string networkName,
        string? gateway,
        bool checkEgress,
        CancellationToken ct)
    {
        var images = new[] { options.FirefoxImage, options.ChromiumImage, options.TorImage }
            .Where(i => !string.IsNullOrWhiteSpace(i))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        if (images.Count == 0)
        {
            return (null, "no Neko browser image is configured");
        }

        string? lastError = null;
        var client = CreateDockerClient(options);
        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(2);

        foreach (var image in images)
        {
            var probeName = $"ninelives-fwprobe-{Guid.NewGuid():N}"[..28];
            var spec = BuildProbeSpec(image, networkName, gateway, checkEgress, expiresAt);
            using var content = JsonContent.Create(spec, OrchestratorJsonContext.Default.DockerCreateContainerRequest);
            using var response = await client.PostAsync(
                $"{DockerApiVersionPrefix}/containers/create?name={Uri.EscapeDataString(probeName)}", content, ct).ConfigureAwait(false);

            if (response.IsSuccessStatusCode)
            {
                var created = await response.Content.ReadFromJsonAsync(OrchestratorJsonContext.Default.DockerCreateContainerResponse, ct).ConfigureAwait(false);
                if (created is { Id.Length: > 0 })
                {
                    return (created.Id, null);
                }

                lastError = "Docker created the probe container without returning its ID";
                continue;
            }

            lastError = response.StatusCode == HttpStatusCode.NotFound
                ? $"the configured Neko image '{image}' is not pulled on the Docker host yet"
                : $"Docker returned HTTP {(int)response.StatusCode}";
        }

        return (null, lastError ?? "no Neko browser image could be started");
    }

    private async Task TryRemoveContainerAsync(NekoOptions options, string containerId, CancellationToken parentCt = default)
    {
        try
        {
            using var limit = parentCt.CanBeCanceled
                ? CancellationTokenSource.CreateLinkedTokenSource(parentCt)
                : new CancellationTokenSource();
            limit.CancelAfter(TimeSpan.FromSeconds(5));
            using var _ = await CreateDockerClient(options).DeleteAsync(
                $"{DockerApiVersionPrefix}/containers/{Uri.EscapeDataString(containerId)}?force=true&v=true", limit.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            logger.LogWarning(ex, "Could not remove Neko firewall probe container {ContainerId}; the next firewall check will clean it up.", containerId);
        }
    }

    private HttpClient CreateDockerClient(NekoOptions options)
    {
        var client = httpClientFactory.CreateClient("docker");
        if (client.BaseAddress is null && !string.IsNullOrWhiteSpace(options.DockerApiBaseUrl))
        {
            client.BaseAddress = new Uri(options.DockerApiBaseUrl.TrimEnd('/') + "/");
        }

        return client;
    }
}
