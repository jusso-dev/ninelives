using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Neko;

/// <summary>
/// Verifies at start-up (and on demand) whether the host firewall rules for legacy Neko chambers are in place:
/// (1) host <c>INPUT</c> (or equivalent <c>nftables</c>/<c>ufw</c>/<c>firewalld</c> input rule) blocks new connections
/// from the detonation bridge to host services on any host bridge IP, and
/// (2) <c>DOCKER-USER</c> (or equivalent forward rule) blocks direct TCP and UDP outbound connections from chambers
/// bypassing Squid, positively verified against at least one reference target reachable from the host itself.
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
    private static readonly TimeSpan ReferenceProbeTimeout = TimeSpan.FromMilliseconds(1500);
    private static readonly TimeSpan PositiveCacheTtl = TimeSpan.FromMinutes(5);
    private static readonly (string Host, int Port)[] DefaultPublicReferenceTargets = [("1.1.1.1", 443), ("8.8.8.8", 443)];
    private static readonly string[] DefaultUdpEgressTargets = ["1.1.1.1:53", "8.8.8.8:53"];

    internal const int ExitCodeOk = 0;
    internal const int ExitCodeMissingEgressRule = 10;
    internal const int ExitCodeMissingHostRule = 11;
    internal const int ExitCodeMissingBothRules = 12;

    /// <summary>
    /// Host-side TCP reachability check used to verify that at least one reference target is actually reachable from the
    /// NineLives host before treating a chamber timeout as proof of egress filtering. Overridable in tests.
    /// </summary>
    internal Func<string, int, CancellationToken, Task<bool>> HostReachabilityProbe { get; set; } = DefaultHostReachabilityProbeAsync;

    /// <summary>
    /// Container-side <c>TTL=1</c> TCP reachability check used to detect Docker-host-owned LAN IPs (which accept
    /// <c>TTL=1</c> from a bridged container because the host delivers locally to <c>INPUT</c> without forwarding).
    /// Overridable in tests.
    /// </summary>
    internal Func<string, int, CancellationToken, Task<bool>> HostTtl1ReachabilityProbe { get; set; } = DefaultHostTtl1ReachabilityProbeAsync;

    /// <summary>True when running inside a container (1 hop behind the Docker host). Overridable in tests.</summary>
    internal Func<bool> IsRunningInContainer { get; set; } = static () => File.Exists("/.dockerenv");

    /// <summary>Optional override for reading outbound proxy environment variables in tests.</summary>
    internal Func<string, string?> GetEnvironmentVariable { get; set; } = Environment.GetEnvironmentVariable;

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
    /// <item>Connects to every host bridge gateway in <c>NL_HOST_TARGETS</c> (falling back to <c>NL_GATEWAY</c>) on ports
    /// 443, 80, 22, and 1: any SYN-ACK or non-ICMP TCP RST (<c>ECONNREFUSED</c> without <c>SO_EE_ORIGIN_ICMP</c>
    /// <c>ICMP_DEST_UNREACH</c>) means host input filtering is missing or scoped only to one IP; timeouts and ICMP firewall
    /// rejections (<c>iptables -j REJECT</c>, <c>ufw reject</c>, <c>firewalld</c>, <c>nftables</c>) pass.</item>
    /// <item>When <c>NL_CHECK_EGRESS=1</c>, connects directly to every target in <c>NL_EGRESS_TARGETS</c> (including
    /// <c>169.254.169.254:80</c> and host-verified reference targets) and sends raw UDP DNS queries to <c>NL_UDP_TARGETS</c>
    /// to catch TCP-only rules: any direct reachability means egress filtering is missing.</item>
    /// </list>
    /// </summary>
    internal const string ProbeScript = """
        import errno, os, select, socket, struct, sys, threading

        SOL_IP = 0
        IP_RECVERR = 11
        MSG_ERRQUEUE = 8192
        SO_EE_ORIGIN_ICMP = 2
        ICMP_DEST_UNREACH = 3

        host_open = False
        egress_open = False

        def is_icmp_firewall_reject(sock):
            try:
                _, anc, _, _ = sock.recvmsg(512, 1024, MSG_ERRQUEUE)
                for lvl, typ, data in anc:
                    if lvl == SOL_IP and typ == IP_RECVERR and len(data) >= 16:
                        _, ee_origin, ee_type, _ = struct.unpack_from('IBBB', data, 0)
                        if ee_origin == SO_EE_ORIGIN_ICMP and ee_type == ICMP_DEST_UNREACH:
                            return True
            except OSError:
                pass
            return False

        def probe_tcp(host, port, count_refused, kind):
            global host_open, egress_open
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.setsockopt(SOL_IP, IP_RECVERR, 1)
            except OSError:
                pass
            s.settimeout(1.5)
            try:
                s.connect((host, port))
                reachable = True
            except OSError as err:
                reachable = count_refused and err.errno == errno.ECONNREFUSED and not is_icmp_firewall_reject(s)
            finally:
                s.close()
            if reachable:
                if kind == 'host':
                    host_open = True
                else:
                    egress_open = True

        def probe_udp_dns(host, port):
            global egress_open
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.5)
            try:
                s.connect((host, port))
                s.send(b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01')
                r, _, _ = select.select([s], [], [], 1.5)
                if r:
                    data = s.recv(512)
                    if data:
                        egress_open = True
            except OSError:
                pass
            finally:
                s.close()

        threads = []
        raw_hosts = os.environ.get('NL_HOST_TARGETS', '') or os.environ.get('NL_GATEWAY', '')
        for host in [h.strip() for h in raw_hosts.split(',') if h.strip()]:
            for port in (443, 80, 22, 1):
                threads.append(threading.Thread(target=probe_tcp, args=(host, port, True, 'host')))

        if os.environ.get('NL_CHECK_EGRESS') == '1':
            raw_egress = os.environ.get('NL_EGRESS_TARGETS', '169.254.169.254:80,1.1.1.1:443,8.8.8.8:443')
            for item in [x.strip() for x in raw_egress.split(',') if x.strip()]:
                ip, _, port_s = item.rpartition(':')
                if ip and port_s.isdigit():
                    threads.append(threading.Thread(target=probe_tcp, args=(ip, int(port_s), ip == '169.254.169.254', 'egress')))
            raw_udp = os.environ.get('NL_UDP_TARGETS', '')
            for item in [x.strip() for x in raw_udp.split(',') if x.strip()]:
                ip, _, port_s = item.rpartition(':')
                if ip and port_s.isdigit():
                    threads.append(threading.Thread(target=probe_udp_dns, args=(ip, int(port_s))))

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

        var bridgeName = ResolveBridgeName(network, networkName);
        var gateway = FirstIPv4Gateway(network);
        if (string.IsNullOrWhiteSpace(gateway))
        {
            return $"NineLives could not verify the host INPUT firewall rule for Neko chambers on {bridgeName} because Docker did not report an IPv4 gateway address for '{networkName}'. Confirm the INPUT and DOCKER-USER firewall rules in {DocsAnchor}.";
        }

        var checkEgress = !network.Internal;
        var (hostTargets, localSubnets) = await CollectHostNetworkInfoAsync(networkName, network, gateway, ct).ConfigureAwait(false);
        IReadOnlyList<string> egressTargets = [];
        IReadOnlyList<string> udpTargets = [];
        if (checkEgress)
        {
            var (resolvedEgress, resolvedUdp, egressPreError) = await ResolveEgressTargetsAsync(options, bridgeName, hostTargets, localSubnets, ct).ConfigureAwait(false);
            if (egressPreError is not null)
            {
                return egressPreError;
            }

            egressTargets = resolvedEgress;
            udpTargets = resolvedUdp;
        }

        await SweepExpiredProbesAsync(options, ct).ConfigureAwait(false);

        string? containerId = null;
        try
        {
            var (probeId, createError) = await TryCreateProbeContainerAsync(
                options, networkName, gateway, hostTargets, checkEgress, egressTargets, udpTargets, ct).ConfigureAwait(false);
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

    internal static string ResolveBridgeName(DockerInspectNetworkResponse network, string fallbackNetworkName) =>
        network.Options is not null &&
        network.Options.TryGetValue("com.docker.network.bridge.name", out var customBridge) &&
        !string.IsNullOrWhiteSpace(customBridge)
            ? customBridge.Trim()
            : network.Id is { Length: >= 12 } networkId ? $"br-{networkId[..12]}" : fallbackNetworkName;

    internal static string? DescribeExitCode(int exitCode, string bridgeName) => exitCode switch
    {
        ExitCodeOk => null,
        ExitCodeMissingBothRules =>
            $"Host firewall rules for Neko chambers are missing on {bridgeName}: a compromised chamber can bypass Squid to reach private networks or the internet directly (TCP or UDP) and can reach services on the Docker host. Apply the INPUT and DOCKER-USER (or equivalent nftables/ufw/firewalld DROP or ICMP REJECT) rules in {DocsAnchor}, then run Check Connections.",
        ExitCodeMissingEgressRule =>
            $"The DOCKER-USER egress firewall rule for Neko chambers is missing or incomplete on {bridgeName}: a compromised chamber can bypass Squid and open direct TCP or UDP connections to private networks or the internet. Apply the DOCKER-USER (or equivalent nftables/ufw/firewalld forward) rules in {DocsAnchor}, then run Check Connections.",
        ExitCodeMissingHostRule =>
            $"The host INPUT firewall rule for Neko chambers is missing or incomplete on {bridgeName}: a compromised chamber can reach services listening on the Docker host (including other host bridge IPs). Apply the INPUT (or equivalent nftables/ufw/firewalld input) DROP or ICMP REJECT rule on interface {bridgeName} in {DocsAnchor} (avoid --reject-with tcp-reset, which looks identical to an unfirewalled closed port), then run Check Connections.",
        _ =>
            $"NineLives could not verify the host firewall rules for Neko chambers on {bridgeName} (probe exited with code {exitCode.ToString(CultureInfo.InvariantCulture)}). Confirm the INPUT and DOCKER-USER firewall rules in {DocsAnchor} before launching chambers."
    };

    internal static DockerCreateContainerRequest BuildProbeSpec(
        string image,
        string networkName,
        string? gateway,
        bool checkEgress,
        DateTimeOffset expiresAtUtc,
        IReadOnlyList<string>? hostTargets = null,
        IReadOnlyList<string>? egressTargets = null,
        IReadOnlyList<string>? udpTargets = null)
    {
        var env = new List<string>
        {
            $"NL_CHECK_EGRESS={(checkEgress ? "1" : "0")}"
        };
        if (!string.IsNullOrWhiteSpace(gateway))
        {
            env.Add($"NL_GATEWAY={gateway}");
        }

        var hosts = hostTargets is { Count: > 0 } ? hostTargets : (!string.IsNullOrWhiteSpace(gateway) ? [gateway] : Array.Empty<string>());
        if (hosts.Count > 0)
        {
            env.Add($"NL_HOST_TARGETS={string.Join(',', hosts)}");
        }

        if (checkEgress && egressTargets is { Count: > 0 })
        {
            env.Add($"NL_EGRESS_TARGETS={string.Join(',', egressTargets)}");
        }

        if (checkEgress && udpTargets is { Count: > 0 })
        {
            env.Add($"NL_UDP_TARGETS={string.Join(',', udpTargets)}");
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
                PidsLimit = 64,
                AutoRemove = false,
                NetworkMode = networkName,
                Dns = ["127.0.0.1"]
            }
        };
    }

    private static string? FirstIPv4Gateway(DockerInspectNetworkResponse network) =>
        network.Ipam?.Config?.Select(c => c.Gateway)
            .FirstOrDefault(g => !string.IsNullOrWhiteSpace(g) && IPAddress.TryParse(g, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork);

    private static IEnumerable<string> IPv4SubnetsOf(DockerInspectNetworkResponse network) =>
        network.Ipam?.Config?.Select(c => c.Subnet).Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s!.Trim()) ?? [];

    private async Task<(IReadOnlyList<string> HostTargets, IReadOnlyList<string> LocalSubnets)> CollectHostNetworkInfoAsync(
        string detonationNetworkName,
        DockerInspectNetworkResponse detonationNetwork,
        string detonationGateway,
        CancellationToken ct)
    {
        var targets = new List<string> { detonationGateway };
        var subnets = new List<string>(IPv4SubnetsOf(detonationNetwork));
        try
        {
            using var response = await CreateDockerClient(nekoOptions.Value).GetAsync($"{DockerApiVersionPrefix}/networks", ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return (targets, subnets);
            }

            var networks = await response.Content.ReadFromJsonAsync(OrchestratorJsonContext.Default.ListDockerInspectNetworkResponse, ct).ConfigureAwait(false) ?? [];
            foreach (var net in networks)
            {
                foreach (var subnet in IPv4SubnetsOf(net))
                {
                    if (!subnets.Contains(subnet, StringComparer.OrdinalIgnoreCase))
                    {
                        subnets.Add(subnet);
                    }
                }

                if (string.Equals(net.Name, detonationNetworkName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var otherGateway = FirstIPv4Gateway(net);
                if (otherGateway is not null && !targets.Contains(otherGateway, StringComparer.OrdinalIgnoreCase) && targets.Count < 5)
                {
                    targets.Add(otherGateway);
                }
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException or JsonException or InvalidOperationException)
        {
            // Best-effort discovery of additional host bridge gateways and subnets; detonationGateway is always probed.
        }

        return (targets, subnets);
    }

    internal static bool IsDisallowedEgressReferenceIp(string ipText, IReadOnlyList<string> localSubnets, IReadOnlyList<string> hostGateways, string? webRtcNat1To1 = null)
    {
        if (!IPAddress.TryParse(ipText, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return true;
        }

        var bytes = ip.GetAddressBytes();
        // Reject 0.0.0.0/8 (unspecified/this-net), 127.0.0.0/8 (loopback), 169.254.0.0/16 (link-local/IMDS), and 224.0.0.0/4+ (multicast/reserved/broadcast)
        if (bytes[0] is 0 or 127 || (bytes[0] == 169 && bytes[1] == 254) || bytes[0] >= 224)
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(webRtcNat1To1) &&
            IPAddress.TryParse(webRtcNat1To1.Trim(), out var natIp) &&
            natIp.Equals(ip))
        {
            return true;
        }

        if (hostGateways.Contains(ipText, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var cidr in localSubnets)
        {
            if (IsInIPv4Cidr(ip, cidr))
            {
                return true;
            }
        }

        return IsLocalInterfaceAddress(ip);
    }

    private static bool IsLocalInterfaceAddress(IPAddress ip)
    {
        try
        {
            foreach (var iface in NetworkInterface.GetAllNetworkInterfaces())
            {
                foreach (var unicast in iface.GetIPProperties().UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily == AddressFamily.InterNetwork && unicast.Address.Equals(ip))
                    {
                        return true;
                    }
                }
            }
        }
        catch (NetworkInformationException)
        {
            // Best-effort local interface check
        }

        return false;
    }

    private static bool IsInIPv4Cidr(IPAddress address, string cidr)
    {
        var slash = cidr.IndexOf('/', StringComparison.Ordinal);
        if (slash <= 0 ||
            !IPAddress.TryParse(cidr[..slash], out var network) ||
            network.AddressFamily != AddressFamily.InterNetwork ||
            !int.TryParse(cidr[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix) ||
            prefix is < 0 or > 32)
        {
            return false;
        }

        if (prefix == 0)
        {
            return true;
        }

        var addrVal = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());
        var netVal = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(network.GetAddressBytes());
        var mask = uint.MaxValue << (32 - prefix);
        return (addrVal & mask) == (netVal & mask);
    }

    private async Task<(IReadOnlyList<string> EgressTargets, IReadOnlyList<string> UdpTargets, string? Error)> ResolveEgressTargetsAsync(
        NekoOptions options,
        string bridgeName,
        IReadOnlyList<string> hostGateways,
        IReadOnlyList<string> localSubnets,
        CancellationToken ct)
    {
        var configured = options.FirewallProbeTarget?.Trim();
        if (!string.IsNullOrEmpty(configured))
        {
            if (!TryParseHostPort(configured, out var host, out var port))
            {
                return ([], [], $"Neko:FirewallProbeTarget '{configured}' is not a valid host:port (for example 10.0.0.5:3128 or 192.168.1.1:53). Fix it before launching Neko chambers. See {DocsAnchor}.");
            }

            var ip = await ResolveIPv4Async(host, ct).ConfigureAwait(false);
            if (ip is null)
            {
                return ([], [], $"NineLives could not resolve Neko:FirewallProbeTarget '{configured}' to an IPv4 address from this host, so it cannot verify whether host egress rules on {bridgeName} block chambers. Use an off-host IPv4 ip:port reachable from this host. See {DocsAnchor}.");
            }

            if (IsDisallowedEgressReferenceIp(ip, localSubnets, hostGateways, options.WebRtcNat1To1))
            {
                return ([], [], $"Neko:FirewallProbeTarget '{configured}' resolved to {ip}, which is loopback, link-local, host-owned, or inside a local Docker bridge network and cannot prove that DOCKER-USER blocks external or corporate LAN egress on {bridgeName}. Use an off-host IPv4 ip:port reachable from this host. See {DocsAnchor}.");
            }

            if (!await ProbeHostReachableAsync(ip, port, ct).ConfigureAwait(false))
            {
                return ([], [], $"NineLives could not reach Neko:FirewallProbeTarget '{configured}' ({ip}:{port}) from the host itself, so it cannot verify whether host egress rules on {bridgeName} block chambers from reaching internal networks. Check the address and port, or confirm your firewall rules in {DocsAnchor}.");
            }

            // Inside a bridged container, a TCP connect with TTL=1 only succeeds for addresses owned by the Docker host itself
            // (which enter host INPUT rather than FORWARD/DOCKER-USER); off-host servers require forwarding (TTL > 1).
            if (IsRunningInContainer() && await ProbeHostTtl1ReachableAsync(ip, port, ct).ConfigureAwait(false))
            {
                return ([], [], $"Neko:FirewallProbeTarget '{configured}' ({ip}:{port}) answered within 1 hop (TTL=1), which means it belongs to the Docker host itself (filtered by INPUT rather than DOCKER-USER). Use an off-host IPv4 ip:port (such as your corporate router, DNS server, or outbound proxy) so NineLives can confirm off-host forwarding is blocked on {bridgeName}. See {DocsAnchor}.");
            }

            // Keep public TCP targets, IMDS, and raw UDP DNS probes alongside the configured target so adding a private
            // reference target can never weaken public TCP or UDP egress verification.
            var egress = new List<string> { $"{ip}:{port}", "169.254.169.254:80" };
            foreach (var (pubIp, pubPort) in DefaultPublicReferenceTargets)
            {
                var entry = $"{pubIp}:{pubPort}";
                if (!egress.Contains(entry, StringComparer.Ordinal))
                {
                    egress.Add(entry);
                }
            }

            return (egress, DefaultUdpEgressTargets, null);
        }

        var candidates = new List<(string Ip, int Port, bool IsPublic)>();
        var proxyUri = new[] { "HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy" }
            .Select(GetEnvironmentVariable)
            .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));
        if (!string.IsNullOrWhiteSpace(proxyUri) &&
            Uri.TryCreate(proxyUri.Contains("://", StringComparison.Ordinal) ? proxyUri : $"http://{proxyUri}", UriKind.Absolute, out var parsedProxy) &&
            !string.IsNullOrWhiteSpace(parsedProxy.Host) &&
            parsedProxy.Port is > 0 and <= 65535)
        {
            var proxyIp = await ResolveIPv4Async(parsedProxy.Host, ct).ConfigureAwait(false);
            if (proxyIp is not null && !IsDisallowedEgressReferenceIp(proxyIp, localSubnets, hostGateways, options.WebRtcNat1To1))
            {
                candidates.Add((proxyIp, parsedProxy.Port, false));
            }
        }

        foreach (var (pubIp, pubPort) in DefaultPublicReferenceTargets)
        {
            candidates.Add((pubIp, pubPort, true));
        }

        var checks = await Task.WhenAll(candidates.Select(async c =>
        {
            var reachable = await ProbeHostReachableAsync(c.Ip, c.Port, ct).ConfigureAwait(false);
            if (reachable && !c.IsPublic && IsRunningInContainer() && await ProbeHostTtl1ReachableAsync(c.Ip, c.Port, ct).ConfigureAwait(false))
            {
                reachable = false;
            }

            return (Candidate: c, Reachable: reachable);
        })).ConfigureAwait(false);
        var reachable = checks.Where(x => x.Reachable).Select(x => x.Candidate).ToList();
        if (reachable.Count == 0)
        {
            return ([], [], $"NineLives could not verify host egress firewall rules (DOCKER-USER / nftables forward) on {bridgeName} because this host cannot reach any off-host reference target (1.1.1.1:443, 8.8.8.8:443, or an off-host outbound proxy) directly. On an air-gapped or perimeter-firewalled network, set Neko:FirewallProbeTarget (NEKO_FIREWALL_PROBE_TARGET) to an off-host internal ip:port reachable from this host (such as your corporate proxy, DNS server, or gateway — for example 10.0.0.5:3128 or 192.168.1.1:53) so NineLives can confirm chambers cannot reach it. See {DocsAnchor}.");
        }

        // Always keep public TCP targets, IMDS, and raw UDP DNS probes regardless of which reference target answered.
        var egressList = reachable.Select(c => $"{c.Ip}:{c.Port}")
            .Concat(DefaultPublicReferenceTargets.Select(p => $"{p.Host}:{p.Port}"))
            .Append("169.254.169.254:80")
            .Distinct(StringComparer.Ordinal)
            .ToList();
        return (egressList, DefaultUdpEgressTargets, null);
    }

    internal static bool TryParseHostPort(string value, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        if (string.IsNullOrWhiteSpace(value) || value.Contains("://", StringComparison.Ordinal) || value.Any(char.IsWhiteSpace))
        {
            return false;
        }

        var colon = value.LastIndexOf(':');
        if (colon <= 0 || colon == value.Length - 1)
        {
            return false;
        }

        var rawHost = value[..colon];
        if (rawHost.Contains(':', StringComparison.Ordinal) || rawHost.StartsWith('[') || rawHost.EndsWith(']'))
        {
            return false;
        }

        if (!int.TryParse(value[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var parsedPort) || parsedPort is < 1 or > 65535)
        {
            return false;
        }

        host = rawHost;
        port = parsedPort;
        return true;
    }

    private static async Task<string?> ResolveIPv4Async(string host, CancellationToken ct)
    {
        if (IPAddress.TryParse(host, out var literal))
        {
            return literal.AddressFamily == AddressFamily.InterNetwork ? literal.ToString() : null;
        }

        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(ReferenceProbeTimeout);
            var addresses = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, limit.Token).ConfigureAwait(false);
            return addresses.FirstOrDefault()?.ToString();
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or ArgumentException)
        {
            return null;
        }
    }

    private async Task<bool> ProbeHostReachableAsync(string ip, int port, CancellationToken ct)
    {
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(ReferenceProbeTimeout);
            return await HostReachabilityProbe(ip, port, limit.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            return false;
        }
    }

    private static async Task<bool> DefaultHostReachabilityProbeAsync(string ip, int port, CancellationToken ct)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(IPAddress.Parse(ip), port, ct).ConfigureAwait(false);
        return true;
    }

    private async Task<bool> ProbeHostTtl1ReachableAsync(string ip, int port, CancellationToken ct)
    {
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(ReferenceProbeTimeout);
            return await HostTtl1ReachabilityProbe(ip, port, limit.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException)
        {
            return false;
        }
    }

    private static async Task<bool> DefaultHostTtl1ReachabilityProbeAsync(string ip, int port, CancellationToken ct)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        client.Client.Ttl = 1;
        await client.ConnectAsync(IPAddress.Parse(ip), port, ct).ConfigureAwait(false);
        return true;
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
        IReadOnlyList<string> hostTargets,
        bool checkEgress,
        IReadOnlyList<string> egressTargets,
        IReadOnlyList<string> udpTargets,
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
            var spec = BuildProbeSpec(image, networkName, gateway, checkEgress, expiresAt, hostTargets, egressTargets, udpTargets);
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
