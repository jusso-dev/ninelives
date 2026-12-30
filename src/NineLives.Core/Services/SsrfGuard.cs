using System.Globalization;
using System.Net;
using System.Net.Sockets;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

public sealed class SsrfGuard : ISsrfGuard
{
    public static readonly IReadOnlyList<int> StandardWebPorts = [80, 443, 8080, 8443];

    // Well-known non-web infrastructure / management / database / mail ports that must never be opened by web inspection
    // even if an administrator tries to add them to Security:AllowedOutboundWebPorts.
    private static readonly HashSet<int> ForbiddenInfrastructurePorts =
    [
        20, 21, 22, 23, 25, 53, 69, 110, 111, 135, 137, 138, 139, 143, 161, 162, 389, 445, 465, 514, 587, 636, 993, 995,
        1433, 1521, 2049, 2375, 2376, 2379, 2380, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 9300, 10250, 11211, 27017
    ];

    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _dnsResolver;
    private readonly HashSet<int> _allowedPorts;
    private readonly string _allowedPortsDisplay;

    public SsrfGuard()
        : this(static (host, ct) => Dns.GetHostAddressesAsync(host, ct), null)
    {
    }

    public SsrfGuard(IEnumerable<int>? allowedAdditionalPorts)
        : this(static (host, ct) => Dns.GetHostAddressesAsync(host, ct), allowedAdditionalPorts)
    {
    }

    internal SsrfGuard(Func<string, CancellationToken, Task<IPAddress[]>> dnsResolver, IEnumerable<int>? allowedAdditionalPorts = null)
    {
        _dnsResolver = dnsResolver ?? throw new ArgumentNullException(nameof(dnsResolver));
        var (extra, _) = NormalizeAdditionalPorts(allowedAdditionalPorts);
        _allowedPorts = [.. StandardWebPorts, .. extra];
        var orderedPorts = _allowedPorts.OrderBy(p => p).Select(p => p.ToString(CultureInfo.InvariantCulture)).ToArray();
        _allowedPortsDisplay = orderedPorts.Length > 1
            ? $"{string.Join(", ", orderedPorts[..^1])}, and {orderedPorts[^1]}"
            : string.Join(", ", orderedPorts);
    }

    public static (IReadOnlyList<int> Allowed, IReadOnlyList<string> Warnings) NormalizeAdditionalPorts(IEnumerable<int>? configured)
    {
        if (configured is null)
        {
            return ([], []);
        }

        var allowed = new SortedSet<int>();
        var warnings = new List<string>();
        foreach (var port in configured)
        {
            if (port is < 1 or > 65535)
            {
                warnings.Add($"Security:AllowedOutboundWebPorts ignores invalid port {port.ToString(CultureInfo.InvariantCulture)} (must be between 1 and 65535).");
                continue;
            }

            if (port is 80 or 443 or 8080 or 8443)
            {
                continue;
            }

            if (ForbiddenInfrastructurePorts.Contains(port))
            {
                warnings.Add($"Security:AllowedOutboundWebPorts ignores non-web service port {port.ToString(CultureInfo.InvariantCulture)}.");
                continue;
            }

            allowed.Add(port);
        }

        return ([.. allowed], warnings);
    }

    public bool IsBlockedIpAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return IsBlockedIpv4(address);
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return IsBlockedIpv6(address);
        }

        // Fail closed on unknown address families
        return true;
    }

    public async Task<SsrfValidationResult> ValidateUrlAsync(string url, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return new SsrfValidationResult(false, "URL must not be empty.", []);
        }

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
        {
            return new SsrfValidationResult(false, "Invalid absolute URL.", []);
        }

        if (!uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return new SsrfValidationResult(false, $"Disallowed URL scheme '{uri.Scheme}'. Only http and https are permitted.", []);
        }

        if (!IsAllowedWebPort(uri.Port))
        {
            var portText = uri.Port.ToString(CultureInfo.InvariantCulture);
            var adminHint = ForbiddenInfrastructurePorts.Contains(uri.Port)
                ? string.Empty
                : $"ask a PlatformAdmin to allow port {portText} via Security:AllowedOutboundWebPorts if legitimate, ";
            return new SsrfValidationResult(
                false,
                $"Port {portText} is blocked by SSRF policy (allowed web ports: {_allowedPortsDisplay}). The link was not opened — look up its domain or IP in Threat Intelligence, {adminHint}or inspect it in an isolated browser outside NineLives.",
                []);
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return new SsrfValidationResult(false, $"What stands in front of the \"@\" only misleads its reader, and links with it are not opened. Without it, the link leads to {uri.Scheme.Replace("http", "hxxp", StringComparison.Ordinal)}://{uri.SafeHost().Replace(".", "[.]", StringComparison.Ordinal)}{(uri.IsDefaultPort ? string.Empty : $":{uri.Port.ToString(CultureInfo.InvariantCulture)}")}{uri.PathAndQuery}", []);
        }

        var rawHost = uri.DnsSafeHost;
        if (string.IsNullOrWhiteSpace(rawHost))
        {
            return new SsrfValidationResult(false, "URL host must not be empty.", []);
        }

        var normalizedHost = rawHost.TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(normalizedHost))
        {
            return new SsrfValidationResult(false, "URL host must not be empty.", []);
        }

        if (IsBlockedHostname(normalizedHost))
        {
            return new SsrfValidationResult(false, $"Hostname '{normalizedHost}' is blocked by SSRF policy.", []);
        }

        if (IPAddress.TryParse(normalizedHost, out var ipLiteral))
        {
            var ipText = ipLiteral.ToString();
            if (IsBlockedIpAddress(ipLiteral))
            {
                return new SsrfValidationResult(
                    false,
                    $"IP address '{ipText}' is in a private, loopback, link-local, or reserved range.",
                    [ipText]);
            }

            return new SsrfValidationResult(true, null, [ipText]);
        }

        // Reject single-label internal service names (e.g., docker-proxy, cyberbro, metadata)
        if (!normalizedHost.Contains('.'))
        {
            return new SsrfValidationResult(false, $"Single-label internal hostname '{normalizedHost}' is blocked by SSRF policy.", []);
        }

        IPAddress[] resolvedAddresses;
        try
        {
            resolvedAddresses = await _dnsResolver(normalizedHost, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException)
        {
            return new SsrfValidationResult(false, $"Host '{normalizedHost}' does not resolve: {ex.Message}", [], HostNotFound: true);
        }

        if (resolvedAddresses.Length == 0)
        {
            return new SsrfValidationResult(false, $"Host '{normalizedHost}' does not resolve to an address.", [], HostNotFound: true);
        }

        var resolvedStrings = new List<string>(resolvedAddresses.Length);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var addr in resolvedAddresses)
        {
            var text = addr.ToString();
            if (seen.Add(text))
            {
                resolvedStrings.Add(text);
            }
        }

        foreach (var addr in resolvedAddresses)
        {
            if (IsBlockedIpAddress(addr))
            {
                return new SsrfValidationResult(
                    false,
                    $"Host '{normalizedHost}' resolved to blocked IP address '{addr}'.",
                    resolvedStrings);
            }
        }

        return new SsrfValidationResult(true, null, resolvedStrings);
    }

    private bool IsAllowedWebPort(int port) => _allowedPorts.Contains(port);

    private static bool IsBlockedHostname(string normalizedHost)
    {
        return normalizedHost.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
               normalizedHost.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
               normalizedHost.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
               normalizedHost.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
               normalizedHost.EndsWith(".localdomain", StringComparison.OrdinalIgnoreCase) ||
               normalizedHost.EndsWith(".home.arpa", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsBlockedIpv4(IPAddress address)
    {
        Span<byte> b = stackalloc byte[4];
        if (!address.TryWriteBytes(b, out var bytesWritten) || bytesWritten != 4)
        {
            return true;
        }

        // 0.0.0.0/8 (Unspecified / "this network")
        if (b[0] == 0) return true;

        // 10.0.0.0/8 (RFC 1918 private)
        if (b[0] == 10) return true;

        // 100.64.0.0/10 (Carrier-Grade NAT, RFC 6598)
        if (b[0] == 100 && (b[1] & 0xC0) == 64) return true;

        // 127.0.0.0/8 (Loopback)
        if (b[0] == 127) return true;

        // 168.63.129.16/32 (Azure WireServer / host agent virtual IP — publicly routable range, platform-internal service)
        if (b[0] == 168 && b[1] == 63 && b[2] == 129 && b[3] == 16) return true;

        // 169.254.0.0/16 (Link-local & Cloud Instance Metadata Service 169.254.169.254)
        if (b[0] == 169 && b[1] == 254) return true;

        // 172.16.0.0/12 (RFC 1918 private)
        if (b[0] == 172 && (b[1] & 0xF0) == 16) return true;

        // 192.0.0.0/24 (IETF Protocol Assignments)
        if (b[0] == 192 && b[1] == 0 && b[2] == 0) return true;

        // 192.0.2.0/24 (TEST-NET-1 documentation)
        if (b[0] == 192 && b[1] == 0 && b[2] == 2) return true;

        // 192.88.99.0/24 (Deprecated 6to4 relay anycast, RFC 7526)
        if (b[0] == 192 && b[1] == 88 && b[2] == 99) return true;

        // 192.168.0.0/16 (RFC 1918 private)
        if (b[0] == 192 && b[1] == 168) return true;

        // 198.18.0.0/15 (Benchmarking, RFC 2544)
        if (b[0] == 198 && (b[1] & 0xFE) == 18) return true;

        // 198.51.100.0/24 (TEST-NET-2 documentation)
        if (b[0] == 198 && b[1] == 51 && b[2] == 100) return true;

        // 203.0.113.0/24 (TEST-NET-3 documentation)
        if (b[0] == 203 && b[1] == 0 && b[2] == 113) return true;

        // 224.0.0.0/4 (Multicast)
        if ((b[0] & 0xF0) == 224) return true;

        // 240.0.0.0/4 (Reserved for future use, includes 255.255.255.255 limited broadcast)
        if ((b[0] & 0xF0) == 240) return true;

        return false;
    }

    /// <summary>
    /// Allows only global unicast addresses. Everything else, including ranges assigned in future, is not on the public
    /// internet.
    /// </summary>
    private static bool IsBlockedIpv6(IPAddress address)
    {
        Span<byte> b = stackalloc byte[16];
        if (!address.TryWriteBytes(b, out var bytesWritten) || bytesWritten != 16)
        {
            return true;
        }

        // 64:ff9b::/96 (NAT64 well-known prefix): decided by the IPv4 address inside
        if (b[..12].SequenceEqual((ReadOnlySpan<byte>)[0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0]))
        {
            return IsBlockedIpv4(new IPAddress(b[12..16]));
        }

        // 2002::/16 (6to4): decided by the IPv4 address inside
        if (b[0] == 0x20 && b[1] == 0x02)
        {
            return IsBlockedIpv4(new IPAddress(b[2..6]));
        }

        // Outside 2000::/3: loopback, unique local, link-local, multicast, IPv4-compatible and unassigned ranges
        if ((b[0] & 0xE0) != 0x20) return true;

        // 2001::/23 (IETF protocol assignments, including Teredo, which embeds an obfuscated IPv4 address)
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] <= 0x01) return true;

        // 2001:db8::/32 and 3fff::/20 (Documentation, RFC 3849 and RFC 9637)
        return (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) ||
               (b[0] == 0x3F && b[1] == 0xFF && b[2] <= 0x0F);
    }
}
