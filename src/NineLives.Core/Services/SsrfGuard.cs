using System.Net;
using System.Net.Sockets;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

public sealed class SsrfGuard : ISsrfGuard
{
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _dnsResolver;

    public SsrfGuard()
        : this(static (host, ct) => Dns.GetHostAddressesAsync(host, ct))
    {
    }

    internal SsrfGuard(Func<string, CancellationToken, Task<IPAddress[]>> dnsResolver)
    {
        _dnsResolver = dnsResolver ?? throw new ArgumentNullException(nameof(dnsResolver));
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

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return new SsrfValidationResult(false, "URLs containing embedded userinfo credentials are not permitted.", []);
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

    private static bool IsBlockedIpv6(IPAddress address)
    {
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.IPv6None))
        {
            return true;
        }

        Span<byte> b = stackalloc byte[16];
        if (!address.TryWriteBytes(b, out var bytesWritten) || bytesWritten != 16)
        {
            return true;
        }

        // :: (Unspecified)
        var allZero = true;
        for (var i = 0; i < 16; i++)
        {
            if (b[i] != 0)
            {
                allZero = false;
                break;
            }
        }
        if (allZero) return true;

        // fc00::/7 (Unique Local Addresses)
        if ((b[0] & 0xFE) == 0xFC) return true;

        // fe80::/10 (Link-local)
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;

        // fec0::/10 (Deprecated site-local)
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0xC0) return true;

        // ff00::/8 (Multicast)
        if (b[0] == 0xFF) return true;

        // 2001:db8::/32 (Documentation, RFC 3849)
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) return true;

        // 100::/64 (Discard-only, RFC 6666)
        if (b[0] == 0x01 && b[1] == 0x00 &&
            b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0)
        {
            return true;
        }

        // 64:ff9b::/96 (NAT64 well-known prefix — inspect embedded IPv4)
        if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B &&
            b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
            b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0)
        {
            return IsBlockedIpv4(new IPAddress(b[12..16]));
        }

        // 64:ff9b:1::/48 (NAT64 local-use prefix, RFC 8215)
        if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B && b[4] == 0x00 && b[5] == 0x01) return true;

        // 2001::/32 (Teredo tunnelling — embeds an obfuscated IPv4 address)
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) return true;

        // 2002::/16 (6to4 — inspect embedded IPv4)
        if (b[0] == 0x20 && b[1] == 0x02)
        {
            return IsBlockedIpv4(new IPAddress(b[2..6]));
        }

        // ::/96 (Deprecated IPv4-compatible IPv6)
        if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
            b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
            b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0)
        {
            return true;
        }

        return false;
    }
}
