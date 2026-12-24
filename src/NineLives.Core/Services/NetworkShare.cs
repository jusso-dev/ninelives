using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Addresses of files on other computers. Windows signs in to such a computer without asking, which gives it the user's
/// password hash.
/// </summary>
internal static partial class NetworkShare
{
    // Names that nobody can register, so they only work inside an organisation
    private static readonly string[] InternalSuffixes = [".local", ".lan", ".internal", ".intranet", ".corp", ".home", ".home.arpa", ".localdomain", ".localhost"];

    /// <summary>True for an address outside the organisation. Links to the own file server are ordinary.</summary>
    public static bool IsExternal(string address)
    {
        // "server@SSL" and "server@8080" use the web instead, which works through every firewall
        var parts = ServerOf(address).Split('@');
        var server = parts[0].TrimEnd('.');
        return server.Length > 0 && (parts.Length > 1 ||
            (IPAddress.TryParse(server, out var ip) ? !IsPrivate(ip)
                : server.Contains('.', StringComparison.Ordinal) && !InternalSuffixes.Any(suffix => server.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))));
    }

    /// <summary>True for a file on any other computer.</summary>
    public static bool IsShare(string address) => ServerOf(address).Length > 0;

    /// <summary>Returns nothing for files on the own computer and for addresses on the web.</summary>
    private static string ServerOf(string address) =>
        Server().Match(address) is { Success: true } match && match.Groups[1].Value is var server && !LocalDrive().IsMatch(server) && !server.Equals("localhost", StringComparison.OrdinalIgnoreCase) ? server : string.Empty;

    private static bool IsPrivate(IPAddress address)
    {
        address = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        if (IPAddress.IsLoopback(address) || address.IsIPv6LinkLocal || address.IsIPv6UniqueLocal || address.IsIPv6SiteLocal)
        {
            return true;
        }

        var bytes = address.GetAddressBytes();
        return address.AddressFamily == AddressFamily.InterNetwork && bytes is [10, ..] or [192, 168, ..] or [169, 254, ..] or [172, >= 16 and < 32, ..] or [100, >= 64 and < 128, ..];
    }

    /// <summary>The computer in "\\server\share", "file://server/share" and "file:///\\server\share".</summary>
    [GeneratedRegex(@"^\s*(?:file:[\\/]*|[\\/]{2})(?![?.][\\/])([^\\/\s""'<>]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Server();

    [GeneratedRegex(@"^(?:[A-Za-z][:|]|%)", RegexOptions.CultureInvariant)]
    private static partial Regex LocalDrive();

    /// <summary>Finds the addresses in a text.</summary>
    [GeneratedRegex(@"(?:\bfile:[\\/]{2,}|(?<![\\:\w])\\\\)[^\\/\s""'<>][^\s""'<>]{2,300}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    public static partial Regex InText();
}
