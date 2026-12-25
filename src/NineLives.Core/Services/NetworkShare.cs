using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Addresses of files on other computers. Windows signs in to such a computer without asking, which gives it the user's
/// password hash.
/// </summary>
internal static partial class NetworkShare
{
    /// <summary>The line for a file on a computer outside the organisation, which a rule looks for.</summary>
    public const string Listed = "shortcut to a file share: ";

    private const int MaxListed = 20;

    // Names that nobody can register, so they only work inside an organisation
    private static readonly string[] InternalSuffixes = [".local", ".lan", ".internal", ".intranet", ".corp", ".home", ".home.arpa", ".localdomain", ".localhost"];

    /// <summary>True for a file on any other computer.</summary>
    /// <param name="isPage">In a page, two slashes stand for a site on the web.</param>
    public static bool IsShare(string address, bool isPage = false) => ServerOf(address, isPage).Length > 0;

    /// <summary>True for an address outside the organisation. Links to the own file server are ordinary.</summary>
    /// <param name="ownDomains">Domains of the organisation, which are also the names of its servers.</param>
    public static bool IsExternal(string address, IReadOnlyCollection<string> ownDomains, bool isPage = false)
    {
        // "server@SSL" and "server@8080" use the web instead, which works through every firewall
        var parts = ServerOf(address, isPage).Split('@');
        var server = parts[0].TrimEnd('.');
        return server.Length > 0 && !WellKnownDomains.IsWithin(server, ownDomains) && (parts.Length > 1 ||
            (IPAddress.TryParse(server, out var ip) ? !IsPrivate(ip)
                : server.Contains('.', StringComparison.Ordinal) && !InternalSuffixes.Any(suffix => server.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))));
    }

    /// <summary>True when the address begins with what can be the name of a server, and not with a pattern of a search.</summary>
    public static bool IsServerName(string address) => ServerName().IsMatch(ServerOf(address, isPage: false));

    /// <summary>Lists the files on computers outside the organisation.</summary>
    /// <returns>True when there is a file on any other computer.</returns>
    public static bool Add(IEnumerable<string> addresses, IReadOnlyCollection<string> ownDomains, StringBuilder listing, bool isPage = false)
    {
        var isAny = false;
        var listed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var address in addresses.Where(a => IsShare(a, isPage)))
        {
            isAny = true;
            if (IsExternal(address, ownDomains, isPage) && listed.Count < MaxListed && listed.Add(address))
            {
                listing.Append(Listed).Append(ArchiveInspector.Printable(address)).Append('\n');
            }
        }

        return isAny;
    }

    /// <summary>
    /// Returns nothing for files on the own computer and for addresses on the web. Windows understands many spellings:
    /// "\\server\share", "//server/share", "file://server/share", "file:///\\server\share" and "\\?\UNC\server\share".
    /// </summary>
    private static string ServerOf(string address, bool isPage)
    {
        // The name of the computer is at the beginning, whatever follows
        const int maxFront = 1000;
        var start = 0;
        while (start < address.Length && (char.IsControl(address[start]) || address[start] is ' ' or '"' or '\''))
        {
            start++;
        }

        if (start == address.Length || address[start] is not ('\\' or '/' or 'f' or 'F'))
        {
            return string.Empty;
        }

        var text = string.Concat(address.Substring(start, Math.Min(maxFront, address.Length - start)).Where(ch => !char.IsControl(ch)));
        var isFile = text.StartsWith("file:", StringComparison.OrdinalIgnoreCase);
        text = isFile ? Uri.UnescapeDataString(text["file:".Length..]) : text;
        var rest = text.TrimStart('/', '\\');
        var slashes = text.Length - rest.Length;

        // Three of them are in front of a path on the own computer
        if (slashes < 2 || (isFile && slashes == 3) || (isPage && !isFile && text[1] != '\\'))
        {
            return slashes == 1 && ObjectManager().Match(rest) is { Success: true } path ? path.Groups[1].Value : string.Empty;
        }

        if (rest.StartsWith('?') || (rest.StartsWith('.') && rest.Length > 1 && rest[1] is '\\' or '/'))
        {
            return Device().Match(rest) is { Success: true } device ? device.Groups[1].Value : string.Empty;
        }

        var server = Server().Match(rest).Value;
        if (isFile && server.ToLowerInvariant() is "localhost" or "127.0.0.1" or "[::1]" && rest[server.Length..] is ['/' or '\\', '/' or '\\', ..] path2)
        {
            // Another address behind the name of the own computer
            return ServerOf(path2, isPage: false);
        }

        return server.Length == 0 || LocalDrive().IsMatch(server) || server.Equals("localhost", StringComparison.OrdinalIgnoreCase) ? string.Empty : server;
    }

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

    [GeneratedRegex(@"^[^\\/\s""'<>|]+", RegexOptions.CultureInvariant)]
    private static partial Regex Server();

    [GeneratedRegex(@"^[\p{L}\p{N}\-_]+(?:\.[\p{L}\p{N}\-_]+)*\.?(?:@\w+)*$", RegexOptions.CultureInvariant)]
    private static partial Regex ServerName();

    /// <summary>The long form, in which Windows does not check the rest.</summary>
    [GeneratedRegex(@"^[?.][\\/]+UNC[\\/]+([^\\/\s""'<>|]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Device();

    [GeneratedRegex(@"^\?\?[\\/]+UNC[\\/]+([^\\/\s""'<>|]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ObjectManager();

    /// <summary>A letter, or a variable that can only stand for one. In front of more, it is a part of the name.</summary>
    [GeneratedRegex(@"^(?:[A-Za-z][:|]|%[^%]*%?$)", RegexOptions.CultureInvariant)]
    private static partial Regex LocalDrive();

    /// <summary>Finds the addresses in a text.</summary>
    [GeneratedRegex(@"(?:\bfile:[\\/]{2,}|(?<![\\\w/])(?<!\b[A-Za-z]:)(?:\\\\|\\\?\?\\UNC\\|\\/))[^\\/\s""'<>][^\s""'<>]{2,300}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    public static partial Regex InText();
}
