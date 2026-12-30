using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Mail security products replace links with their own address. Without the original, every phishing link in such an
/// email would look like Microsoft's or Proofpoint's site, and that site is what would be investigated.
/// </summary>
internal static partial class LinkWrappers
{
    private const int MaxLayers = 3;

    public static string Unwrap(string url)
    {
        for (var layer = 0; layer < MaxLayers; layer++)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || Original(uri, url)?.Trim() is not { Length: > 0 } original ||
                !Uri.TryCreate(original, UriKind.Absolute, out var target) || target.Scheme is not ("http" or "https"))
            {
                break;
            }

            url = original;
        }

        return url;
    }

    /// <summary>
    /// Where a link leads that a well-known site passes on, such as "https://www.google.com/url?q=...". Only for addresses
    /// that are known to do so, because anyone can write another one into the query of theirs. For all others, the address
    /// itself.
    /// </summary>
    public static Uri Destination(Uri address)
    {
        var (host, path) = (address.SafeHost(), address.AbsolutePath);
        var target = GoogleHost().IsMatch(host) ?
                path == "/url" ? Query(address, "q") ?? Query(address, "url")
                : path.StartsWith("/amp/s/", StringComparison.Ordinal) ? $"https://{path["/amp/s/".Length..]}"
                : null
            : host is "www.bing.com" && path == "/ck/a" && Query(address, "u") is { Length: > 2 } encoded ? FromBase64(encoded[2..])
            : host is "l.facebook.com" or "lm.facebook.com" or "l.instagram.com" ? Query(address, "u")
            : host is "www.linkedin.com" && path is "/redir/redirect" or "/safety/go" ? Query(address, "url")
            : host is "www.youtube.com" && path == "/redirect" ? Query(address, "q")
            : null;
        return Uri.TryCreate(target, UriKind.Absolute, out var destination) && destination.Scheme is "http" or "https" ? destination : address;
    }

    /// <summary>Mimecast tells only the domain of the original address.</summary>
    public static string? NamedDomain(Uri address) => WellKnownDomains.IsWithin(address.SafeHost(), ["mimecast.com", "mimecastprotect.com"]) ? Query(address, "domain") : null;

    private static string? Original(Uri uri, string url)
    {
        var host = uri.SafeHost();
        if (WellKnownDomains.IsWithin(host, ["safelinks.protection.outlook.com", "safelinks.protection.office365.us"]))
        {
            return Query(uri, "url");
        }

        if (WellKnownDomains.IsWithin(host, ["linkprotect.cudasvc.com"]))
        {
            return Query(uri, "a");
        }

        if (WellKnownDomains.IsWithin(host, ["clicktime.symantec.com"]))
        {
            return Query(uri, "u");
        }

        if (WellKnownDomains.IsWithin(host, ["trendmicro.com"]) && uri.AbsolutePath.StartsWith("/wis/clicktime/", StringComparison.Ordinal))
        {
            return Query(uri, "url");
        }

        if (WellKnownDomains.IsWithin(host, ["protection.sophos.com"]))
        {
            return Query(uri, "u") is { } value ? FromBase64(value) : null;
        }

        if (host == "protect2.fireeye.com")
        {
            // Trellix. The address goes to the end, with signs of its own that are not encoded, or with "*" instead of "%".
            return TrellixEnd().Match(url) is not { Success: true } last ? null
                : last.Groups[1].Value is var target && EncodedWithStars().IsMatch(target) ? Uri.UnescapeDataString(target.Replace('*', '%'))
                : target.Contains("://", StringComparison.Ordinal) ? target : Uri.UnescapeDataString(target);
        }

        // Check Point is left out. An encrypted part stands behind the address that its links show, and may be what counts, so
        // somebody could show a harmless one.
        if (host == "secure-web.cisco.com")
        {
            return CiscoEnd().Match(url) is { Success: true } end ? Uri.UnescapeDataString(end.Groups[1].Value) : null;
        }

        if (!WellKnownDomains.IsWithin(host, ["urldefense.proofpoint.com", "urldefense.com", "urldefense.us"]))
        {
            return null;
        }

        if (uri.AbsolutePath.StartsWith("/v3/", StringComparison.Ordinal))
        {
            return ProofpointV3().Match(url) is { Success: true } match ? WithReplacedSigns(match.Groups["url"].Value, match.Groups["signs"].Value) : null;
        }

        // Version 2 writes "%3A" as "-3A" and "/" as "_". Version 1 encodes it as any other site does.
        return Query(uri, "u") is not { } encoded ? null
            : uri.AbsolutePath.StartsWith("/v1/", StringComparison.Ordinal) ? encoded
            : WebUtility.UrlDecode(encoded.Replace('-', '%').Replace('_', '/'));
    }

    /// <summary>
    /// Version 3 writes "*" for a sign such as "#", "%" or "+", and "**" with a letter for several in a row: A for two, B for
    /// three. The signs are at the end. Without them, the address leads somewhere else, and often the victim's is behind a "#".
    /// </summary>
    private static string WithReplacedSigns(string url, string encodedSigns)
    {
        if (!url.Contains('*', StringComparison.Ordinal) || encodedSigns.Length == 0 || FromBase64(encodedSigns) is not { } signs)
        {
            return url;
        }

        // Some versions count characters and others bytes. The right way of counting needs all of them.
        var written = Uri.UnescapeDataString(url);
        var needed = ReplacedSigns().Matches(written).Sum(m => LengthOf(m.Value));
        var bytes = Encoding.UTF8.GetBytes(signs);
        if (needed != signs.Length && needed != bytes.Length)
        {
            return url;
        }

        var at = 0;
        return ReplacedSigns().Replace(written, m =>
        {
            var (start, length) = (at, LengthOf(m.Value));
            at += length;
            return needed == signs.Length ? signs.Substring(start, length) : Encoding.UTF8.GetString(bytes, start, length);
        });
    }

    private static int LengthOf(string replaced) => replaced.Length == 1 ? 1 : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".IndexOf(replaced[2], StringComparison.Ordinal) + 2;

    private static string? FromBase64(string value)
    {
        value = value.Replace('-', '+').Replace('_', '/').TrimEnd('=');
        var bytes = new byte[value.Length];
        return Convert.TryFromBase64String(value.PadRight((value.Length + 3) / 4 * 4, '='), bytes, out var length) ? Encoding.UTF8.GetString(bytes, 0, length) : null;
    }

    private static string? Query(Uri uri, string name)
    {
        foreach (var pair in uri.Query.TrimStart('?').Split('&'))
        {
            var separator = pair.IndexOf('=');
            if (separator > 0 && pair.AsSpan(0, separator).Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return WebUtility.UrlDecode(pair[(separator + 1)..]);
            }
        }

        return null;
    }

    [GeneratedRegex(@"^(?:www\.)?google\.[a-z]{2,3}(?:\.[a-z]{2})?$", RegexOptions.CultureInvariant)]
    private static partial Regex GoogleHost();

    [GeneratedRegex(@"[?&]u=(https?.+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TrellixEnd();

    [GeneratedRegex(@"^https?\*3A", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EncodedWithStars();

    [GeneratedRegex(@"/(https?%3A%2F%2F[^/?#]+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CiscoEnd();

    [GeneratedRegex(@"\*\*[\w-]|\*", RegexOptions.ECMAScript)]
    private static partial Regex ReplacedSigns();

    [GeneratedRegex(@"/v3/__(?<url>https?:/{1,2}.+?)(?:__;(?<signs>[\w\-=]{0,4000})|__|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProofpointV3();
}
