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
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || Original(uri, url) is not { } original ||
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
    public static string? NamedDomain(Uri address) => WellKnownDomains.IsWithin(address.SafeHost(), ["mimecast.com"]) ? Query(address, "domain") : null;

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

        if (host == "secure-web.cisco.com")
        {
            return CiscoEnd().Match(url) is { Success: true } end ? Uri.UnescapeDataString(end.Groups[1].Value) : null;
        }

        if (!WellKnownDomains.IsWithin(host, ["urldefense.proofpoint.com", "urldefense.com"]))
        {
            return null;
        }

        if (uri.AbsolutePath.StartsWith("/v3/", StringComparison.Ordinal))
        {
            return ProofpointV3().Match(url) is { Success: true } match ? match.Groups["url"].Value : null;
        }

        // Version 2 writes "%3A" as "-3A" and "/" as "_"
        return Query(uri, "u") is { } encoded ? WebUtility.UrlDecode(encoded.Replace('-', '%').Replace('_', '/')) : null;
    }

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

    [GeneratedRegex(@"/(https?%3A%2F%2F[^/?#]+)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CiscoEnd();

    [GeneratedRegex(@"/v3/__(?<url>https?:/{1,2}.+?)(?:__;?|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProofpointV3();
}
