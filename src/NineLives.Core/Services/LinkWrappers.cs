using System.Net;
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

    [GeneratedRegex(@"/v3/__(?<url>https?:/{1,2}.+?)(?:__;?|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProofpointV3();
}
