using System.Globalization;
using System.Net;

namespace NineLives.Core.Services;

/// <summary>
/// Asks for the pages of one visit like an ordinary browser that opens a link from an email. Phishing kits show a harmless
/// page to whoever does not look like one, and many sites answer only when the cookie that they have just set comes back.
/// </summary>
internal sealed class BrowserVisit(DateTimeOffset now)
{
    // A new version comes out every four weeks, and an old one stands out
    private static readonly DateTimeOffset FirstRelease = new(2025, 12, 4, 0, 0, 0, TimeSpan.Zero);
    private const int FirstVersion = 143;
    private const int DaysBetweenReleases = 28;

    private readonly CookieJar _cookies = new(now);
    private readonly Dictionary<string, int> _reloads = new(StringComparer.Ordinal);
    private readonly string _version = (FirstVersion + Math.Max(0, (int)((now - FirstRelease).TotalDays / DaysBetweenReleases))).ToString(CultureInfo.InvariantCulture);

    /// <param name="previous">The page that has sent the visitor here itself, or null after a click or a redirect of the server.</param>
    public HttpRequestMessage Request(Uri address, Uri? previous)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, address) { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionOrLower };
        void Add(string name, string value) => request.Headers.TryAddWithoutValidation(name, value);
        var isEncrypted = address.Scheme == Uri.UriSchemeHttps;
        if (isEncrypted)
        {
            Add("sec-ch-ua", $"\"Microsoft Edge\";v=\"{_version}\", \"Chromium\";v=\"{_version}\", \"Not A(Brand\";v=\"24\"");
            Add("sec-ch-ua-mobile", "?0");
            Add("sec-ch-ua-platform", "\"Windows\"");
        }

        Add("Upgrade-Insecure-Requests", "1");
        Add("User-Agent", $"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{_version}.0.0.0 Safari/537.36 Edg/{_version}.0.0.0");
        Add("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7");
        if (isEncrypted)
        {
            Add("Sec-Fetch-Site", previous is null ? "none" : IsSameOrigin(previous, address) ? "same-origin" : PhishingInspector.GetRegistrableDomain(previous.SafeHost()) == PhishingInspector.GetRegistrableDomain(address.SafeHost()) ? "same-site" : "cross-site");
            Add("Sec-Fetch-Mode", "navigate");
            if (previous is null)
            {
                Add("Sec-Fetch-User", "?1");
            }

            Add("Sec-Fetch-Dest", "document");
        }

        if (previous is not null && (isEncrypted || previous.Scheme != Uri.UriSchemeHttps))
        {
            Add("Referer", IsSameOrigin(previous, address) ? $"{OriginOf(previous)}{previous.PathAndQuery}" : $"{OriginOf(previous)}/");
        }

        Add("Accept-Encoding", isEncrypted ? "gzip, deflate, br, zstd" : "gzip, deflate");
        Add("Accept-Language", "en-US,en;q=0.9");
        if (CookiesFor(address) is { Length: > 0 } cookies)
        {
            Add("Cookie", cookies);
        }

        return request;
    }

    public void Keep(Uri address, HttpResponseMessage response)
    {
        foreach (var cookie in response.Headers.TryGetValues("Set-Cookie", out var values) ? values : [])
        {
            _cookies.Keep(address, cookie);
        }
    }

    /// <summary>The same page can answer differently when it finds another cookie, so only the two together say where a visit has been.</summary>
    public string PlaceOf(string address) => Uri.TryCreate(address, UriKind.Absolute, out var uri) ? $"{address}\n{CookiesFor(uri)}" : address;

    /// <summary>A page can load itself once more to get a cookie back. One that does it again and again shows the state of something.</summary>
    public bool IsReload(string address)
    {
        const int maxReloads = 1;
        return (_reloads[address] = _reloads.GetValueOrDefault(address) + 1) > maxReloads;
    }

    private string CookiesFor(Uri address) => _cookies.For(address);

    /// <summary>Without the name and password that an address can have, which browsers keep to themselves.</summary>
    private static string OriginOf(Uri address) => $"{address.Scheme}://{address.IdnHost}{(address.IsDefaultPort ? string.Empty : string.Create(CultureInfo.InvariantCulture, $":{address.Port}"))}";

    private static bool IsSameOrigin(Uri one, Uri other) => OriginOf(one) == OriginOf(other);
}
