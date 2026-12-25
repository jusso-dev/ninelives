using System.Globalization;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// The cookies of one visit (RFC 6265). The one of .NET changes values with commas and keeps only twenty for a site, which a
/// page can notice.
/// </summary>
internal sealed class CookieJar(DateTimeOffset now)
{
    private const int MaxCookies = 400;
    private const int MaxLength = 4096;

    private readonly List<(string Name, string Value, string Domain, bool IsHostOnly, string Path, bool IsSecure)> _cookies = [];

    public void Keep(Uri address, string cookie)
    {
        var parts = cookie.Split(';');
        var separator = parts[0].IndexOf('=');
        var name = parts[0][..Math.Max(0, separator)].Trim();
        var value = parts[0][(separator + 1)..].Trim();
        if (name.Length == 0 || name.Length + value.Length > MaxLength || parts[0].Any(char.IsControl))
        {
            return;
        }

        var (host, domain, path, isSecure, isExpired) = (address.IdnHost.ToLowerInvariant(), (string?)null, (string?)null, false, false);
        bool? hasAge = null;
        foreach (var part in parts.Skip(1))
        {
            var at = part.IndexOf('=');
            var setting = at < 0 ? string.Empty : part[(at + 1)..].Trim();
            switch ((at < 0 ? part : part[..at]).Trim().ToLowerInvariant())
            {
                case "domain":
                    domain = setting.TrimStart('.').ToLowerInvariant();
                    break;
                case "path":
                    path = setting.StartsWith('/') ? setting : null;
                    break;
                case "secure":
                    isSecure = true;
                    break;
                case "max-age" when long.TryParse(setting, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var seconds):
                    // Counts more than a date
                    (hasAge, isExpired) = (true, seconds <= 0);
                    break;
                case "expires" when hasAge is null && DateTimeOffset.TryParse(setting.Replace('-', ' '), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var end):
                    isExpired = end <= now;
                    break;
            }
        }

        // Nobody can set one for another site, or for all sites under an ending
        if (domain is { Length: > 0 } && (!WellKnownDomains.IsWithin(host, [domain]) || (domain != host && PhishingInspector.GetRegistrableDomain($"x.{domain}") != PhishingInspector.GetRegistrableDomain(domain))))
        {
            return;
        }

        var site = domain is { Length: > 0 } ? domain : host;
        path ??= address.AbsolutePath.LastIndexOf('/') is var end2 and > 0 ? address.AbsolutePath[..end2] : "/";
        _cookies.RemoveAll(c => c.Name == name && c.Domain == site && c.Path == path);
        if (!isExpired && _cookies.Count < MaxCookies)
        {
            _cookies.Add((name, value, site, domain is null or "", path, isSecure));
        }
    }

    public string For(Uri address)
    {
        var host = address.IdnHost.ToLowerInvariant();
        var header = new StringBuilder();
        foreach (var cookie in _cookies.Where(c =>
            (c.Domain == host || (!c.IsHostOnly && WellKnownDomains.IsWithin(host, [c.Domain]))) && (!c.IsSecure || address.Scheme == Uri.UriSchemeHttps) && IsBelow(address.AbsolutePath, c.Path)).OrderByDescending(c => c.Path.Length))
        {
            header.Append(header.Length > 0 ? "; " : string.Empty).Append(cookie.Name).Append('=').Append(cookie.Value);
        }

        return header.ToString();
    }

    private static bool IsBelow(string path, string start) =>
        path.StartsWith(start, StringComparison.Ordinal) && (path.Length == start.Length || start.EndsWith('/') || path[start.Length] == '/');
}
