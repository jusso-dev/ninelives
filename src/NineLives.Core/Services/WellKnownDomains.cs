using System.Collections.Frozen;

namespace NineLives.Core.Services;

/// <summary>
/// Shared platforms that attackers abuse but that a tenant also depends on. They are never blocked as a whole
/// domain and never used alone as a hunting term, because every user in the tenant would match.
/// </summary>
public static class WellKnownDomains
{
    private static readonly FrozenSet<string> Roots = FrozenSet.ToFrozenSet(
    [
        // Microsoft
        "microsoft.com", "microsoftonline.com", "microsoftonline-p.com", "msftauth.net", "msauth.net", "office.com",
        "office365.com", "office.net", "live.com", "outlook.com", "sharepoint.com", "onedrive.com", "windows.com",
        "windows.net", "windowsupdate.com", "azure.com", "azure.net", "azureedge.net", "azurewebsites.net",
        "azurefd.net", "bing.com", "skype.com", "visualstudio.com", "onmicrosoft.com", "digicert.com",

        // Other shared platforms and content networks
        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "apple.com",
        "icloud.com", "amazon.com", "amazonaws.com", "cloudfront.net", "cloudflare.com", "cloudflare.net",
        "workers.dev", "pages.dev", "akamai.net", "akamaihd.net", "akamaiedge.net", "fastly.net", "jsdelivr.net",
        "github.com", "github.io", "githubusercontent.com", "gitlab.com", "dropbox.com", "box.com", "adobe.com",
        "docusign.com", "docusign.net", "okta.com", "salesforce.com", "slack.com", "zoom.us", "atlassian.net",
        "zendesk.com", "service-now.com", "myworkday.com",
        "linkedin.com", "facebook.com", "instagram.com", "whatsapp.com", "x.com", "twitter.com", "paypal.com",
        "bit.ly", "wikipedia.org"
    ], StringComparer.OrdinalIgnoreCase);

    // Named in almost every document, web page and signed program: XML schemas and certificate authorities
    private static readonly FrozenSet<string> Infrastructure = FrozenSet.ToFrozenSet(
    [
        "w3.org", "xmlsoap.org", "openxmlformats.org", "purl.org", "schemas.microsoft.com", "ns.adobe.com", "iptc.org", "oasis-open.org", "openoffice.org",
        "inkscape.org", "sodipodi.sourceforge.net", "creativecommons.org", "bohemiancoding.com",
        "verisign.com", "symcb.com", "symcd.com", "thawte.com", "sectigo.com", "usertrust.com", "comodoca.com",
        "globalsign.com", "globalsign.net", "entrust.net", "letsencrypt.org", "lencr.org", "digicert.com"
    ], StringComparer.OrdinalIgnoreCase);

    public static bool Contains(string host) => IsWithin(host, Roots) || IsInfrastructure(host);

    /// <summary>True for hosts whose presence in a file says nothing about what the file does.</summary>
    public static bool IsInfrastructure(string host) => IsWithin(host, Infrastructure);

    /// <summary>True when the host equals one of the domains or is a subdomain of it.</summary>
    public static bool IsWithin(string host, IEnumerable<string> domains)
    {
        var normalized = host.Trim().TrimEnd('.');
        return domains.Any(domain =>
        {
            var root = domain.Trim().Trim('.');
            return root.Length > 0 &&
                   normalized.EndsWith(root, StringComparison.OrdinalIgnoreCase) &&
                   (normalized.Length == root.Length || normalized[^(root.Length + 1)] == '.');
        });
    }
}
