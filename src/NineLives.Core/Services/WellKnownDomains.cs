using System.Collections.Frozen;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Shared platforms that attackers abuse but that a tenant also depends on. They are never blocked as a whole
/// domain and never used alone as a hunting term, because every user in the tenant would match.
/// </summary>
public static partial class WellKnownDomains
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

    // Anyone can put pages, files and programs there, and phishing pages often are
    private static readonly FrozenSet<string> Hosters = FrozenSet.ToFrozenSet(
    [
        "azurewebsites.net", "azurefd.net", "azureedge.net", "core.windows.net", "cloudapp.azure.com", "onmicrosoft.com", "sharepoint.com", "onedrive.com",
        "googleapis.com", "googleusercontent.com", "docs.google.com", "drive.google.com", "script.google.com", "sites.google.com",
        "amazonaws.com", "cloudfront.net", "workers.dev", "pages.dev", "akamai.net", "akamaihd.net", "akamaiedge.net", "fastly.net", "jsdelivr.net",
        "github.com", "github.io", "githubusercontent.com", "gitlab.com", "dropbox.com", "box.com", "bit.ly",
        "forms.office.com", "sway.office.com", "customervoice.microsoft.com", "acrobat.adobe.com", "atlassian.net", "my.salesforce.com"
    ], StringComparer.OrdinalIgnoreCase);

    // Named in almost every document, web page and signed program: XML schemas and certificate authorities
    private static readonly FrozenSet<string> Infrastructure = FrozenSet.ToFrozenSet(
    [
        "w3.org", "xmlsoap.org", "openxmlformats.org", "purl.org", "schemas.microsoft.com", "ns.adobe.com", "iptc.org", "oasis-open.org", "openoffice.org",
        "inkscape.org", "sodipodi.sourceforge.net", "creativecommons.org", "bohemiancoding.com",
        "verisign.com", "symcb.com", "symcd.com", "thawte.com", "sectigo.com", "usertrust.com", "comodoca.com",
        "globalsign.com", "globalsign.net", "entrust.net", "letsencrypt.org", "lencr.org", "digicert.com"
    ], StringComparer.OrdinalIgnoreCase);

    /// <summary>True for a site that many use. The part of a platform that belongs to one customer, such as "contoso.pages.dev", is none.</summary>
    public static bool Contains(string host) => (IsWithin(host, Roots) && !IsSiteOfCustomer(host)) || IsInfrastructure(host);

    /// <summary>True for a site that many use and whose owner answers for what is there.</summary>
    public static bool HasOnlyOwnContent(string host) => Contains(host) && !IsWithin(host, Hosters);

    /// <summary>False for two customers of a platform, such as "contoso.sharepoint.com" and "fabrikam.sharepoint.com".</summary>
    public static bool HaveSameOwner(string host, string other)
    {
        if (PhishingInspector.GetRegistrableDomain(host) != PhishingInspector.GetRegistrableDomain(other))
        {
            return false;
        }

        // Each of them also has sites of the platform itself
        var (customer, second) = (NameOfCustomer().Match(host), NameOfCustomer().Match(other));
        return !customer.Success || !second.Success || customer.Groups[1].Value.Equals(second.Groups[1].Value, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>True for a site whose first part was chosen by a customer of the platform.</summary>
    public static bool IsSiteOfCustomer(string host) => SiteOfCustomer().IsMatch(host) && !SiteOfPlatform().IsMatch(host);

    /// <summary>
    /// True for the domains of the organisation and for its sites on platforms, such as "contoso.zendesk.com" and
    /// "contoso-my.sharepoint.com" when "contoso.com" is one of its domains.
    /// </summary>
    public static bool IsOfOrganisation(string host, IReadOnlyCollection<string> ownDomains)
    {
        if (IsWithin(host, ownDomains))
        {
            return true;
        }

        var name = IsWithin(host, Roots) && !IsInfrastructure(host) ? NameOnPlatform().Match(host).Groups[1].Value : string.Empty;
        return name.Length > 0 && ownDomains.Any(domain => name.Equals(PhishingInspector.GetRegistrableDomain(domain.Trim().Trim('.')).Split('.')[0], StringComparison.OrdinalIgnoreCase));
    }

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

    [GeneratedRegex(@"[\w-]\.(?:pages\.dev|workers\.dev|github\.io|azurewebsites\.net|azurefd\.net|cloudfront\.net|onmicrosoft\.com|zendesk\.com|service-now\.com|(?:blob|z\d{1,3}\.web)\.core\.windows\.net|s3(?:-[\w-]{1,40})?(?:\.[\w-]{1,40}){0,2}\.amazonaws\.com)\.?$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SiteOfCustomer();

    [GeneratedRegex(@"^(?:www|support|help|login|signon|status|developer|docs|community|hi)\.(?:zendesk|service-now)\.com\.?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SiteOfPlatform();

    [GeneratedRegex(@"^([\w-]+?)(?:-my|-admin|-files|-myfiles)?\.", RegexOptions.CultureInvariant)]
    private static partial Regex NameOnPlatform();

    /// <summary>Behind the name, SharePoint writes what the site is for, as in "contoso-my".</summary>
    [GeneratedRegex(@"^(?!(?:www|login|help|support|status|app|docs|developer|community|api|files|join|my)\.)(?:[\w-]+\.)*?([\w-]+?)(?:-my|-admin|-files|-myfiles)?\.(?:sharepoint\.com|okta\.com|zendesk\.com|service-now\.com|atlassian\.net|(?:enterprise\.)?slack\.com|my\.salesforce\.com|(?:blob|z\d{1,3}\.web)\.core\.windows\.net)\.?$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NameOfCustomer();
}
