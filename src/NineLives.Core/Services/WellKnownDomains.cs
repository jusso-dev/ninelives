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

    // What nearly everybody uses at work or at home. An action against one of them would hit all of these people.
    private static readonly FrozenSet<string> Everyday = FrozenSet.ToFrozenSet(
    [
        // Mailboxes
        "gmail.com", "googlemail.com", "hotmail.com", "hotmail.co.uk", "hotmail.fr", "outlook.de", "outlook.fr", "msn.com", "yahoo.com", "yahoo.co.uk", "yahoo.co.jp", "yahoo.de", "yahoo.fr", "ymail.com", "icloud.com", "me.com", "mac.com",
        "aol.com", "proton.me", "protonmail.com", "pm.me", "gmx.de", "gmx.net", "gmx.at", "gmx.ch", "gmx.com", "web.de", "t-online.de", "freenet.de", "mail.com", "mail.ru", "yandex.ru", "yandex.com", "zoho.com", "fastmail.com", "tutanota.com",
        "orange.fr", "free.fr", "laposte.net", "libero.it", "bigpond.com", "optusnet.com.au", "btinternet.com", "comcast.net", "verizon.net", "att.net", "qq.com", "163.com", "naver.com",

        // Pages, forms, files and short links of many authors
        "medium.com", "substack.com", "wordpress.com", "wordpress.org", "tumblr.com", "weebly.com", "blogger.com", "notion.so", "canva.com", "typeform.com", "jotform.com", "surveymonkey.com", "forms.gle", "goo.gl", "youtu.be", "maps.app.goo.gl",
        "tinyurl.com", "t.co", "lnkd.in", "ow.ly", "buff.ly", "is.gd", "cutt.ly", "rebrand.ly", "t.ly", "aka.ms", "1drv.ms", "linktr.ee", "wetransfer.com", "we.tl", "mediafire.com", "mega.nz", "scribd.com", "issuu.com", "docsend.com",
        "pastebin.com", "archive.org", "archive.ph", "translate.goog", "reddit.com", "redd.it", "quora.com", "pinterest.com", "tiktok.com", "vimeo.com", "flickr.com", "imgur.com", "telegram.org", "t.me", "discord.com", "discordapp.com",
        "trello.com", "evernote.com", "figma.com", "miro.com", "sourceforge.net", "stackoverflow.com", "stackexchange.com", "npmjs.com", "npmjs.org", "pypi.org", "nuget.org", "docker.com", "docker.io", "hub.docker.com",

        // Services and networks behind other sites
        "cloud.microsoft", "microsoft365.com", "sharepointonline.com", "live.net", "office365.us", "msftconnecttest.com", "msftncsi.com", "googletagmanager.com", "google-analytics.com", "doubleclick.net", "googlesyndication.com", "googleadservices.com",
        "mzstatic.com", "gravatar.com", "typekit.net", "fontawesome.com", "jquery.com", "bootstrapcdn.com", "unpkg.com", "akamaized.net", "edgekey.net", "edgesuite.net", "fbcdn.net", "twimg.com", "licdn.com", "ytimg.com", "ggpht.com", "gvt1.com",
        "sendgrid.net", "sendgrid.com", "list-manage.com", "mailchimp.com", "mandrillapp.com", "mailchimpapp.net", "hubspot.com", "hubspotemail.net", "constantcontact.com", "rs6.net", "exacttarget.com", "awstrack.me", "mimecast.com",
        "proofpoint.com", "urldefense.com", "stripe.com", "shopify.com", "squarespace.com", "wix.com", "godaddy.com", "webex.com", "cisco.com", "zoom.com", "teamviewer.com", "oracle.com", "sap.com", "ibm.com", "vmware.com", "intuit.com",
        "xero.com", "mozilla.org", "mozilla.com", "firefox.com", "ubuntu.com", "debian.org", "python.org", "spotify.com", "ebay.com", "ebay.co.uk", "ebay.de", "booking.com", "airbnb.com", "uber.com", "ups.com", "visa.com", "mastercard.com",
        "bbc.co.uk", "bbc.com", "cnn.com", "nytimes.com", "theguardian.com"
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

    /// <summary>
    /// True for a site that must not be blocked, published or searched for as a whole: all of the above, the names of the known
    /// brands, mailboxes and other services of everyday use, and endings such as "vercel.app", under which every customer has a
    /// site.
    /// </summary>
    public static bool IsUsedByMany(string host)
    {
        host = host.Trim().TrimEnd('.');
        return Contains(host) || (!IsSiteOfCustomer(host) && (IsWithin(host, Everyday) || BrandImpersonation.IsOfKnownBrand(PhishingInspector.GetRegistrableDomain(host)))) ||
            (host.Count(ch => ch == '.') == 1 && PublicSuffixes.Contains(host));
    }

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

    [GeneratedRegex(@"[\w-]\.(?:pages\.dev|workers\.dev|github\.io|azurewebsites\.net|azurefd\.net|cloudfront\.net|onmicrosoft\.com|zendesk\.com|service-now\.com|wordpress\.com|tumblr\.com|substack\.com|weebly\.com|typeform\.com|translate\.goog|(?:blob|z\d{1,3}\.web)\.core\.windows\.net|s3(?:-[\w-]{1,40})?(?:\.[\w-]{1,40}){0,2}\.amazonaws\.com)\.?$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SiteOfCustomer();

    [GeneratedRegex(@"^(?:www|support|help|login|signon|status|developer|docs|community|hi|admin|form|api|public-api|widgets|wp|s\d|i\d|v\d|assets|static|files|en|pages)\.(?:zendesk|service-now|wordpress|tumblr|substack|weebly|typeform)\.com\.?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SiteOfPlatform();

    [GeneratedRegex(@"^([\w-]+?)(?:-my|-admin|-files|-myfiles)?\.", RegexOptions.CultureInvariant)]
    private static partial Regex NameOnPlatform();

    /// <summary>Behind the name, SharePoint writes what the site is for, as in "contoso-my".</summary>
    [GeneratedRegex(@"^(?!(?:www|login|help|support|status|app|docs|developer|community|api|files|join|my)\.)(?:[\w-]+\.)*?([\w-]+?)(?:-my|-admin|-files|-myfiles)?\.(?:sharepoint\.com|okta\.com|zendesk\.com|service-now\.com|atlassian\.net|(?:enterprise\.)?slack\.com|my\.salesforce\.com|(?:blob|z\d{1,3}\.web)\.core\.windows\.net)\.?$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NameOfCustomer();
}
