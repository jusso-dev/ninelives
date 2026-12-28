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
        "microsoft.com", "microsoftonline.com", "microsoftonline-p.com", "microsoftonline.us", "microsoftonline.cn", "login.chinacloudapi.cn", "msftauth.net", "msauth.net", "office.com",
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

    // Anyone can have an address there
    private static readonly FrozenSet<string> Mailboxes = FrozenSet.ToFrozenSet(
    [
        "gmail.com", "googlemail.com", "hotmail.com", "hotmail.co.uk", "hotmail.fr", "outlook.de", "outlook.fr", "msn.com", "yahoo.com", "yahoo.co.uk", "yahoo.co.jp", "yahoo.de", "yahoo.fr", "ymail.com", "icloud.com", "me.com", "mac.com",
        "aol.com", "proton.me", "protonmail.com", "pm.me", "gmx.de", "gmx.net", "gmx.at", "gmx.ch", "gmx.com", "web.de", "mail.com", "mail.ru", "yandex.ru", "yandex.com", "fastmail.com", "tutanota.com",
        "qq.com", "163.com", "naver.com",
        "live.com", "live.com.au", "outlook.com", "outlook.com.au", "yahoo.com.au", "rocketmail.com", "bigpond.net.au", "optusnet.com.au", "btinternet.com", "t-online.de"
    ], StringComparer.OrdinalIgnoreCase);

    // What nearly everybody uses at work or at home. An action against one of them would hit all of these people.
    private static readonly FrozenSet<string> Everyday = FrozenSet.ToFrozenSet(
    [
        // Pages, forms, files and short links of many authors
        "wordpress.org", "surveymonkey.com", "surveymonkeyuser.com", "forms.gle", "goo.gl", "youtu.be", "maps.app.goo.gl",
        "tinyurl.com", "t.co", "lnkd.in", "ow.ly", "buff.ly", "is.gd", "cutt.ly", "rebrand.ly", "t.ly", "aka.ms", "1drv.ms", "linktr.ee", "wetransfer.com", "we.tl", "mediafire.com", "mega.nz", "scribd.com", "issuu.com", "docsend.com",
        "pastebin.com", "archive.org", "archive.ph", "reddit.com", "redd.it", "quora.com", "pinterest.com", "tiktok.com", "vimeo.com", "flickr.com", "imgur.com", "telegram.org", "t.me", "discord.com", "discordapp.com",
        "trello.com", "evernote.com", "figma.com", "miro.com", "stackoverflow.com", "stackexchange.com", "npmjs.com", "npmjs.org", "pypi.org", "nuget.org", "docker.com", "docker.io", "hub.docker.com",

        // Services and networks behind other sites
        "cloud.microsoft", "powerbi.com", "powerapps.com", "powerautomate.com", "onenote.com", "onenote.net", "svc.ms", "gfx.ms", "s-microsoft.com", "microsoftedge.com", "azureml.ms", "recaptcha.net", "googlevideo.com", "gvt2.com", "withgoogle.com",
        "atlassian.com", "bitbucket.org", "slack-edge.com", "slackb.com", "zoomgov.com", "mimecastprotect.com", "duosecurity.com", "crowdstrike.com", "okta-emea.com", "oktacdn.com", "servicenow.com", "workday.com",
        "adobe.io", "dropboxusercontent.com", "microsoft.us", "azure.us", "windows365.com", "yammer.com", "sway.com", "msecnd.net", "aspnetcdn.com", "msidentity.com", "msedge.net", "msocdn.com", "msftauthimages.net", "sfx.ms", "aadcdn.ms",
        "aadrm.com", "clarity.ms", "youtube-nocookie.com", "chrome.com", "android.com", "jira.com", "atl-paas.net", "tableau.com", "onelogin.com", "pingidentity.com", "1password.com", "lastpass.com", "bitwarden.com", "successfactors.com", "ariba.com",
        "concursolutions.com", "netsuite.com", "sage.com", "adp.com", "paychex.com", "gusto.com", "quickbooks.com", "datev.de", "asana.com", "monday.com", "airtable.com", "smartsheet.com", "mailgun.org", "barracudanetworks.com", "sophos.com", "trendmicro.com",
        "microsoft365.com", "sharepointonline.com", "live.net", "office365.us", "msftconnecttest.com", "msftncsi.com", "googletagmanager.com", "google-analytics.com", "doubleclick.net", "googlesyndication.com", "googleadservices.com",
        "mzstatic.com", "gravatar.com", "typekit.net", "fontawesome.com", "jquery.com", "bootstrapcdn.com", "unpkg.com", "akamaized.net", "edgekey.net", "edgesuite.net", "fbcdn.net", "twimg.com", "licdn.com", "ytimg.com", "ggpht.com", "gvt1.com",
        "sendgrid.com", "mailchimp.com", "mandrillapp.com", "mailchimpapp.net", "hubspot.com", "constantcontact.com", "rs6.net", "mimecast.com",
        "proofpoint.com", "urldefense.com", "urldefense.us", "stripe.com", "godaddy.com", "cisco.com", "zoom.com", "teamviewer.com", "oracle.com", "sap.com", "ibm.com", "vmware.com", "intuit.com",
        "xero.com", "mozilla.org", "mozilla.com", "firefox.com", "ubuntu.com", "debian.org", "python.org", "spotify.com", "ebay.com", "ebay.co.uk", "ebay.de", "booking.com", "airbnb.com", "uber.com", "ups.com", "visa.com", "mastercard.com",
        "www.gov.uk", "hmrc.gov.uk", "tax.service.gov.uk", "www.nhs.uk", "nhs.net", "my.gov.au", "ato.gov.au", "servicesaustralia.gov.au", "asic.gov.au", "abr.gov.au", "irs.gov", "usa.gov", "login.gov", "elster.de",
        "commbank.com.au", "westpac.com.au", "anz.com", "anz.com.au", "nab.com.au", "hsbc.com", "hsbc.co.uk", "barclays.co.uk", "lloydsbank.co.uk", "natwest.com", "sparkasse.de", "deutsche-bank.de", "commerzbank.de", "bankofamerica.com",
        "citi.com", "americanexpress.com", "service.gov.uk", "service.nsw.gov.au", "business.gov.au", "health.gov.au", "bom.gov.au", "auspost.com.au", "royalmail.com", "deutschepost.de", "telstra.com", "telstra.com.au", "myob.com", "deepl.com", "openai.com", "chatgpt.com", "claude.ai", "anthropic.com",
        "bbc.co.uk", "bbc.com", "cnn.com", "nytimes.com", "theguardian.com"
    ], StringComparer.OrdinalIgnoreCase);

    // Here, the sites in front of the name belong to customers and authors, apart from a few
    private static readonly FrozenSet<string> WithCustomers = FrozenSet.ToFrozenSet(
    [
        "medium.com", "substack.com", "wordpress.com", "tumblr.com", "weebly.com", "blogger.com", "notion.so", "canva.com", "typeform.com", "jotform.com", "sourceforge.net", "translate.goog", "list-manage.com", "sendgrid.net", "exacttarget.com",
        "awstrack.me", "hubspotemail.net", "shopify.com", "squarespace.com", "wix.com", "webex.com", "zoho.com", "t-online.de", "freenet.de", "orange.fr", "free.fr", "laposte.net", "libero.it", "bigpond.com", "optusnet.com.au", "btinternet.com",
        "comcast.net", "verizon.net", "att.net", "zendesk.com", "service-now.com", "dynamics.com", "statuspage.io", "force.com", "github.dev", "b2clogin.com", "ciamlogin.com"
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

    private static readonly FrozenSet<string> MailingServices = FrozenSet.ToFrozenSet(
    [
        "list-manage.com", "sendgrid.net", "hubspotlinks.com", "hubspotemail.net", "rs6.net", "exacttarget.com", "exct.net", "mandrillapp.com", "klaviyomail.com", "mjt.lu", "mailgun.org", "customeriomail.com", "awstrack.me", "emltrk.com", "mlsend.com",
        "en25.com", "sparkpostmail.com", "intercom-mail.com", "intercom-clicks.com", "cleverreach.com", "rapidmail.de", "newsletter2go.com"
    ], StringComparer.OrdinalIgnoreCase);

    // Among the sites of everyday use, those where the page behind a link is somebody else's, or that send their visitors on
    private static readonly FrozenSet<string> Carriers = FrozenSet.ToFrozenSet(
    [
        "wetransfer.com", "mediafire.com", "mega.nz", "scribd.com", "issuu.com", "docsend.com", "pastebin.com", "archive.org", "archive.ph", "discord.com", "discordapp.com", "dropboxusercontent.com", "adobe.io", "svc.ms",
        "googletagmanager.com", "doubleclick.net", "googleadservices.com", "googlesyndication.com", "google-analytics.com", "clarity.ms", "sendgrid.com", "mailchimp.com", "mailchimpapp.net", "constantcontact.com", "drive.proton.me", "files.slack.com",
        "translate.goog", "notion.so", "weebly.com", "wordpress.com", "blogger.com", "tumblr.com", "wix.com", "squarespace.com", "shopify.com", "sourceforge.net", "force.com",
        "mimecast.com", "mimecastprotect.com"
    ], StringComparer.OrdinalIgnoreCase);

    // Forms, notes and boards of others, which surveys and colleagues also use
    private static readonly FrozenSet<string> Workplaces = FrozenSet.ToFrozenSet(
    [
        "surveymonkey.com", "trello.com", "evernote.com", "figma.com", "miro.com", "sway.com", "powerapps.com", "powerautomate.com", "powerbi.com", "onenote.com", "airtable.com", "smartsheet.com", "monday.com", "asana.com", "medium.com", "substack.com",
        "dynamics.com", "zoho.com", "typeform.com", "jotform.com", "canva.com", "hubspot.com", "forms.microsoft.com", "forms.cloud.microsoft", "sway.cloud.microsoft", "onedrive.live.com", "icloud.com"
    ], StringComparer.OrdinalIgnoreCase);

    // One of their links says nothing about the next one
    private static readonly FrozenSet<string> Shorteners = FrozenSet.ToFrozenSet(
    [
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "forms.gle", "1drv.ms", "aka.ms", "lnkd.in", "is.gd", "v.gd", "t.ly", "ow.ly", "buff.ly", "cutt.ly", "rebrand.ly", "rb.gy", "shorturl.at", "s.id", "qrco.de", "q-r.to", "qr.ae", "tiny.cc",
        "bl.ink", "short.io", "dub.sh", "g.page", "fb.me", "youtu.be", "amzn.to", "db.tt", "we.tl", "linktr.ee", "short.gy", "urlz.fr", "surl.li", "t.me", "wa.me"
    ], StringComparer.OrdinalIgnoreCase);

    // Named in almost every document, web page and signed program: XML schemas and certificate authorities
    private static readonly FrozenSet<string> Infrastructure = FrozenSet.ToFrozenSet(
    [
        "w3.org", "schema.org", "xmlsoap.org", "openxmlformats.org", "purl.org", "schemas.microsoft.com", "ns.adobe.com", "iptc.org", "oasis-open.org", "openoffice.org",
        "inkscape.org", "sodipodi.sourceforge.net", "creativecommons.org", "bohemiancoding.com", "idpf.org", "daisy.org", "dublincore.org",
        "verisign.com", "symcb.com", "symcd.com", "thawte.com", "sectigo.com", "usertrust.com", "comodoca.com",
        "globalsign.com", "globalsign.net", "entrust.net", "letsencrypt.org", "lencr.org", "digicert.com"
    ], StringComparer.OrdinalIgnoreCase);

    /// <summary>True for a site that many use. The part of a platform that belongs to one customer, such as "contoso.pages.dev", is none.</summary>
    public static bool Contains(string host) => (IsWithin(host, Roots) && !IsSiteOfCustomer(host)) || IsInfrastructure(host);

    /// <summary>True for a private mailbox at a provider.</summary>
    public static bool IsMailbox(string domain) => Mailboxes.Contains(domain);

    /// <summary>
    /// True for a site that must not be blocked, published or searched for as a whole: all of the above, the names of the known
    /// brands, mailboxes and other services of everyday use, and endings such as "vercel.app", under which every customer has a
    /// site.
    /// </summary>
    public static bool IsUsedByMany(string host)
    {
        host = host.Trim().TrimEnd('.');
        return Contains(host) || IsWithin(host, Everyday) || IsWithin(host, Mailboxes.Except(WithCustomers)) || BrandImpersonation.IsOfKnownBrand(PhishingInspector.GetRegistrableDomain(host)) && !IsSiteOfCustomer(host) ||
            WithCustomers.Contains(host) || (SiteOfPlatform().IsMatch(host) && IsWithin(host, WithCustomers)) || (host.Count(ch => ch == '.') == 1 && PublicSuffixes.Contains(host));
    }

    /// <summary>True for a site that many use and whose owner answers for what is there.</summary>
    public static bool HasOnlyOwnContent(string host) => Contains(host) && !IsWithin(host, Hosters);

    /// <summary>
    /// The place at a link for which one party answers: a site, or one page where anyone can put pages, as at a hoster. Empty
    /// for a site that answers for all of its pages.
    /// </summary>
    public static string PlaceOf(Uri address)
    {
        var host = address.SafeHost();
        return IsWithin(host, Shorteners) ? $"{host}{address.PathAndQuery}"
            : HasOnlyOwnContent(host) ? string.Empty
            : IsWithin(host, Hosters) && !IsSiteOfCustomer(host) && !NameOfCustomer().IsMatch(host) ? $"{host}{address.PathAndQuery}"
            : host;
    }

    /// <summary>
    /// True for the services that send newsletters and replace every link to count who opens it. Not for those of their sites on
    /// which a customer can put a page.
    /// </summary>
    public static bool IsMailingService(string host) => IsWithin(host, MailingServices) || NumberedMailingService().IsMatch(host);

    [GeneratedRegex(@"(?:^|\.)(?:cmail\d{1,3}\.com|klclick\d?\.com|sendib[tm]\d{0,2}\.com|mkto-[a-z0-9]{2,20}\.com)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NumberedMailingService();

    /// <summary>
    /// True for a site that nearly everybody uses, on which somebody else has no more to say than in the text of an email. Not
    /// for hosters, short links and services that count clicks, behind which anything can be.
    /// </summary>
    public static bool IsKnownService(string host) =>
        IsWithin(host, ["apps.apple.com", "play.google.com", "itunes.apple.com", "appgallery.huawei.com", "maps.app.goo.gl", "g.page"]) ||
        (IsUsedByMany(host) && !HoldsWorkOfOthers(host) && !IsWithin(host, Hosters) && !IsWithin(host, Carriers) && !IsMailingService(host) && (!IsWithin(host, Shorteners) || IsWithin(host, ["aka.ms", "youtu.be", "g.page", "fb.me", "amzn.to"])));

    /// <summary>True for short links, services that count clicks and hosters. What is behind one says nothing about the next one.</summary>
    public static bool SendsOn(string host) => IsWithin(host, Shorteners) || IsMailingService(host) || IsWithin(host, Hosters) || IsWithin(host, Carriers);

    /// <summary>
    /// True for the forms and shared files of the large platforms, and for the links that open an application or the shop where
    /// it is. Companies print them on everything, and attackers use them as well.
    /// </summary>
    public static bool HoldsWorkOfOthers(string host) =>
        IsWithin(host, ["onelink.me", "app.link", "page.link", "adj.st", "go.link", "smart.link", "sng.link", "branch.link"]) || IsWithin(host, Workplaces) || (Contains(host) && IsWithin(host, Hosters) && !IsWithin(host, Shorteners));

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
    public static bool IsSiteOfCustomer(string host) => SiteOfCustomer().IsMatch(host) && !(SiteOfPlatform().IsMatch(host) && IsWithin(host, WithCustomers));

    /// <summary>
    /// True for the domains of the organisation and for its sites on platforms, such as "contoso.zendesk.com" and
    /// "contoso-my.sharepoint.com" when "contoso.com" is one of its domains. Not at hosters, where attackers use such names.
    /// </summary>
    public static bool IsOfOrganisation(string host, IReadOnlyCollection<string> ownDomains)
    {
        if (IsWithin(host, ownDomains))
        {
            return true;
        }

        var name = NameOfTenant().Match(host).Groups[1].Value;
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

    [GeneratedRegex(@"[\w-]\.(?:pages\.dev|workers\.dev|github\.io|azurewebsites\.net|azurefd\.net|cloudfront\.net|onmicrosoft\.com|zendesk\.com|service-now\.com|(?:blob|z\d{1,3}\.web)\.core\.windows\.net|[\w-]{1,40}\.cloudapp\.azure\.com|execute-api\.[\w-]{1,40}\.amazonaws\.com|s3(?:-[\w-]{1,40})?(?:\.[\w-]{1,40}){0,2}\.amazonaws\.com)\.?$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SiteOfCustomer();

    [GeneratedRegex(@"^(?:www\d?|support|help|login|signin|signon|sso|auth|accounts?|my|status|developers?|docs|community|hi|admin|forms?|api|public-api|widgets|wp|s\d|i\d|v\d|assets?|static|cdn|files|images?|img|en|pages|app|web|mail|webmail|email|smtp|imap|pop3?|mx|secureimap|securesmtp|securepop|click|links?|track(?:ing)?|url\d+|fonts?|media|blog|news)\.[^.]+\.[^.]+(?:\.[^.]+)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SiteOfPlatform();

    [GeneratedRegex(@"^([\w-]+?)(?:-my|-admin|-files|-myfiles)?\.(?:sharepoint\.com|onmicrosoft\.com|okta\.com|zendesk\.com|service-now\.com|atlassian\.net|(?:enterprise\.)?slack\.com|my\.salesforce\.com|crm\d{0,2}\.dynamics\.com)\.?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NameOfTenant();

    /// <summary>Behind the name, SharePoint writes what the site is for, as in "contoso-my".</summary>
    [GeneratedRegex(@"^(?!(?:www|login|help|support|status|app|docs|developer|community|api|files|join|my)\.)(?:[\w-]+\.)*?([\w-]+?)(?:-my|-admin|-files|-myfiles)?\.(?:sharepoint\.com|okta\.com|zendesk\.com|service-now\.com|atlassian\.net|(?:enterprise\.)?slack\.com|my\.salesforce\.com|(?:blob|z\d{1,3}\.web)\.core\.windows\.net)\.?$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NameOfCustomer();
}
