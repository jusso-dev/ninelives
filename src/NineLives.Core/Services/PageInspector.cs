using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <param name="RefreshTarget">Where the page sends the visitor by itself, if anywhere.</param>
internal sealed record PageEvidence(int Score, IReadOnlyList<string> Findings, string? RefreshTarget);

/// <summary>
/// Judges what a page does to its visitor. Phishing often runs on hacked sites whose address gives nothing away.
/// </summary>
internal static partial class PageInspector
{
    public const string ClickFix = "ClickFix";
    private const int MaxTitleLength = 150;

    public static PageEvidence Inspect(string html, Uri address)
    {
        var page = HtmlReader.Read(html);
        var findings = new List<string>();
        var score = 0;
        var site = PhishingInspector.GetRegistrableDomain(address.SafeHost());
        // A file on the visitor's own computer belongs to nobody
        var owner = site.Length > 0 ? $"'{site}'" : "the file";
        var title = page.Title.Length > MaxTitleLength ? page.Title[..MaxTitleLength] : page.Title;
        if (title.Length > 0)
        {
            findings.Add($"The page is titled \"{title}\".");
        }

        if (page.AsksForPassword)
        {
            var brand = BrandImpersonation.FindInDisplayName(title, site);
            var copiesMicrosoft = !WellKnownDomains.Contains(address.SafeHost()) &&
                (html.Contains("aadcdn.ms", StringComparison.OrdinalIgnoreCase) ||
                 (title.Equals("Sign in to your account", StringComparison.OrdinalIgnoreCase) && html.Contains("microsoft", StringComparison.OrdinalIgnoreCase)));
            if (copiesMicrosoft)
            {
                score += 60;
                findings.Add($"The page asks for a password and copies Microsoft's sign-in page, but {owner} does not belong to Microsoft.");
            }
            else if (brand is not null)
            {
                // Forums show a password field on every page, so a brand in the title alone is not enough
                var isSignIn = SignInWords().IsMatch(title);
                score += isSignIn ? 50 : 20;
                findings.Add($"The page asks for a password and names '{brand}' in its title, but {owner} does not belong to it.");
            }
            else
            {
                findings.Add("The page asks for a password.");
            }

            var recipient = page.FormTargets
                .Select(target => Uri.TryCreate(address, target, out var uri) && uri.Scheme is "http" or "https" ? uri.SafeHost() : string.Empty)
                .FirstOrDefault(host => host.Length > 0 && PhishingInspector.GetRegistrableDomain(host) != site);
            if (recipient is not null && !WellKnownDomains.Contains(recipient))
            {
                score += 25;
                findings.Add($"The page sends what is entered to another site, '{recipient}'.");
            }
        }

        if (RunDialog().IsMatch(html) && CommandInterpreter().IsMatch(html) && ClipboardWrite().IsMatch(html))
        {
            score += 60;
            findings.Add($"The page copies a command and tells the visitor to run it with Win+R, a trick known as {ClickFix}.");
        }

        return new PageEvidence(score, findings, page.Refresh);
    }

    [GeneratedRegex(@"\b(?:sign[ \-]?(?:in|on)|log[ \-]?(?:in|on)|verif(?:y|ication)|password|account|security|webmail)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SignInWords();

    [GeneratedRegex(@"\bwin(?:dows)?(?:<[^<>]{0,80}>|\s|&nbsp;|key|logo|button){0,8}(?:\+|and\b|&plus;|&#43;)(?:<[^<>]{0,80}>|\s|&nbsp;){0,8}R\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RunDialog();

    [GeneratedRegex(@"\b(?:powershell|pwsh|mshta|msiexec|cmd(?:\.exe)?\s*/c|rundll32|conhost)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CommandInterpreter();

    [GeneratedRegex(@"clipboard\s*\.\s*write|execCommand\s*\(\s*['""]copy|clipboardData", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ClipboardWrite();
}
