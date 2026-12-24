using System.Globalization;
using System.Text.RegularExpressions;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <param name="RefreshTarget">Where the page sends the visitor by itself, if anywhere.</param>
/// <param name="NoteIfLast">What is missing when the visitor stays on this page instead of being sent on.</param>
/// <param name="Download">The file that was sent instead of a page.</param>
internal sealed record PageEvidence(
    int Score, IReadOnlyList<string> Findings, string? RefreshTarget, string? NoteIfLast = null, StaticArtifactAnalysisResult? Download = null)
{
    /// <summary>The findings that the score consists of.</summary>
    public IReadOnlyList<RiskReason> Reasons { get; init; } = [];

    /// <summary>
    /// Phishing pages send their victim on to the genuine site afterwards. The page behind a redirect must not make up
    /// for the one in front of it.
    /// </summary>
    public static PageEvidence? Stronger(PageEvidence? earlier, PageEvidence? later) =>
        earlier is null || later is null ? earlier ?? later
        : later.Score >= earlier.Score ? later with { Findings = [.. earlier.Findings.Where(f => earlier.Score > 0 || AnalysisGap.IsIn(f)), .. later.Findings] }
        : earlier with { Findings = [.. earlier.Findings, .. later.Findings.Where(AnalysisGap.IsIn)], Download = later.Download };
}

/// <summary>
/// Judges what a page does to its visitor. Phishing often runs on hacked sites whose address gives nothing away.
/// </summary>
internal static partial class PageInspector
{
    public const string ClickFix = "ClickFix";
    private const int MaxTitleLength = 150;

    // A page that only exists to send its visitor on shows next to nothing. Elsewhere, such a line can belong to any button.
    private const int MaxRedirectPageText = 200;
    private const int MaxRedirectPageCode = 16 * 1024;

    // "Just a moment...", or the name of an application
    private const int MaxEmptyPageText = 60;

    public static PageEvidence Inspect(string html, Uri address)
    {
        var page = HtmlReader.Read(html);
        var findings = new List<string>();
        var reasons = new List<RiskReason>();
        void Count(int points, string finding)
        {
            findings.Add(finding);
            reasons.Add(new RiskReason(points, finding));
        }

        var hidden = EncodedText.Decode(html);
        var visible = CountVisibleText(html, out var commentLength);
        var redirect = visible <= MaxRedirectPageText ? FindScriptRedirect(html, hidden.Text) : null;
        if (!hidden.IsComplete)
        {
            findings.Add($"The page contains more encoded text than is decoded, so something in it {AnalysisGap.Marker}.");
        }

        if (hidden.HoldsPage)
        {
            var revealed = HtmlReader.Read(hidden.Text);
            if (revealed.AsksForPassword && !page.AsksForPassword)
            {
                Count(30, "The page hides its password form in encoded text, which keeps it from filters.");
            }

            page = page with
            {
                Title = page.Title.Length > 0 ? page.Title : revealed.Title,
                AsksForPassword = page.AsksForPassword || revealed.AsksForPassword,
                FormTargets = [.. page.FormTargets, .. revealed.FormTargets]
            };
            html = $"{html}\n{hidden.Text}";
        }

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
                Count(60, $"The page asks for a password and copies Microsoft's sign-in page, but {owner} does not belong to Microsoft.");
            }
            else if (brand is not null)
            {
                // Forums show a password field on every page, so a brand in the title alone is not enough
                var isSignIn = SignInWords().IsMatch(title);
                Count(isSignIn ? 50 : 20, $"The page asks for a password and names '{brand}' in its title, but {owner} does not belong to it.");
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
                Count(25, $"The page sends what is entered to another site, '{recipient}'.");
            }
        }

        if (RunDialog().IsMatch(html) && CommandInterpreter().IsMatch(html) && ClipboardWrite().IsMatch(html))
        {
            Count(60, $"The page copies a command and tells the visitor to run it with Win+R, a trick known as {ClickFix}.");
        }

        // The evidence is here, wherever the page leads afterwards
        var score = reasons.Sum(r => r.Points);
        if (redirect is not null && page.Refresh is null && (score > 0 || page.AsksForPassword || html.Length - commentLength > MaxRedirectPageCode))
        {
            findings.Add($"A script on the page can send its visitor on to '{redirect}'. This was not followed.");
            redirect = null;
        }

        // Applications draw themselves with scripts, and so do phishing kits and the checks in front of them
        var needsScripts = visible <= MaxEmptyPageText && !page.AsksForPassword && score == 0 &&
            html.Contains("<script", StringComparison.OrdinalIgnoreCase) && !WellKnownDomains.Contains(address.SafeHost());
        return new PageEvidence(score, findings, page.Refresh ?? redirect, needsScripts
            ? $"The page shows next to nothing without its scripts, which were not run, so what a visitor sees {AnalysisGap.Marker}."
            : null)
        {
            Reasons = reasons
        };
    }

    /// <summary>Reads "5; url=https://...". Returns null when a visitor would have time to read the page first.</summary>
    public static string? ReadRefresh(string content)
    {
        const int maxSeconds = 30;
        var url = content.IndexOf("url=", StringComparison.OrdinalIgnoreCase);
        return url >= 0 && (!double.TryParse(content.Split(';', ',')[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds) || seconds <= maxSeconds)
            ? content[(url + 4)..].Trim('\'', '"', ' ')
            : null;
    }

    /// <summary>Counts what a visitor sees, without the markup, the code and the comments.</summary>
    private static int CountVisibleText(string html, out int commentLength)
    {
        var count = 0;
        commentLength = 0;
        for (var i = 0; i < html.Length;)
        {
            if (html[i] != '<')
            {
                count += char.IsWhiteSpace(html[i]) ? 0 : 1;
                i++;
                continue;
            }

            var (opening, closing) = string.CompareOrdinal(html, i, "<!--", 0, 4) == 0 ? ("<!--", "-->")
                : string.Compare(html, i, "<script", 0, 7, StringComparison.OrdinalIgnoreCase) == 0 ? ("<script", "</script")
                : string.Compare(html, i, "<noscript", 0, 9, StringComparison.OrdinalIgnoreCase) == 0 ? ("<noscript", "</noscript")
                : string.Compare(html, i, "<style", 0, 6, StringComparison.OrdinalIgnoreCase) == 0 ? ("<style", "</style")
                : ("<", ">");
            var end = html.IndexOf(closing, i + opening.Length, StringComparison.OrdinalIgnoreCase);
            var next = end < 0 ? html.Length : end + closing.Length;
            commentLength += opening == "<!--" ? next - i : 0;
            i = next;
        }

        return count;
    }

    private static string? FindScriptRedirect(string html, string hidden)
    {
        foreach (var script in new[] { html, hidden })
        {
            if (ScriptRedirect().Match(script) is { Success: true } redirect)
            {
                return redirect.Groups[1].Value;
            }
        }

        // The address is in a variable, so it can only be the one that was hidden
        return VariableRedirect().IsMatch(html)
            ? hidden.Split('\n').Select(line => line.Trim()).FirstOrDefault(line => Uri.TryCreate(line, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https")
            : null;
    }

    [GeneratedRegex(@"\blocation(?:(?:\.href)?\s*=\s*|\.(?:replace|assign)\(\s*)[""']([^""'\s]{4,2000})[""']", RegexOptions.CultureInvariant)]
    private static partial Regex ScriptRedirect();

    [GeneratedRegex(@"\blocation(?:\.href)?\s*=\s*[\w$]|\blocation\.(?:replace|assign)\(\s*[\w$]", RegexOptions.CultureInvariant)]
    private static partial Regex VariableRedirect();

    [GeneratedRegex(@"\b(?:sign[ \-]?(?:in|on)|log[ \-]?(?:in|on)|verif(?:y|ication)|password|account|security|webmail)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SignInWords();

    [GeneratedRegex(@"\bwin(?:dows)?(?:<[^<>]{0,80}>|\s|&nbsp;|key|logo|button){0,8}(?:\+|and\b|&plus;|&#43;)(?:<[^<>]{0,80}>|\s|&nbsp;){0,8}R\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RunDialog();

    [GeneratedRegex(@"\b(?:powershell|pwsh|mshta|msiexec|cmd(?:\.exe)?\s*/c|rundll32|conhost)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CommandInterpreter();

    [GeneratedRegex(@"clipboard\s*\.\s*write|execCommand\s*\(\s*['""]copy|clipboardData", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ClipboardWrite();
}
