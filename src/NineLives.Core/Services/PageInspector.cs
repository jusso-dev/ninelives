using System.Collections.Frozen;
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
    /// <summary>How the finding about a file begins that is only there for its redirect.</summary>
    public const string OnlySendsOn = "The page only sends its reader on to";

    /// <summary>In every finding about a page that seems to be the real one on another site.</summary>
    public const string AdversaryInTheMiddle = "adversary in the middle";

    // Of Microsoft's sign-in page, as it answered in each language in December 2026
    private static readonly FrozenSet<string> SignInTitles = new[]
    {
        "Sign in to your account", "Bei Ihrem Konto anmelden", "Connectez-vous \u00E0 votre compte", "Iniciar sesi\u00F3n en la cuenta", "Accesso all'account", "Entrar em sua conta", "Iniciar sess\u00E3o na sua conta", "Aanmelden bij uw account",
        "Logowanie na koncie", "Logga in p\u00E5 ditt konto", "Log p\u00E5 din konto", "Logg p\u00E5 kontoen din", "Kirjaudu sis\u00E4\u00E4n tiliisi", "P\u0159ihl\u00E1\u0161en\u00ED k \u00FA\u010Dtu", "Bejelentkez\u00E9s a fi\u00F3kba",
        "Conecta\u021Bi-v\u0103 la contul dvs.", "Hesab\u0131n\u0131zda oturum a\u00E7\u0131n", "\u0395\u03AF\u03C3\u03BF\u03B4\u03BF\u03C2 \u03C3\u03C4\u03BF \u03BB\u03BF\u03B3\u03B1\u03C1\u03B9\u03B1\u03C3\u03BC\u03CC \u03C3\u03B1\u03C2",
        "\u0412\u0445\u043E\u0434 \u0432 \u0443\u0447\u0435\u0442\u043D\u0443\u044E \u0437\u0430\u043F\u0438\u0441\u044C", "\u0412\u0445\u0456\u0434 \u0432 \u043E\u0431\u043B\u0456\u043A\u043E\u0432\u0438\u0439 \u0437\u0430\u043F\u0438\u0441",
        "\u30A2\u30AB\u30A6\u30F3\u30C8\u306B\u30B5\u30A4\u30F3\u30A4\u30F3", "\uC0AC\uC6A9\uC790 \uACC4\uC815 \uB85C\uADF8\uC778", "\u767B\u5F55\u5230\u60A8\u7684\u5E10\u6237", "\u767B\u5165\u60A8\u7684\u5E33\u6236",
        "\u062A\u0633\u062C\u064A\u0644 \u0627\u0644\u062F\u062E\u0648\u0644 \u0625\u0644\u0649 \u062D\u0633\u0627\u0628\u0643", "\u05D4\u05D9\u05DB\u05E0\u05E1 \u05DC\u05D7\u05E9\u05D1\u05D5\u05DF \u05E9\u05DC\u05DA",
        "\u0E25\u0E07\u0E0A\u0E37\u0E48\u0E2D\u0E40\u0E02\u0E49\u0E32\u0E43\u0E0A\u0E49\u0E1A\u0E31\u0E0D\u0E0A\u0E35\u0E02\u0E2D\u0E07\u0E04\u0E38\u0E13", "\u0110\u0103ng nh\u1EADp t\u00E0i kho\u1EA3n c\u1EE7a b\u1EA1n", "Masuk ke akun Anda"
    }.Select(BrandImpersonation.ReadLetters).ToFrozenSet(StringComparer.Ordinal);

    private const int MaxTitleLength = 150;

    // A page that only exists to send its visitor on shows next to nothing. Elsewhere, such a line can belong to any button.
    private const int MaxRedirectPageText = 200;
    private const int MaxRedirectPageCode = 16 * 1024;

    private const int MaxLurePageText = 2000;

    // "Just a moment...", or the name of an application
    private const int MaxEmptyPageText = 60;

    /// <param name="ownDomains">Microsoft lets an organisation have its sign-in page under a name of its own.</param>
    public static PageEvidence Inspect(string html, Uri address, IReadOnlyCollection<string>? ownDomains = null)
    {
        var page = HtmlReader.Read(html);
        html = page.Inner.Length > 0 ? $"{html}\n{page.Inner}" : html;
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

        var refresh = page.Refresh;
        if (!hidden.IsComplete)
        {
            findings.Add($"The page contains more encoded text than is decoded, so something in it {AnalysisGap.Marker}.");
        }

        var words = page.Text;
        if (hidden.HoldsPage)
        {
            var revealed = HtmlReader.Read(hidden.Text);
            words = $"{words}\n{revealed.Text}";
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

        var isTrusted = WellKnownDomains.HasOnlyOwnContent(address.SafeHost()) || WellKnownDomains.IsWithin(address.SafeHost(), ownDomains ?? []);

        // Several of these can be true of one page. The strongest counts, so that adding a weaker sign does not help.
        var copies = new List<(int Points, string Finding)>();

        // It writes its fields itself, so at first it asks for nothing
        if (!isTrusted && !WellKnownDomains.IsWithin(address.SafeHost(), ["ciamlogin.com"]) && HasSignInCode(html))
        {
            copies.Add((60, $"The page has the code of Microsoft's sign-in page, but {owner} does not belong to Microsoft. Kits that pass the real page on steal the session even with a second factor ({AdversaryInTheMiddle})."));
        }

        var origin = page.Origin ?? SavedFrom().Match(html).Groups[1].Value;
        if (!isTrusted && Uri.TryCreate(origin, UriKind.Absolute, out var claimed) && claimed.SafeHost() is var claimedHost && SignInAddress().IsMatch($"{claimedHost}{claimed.AbsolutePath}") &&
            PhishingInspector.GetRegistrableDomain(claimedHost) is var claimedSite && claimedSite != site && !BrandImpersonation.HaveSameBrand(claimedSite, site) &&
            (BrandImpersonation.IsOfKnownBrand(claimedSite) || WellKnownDomains.Contains(claimedHost) || WellKnownDomains.IsWithin(claimedHost, ownDomains ?? [])))
        {
            copies.Add((50, $"The page calls itself '{ArchiveInspector.Printable(claimedHost)}', where people sign in, but {owner} does not belong to that site. This is how copies and kits that pass the real page on ({AdversaryInTheMiddle}) look."));
        }

        if (page.AsksForPassword)
        {
            var brand = BrandImpersonation.FindInDisplayName(title, site);
            if (!isTrusted &&
                (html.Contains("aadcdn.ms", StringComparison.OrdinalIgnoreCase) ||
                 (SignInTitles.Contains(BrandImpersonation.ReadLetters(title)) && html.Contains("microsoft", StringComparison.OrdinalIgnoreCase))))
            {
                copies.Add((60, $"The page asks for a password and copies Microsoft's sign-in page, but {owner} does not belong to Microsoft."));
            }
            else if (brand is not null)
            {
                // Forums show a password field on every page, so a brand in the title alone is not enough
                var isSignIn = SignInWords().IsMatch(title) || SignInWords().IsMatch(BrandImpersonation.ReadLetters(title));
                copies.Add((isSignIn ? 50 : 20, $"The page asks for a password and names '{brand}' in its title, but {owner} does not belong to it."));
            }

            if (!isTrusted && FindDrawnWindow(html) is { } window)
            {
                copies.Add((50, $"The page asks for a password below the text '{ArchiveInspector.Printable(window)}', although it is on another site. Phishing pages draw a whole browser window like this (browser in the browser)."));
            }
        }

        foreach (var (points, finding) in copies.OrderByDescending(c => c.Points).Take(1))
        {
            Count(points, finding);
        }

        findings.AddRange(copies.OrderByDescending(c => c.Points).Skip(1).Select(c => c.Finding));
        if (page.AsksForPassword)
        {
            if (copies.Count == 0)
            {
                findings.Add("The page asks for a password.");
            }

            string HostOf(string target) => Uri.TryCreate(address, target, out var uri) && uri.Scheme is "http" or "https" or "ws" or "wss" ? uri.SafeHost() : string.Empty;
            bool IsElsewhere(string host) => host.Length > 0 && PhishingInspector.GetRegistrableDomain(host) != site;
            var recipient = page.FormTargets.Concat(ScriptedForm().Matches(html).Select(m => BrowserAddress.Normalize(m.Groups[1].Value))).Select(HostOf).FirstOrDefault(IsElsewhere);
            var isKnown = recipient is not null && WellKnownDomains.HasOnlyOwnContent(recipient);
            var isAtSameHoster = recipient is not null && PublicSuffixes.HaveSameHoster(recipient, address.SafeHost());
            if (recipient is not null && !isKnown && !isAtSameHoster)
            {
                Count(25, $"The page sends what is entered to another site, '{recipient}'.");
            }
            else if (page.FormTargets.FirstOrDefault(t => t.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase)) is { } mail)
            {
                Count(25, $"The page asks for a password and sends what is entered by email, '{ArchiveInspector.Printable(mail)}'.");
            }
            else if (MessengerBot().IsMatch(html))
            {
                Count(40, "The page asks for a password and has a script that sends messages to a chat, which is how phishing kits deliver what they collect.");
            }
            else if (isAtSameHoster)
            {
                // Often the other half of the same application
                findings.Add($"The page sends what is entered to another site at the same hoster, '{recipient}'. Whether that belongs to somebody else {AnalysisGap.Marker}.");
            }
            else if (address.IsFile && !isKnown && (html.Contains("<script", StringComparison.OrdinalIgnoreCase) || EventHandler().IsMatch(html)))
            {
                // On a site, scripts talk to many others. A file that someone sent has little reason to ask for a password at all.
                var other = ScriptedRequest().Matches(html).Select(m => HostOf(BrowserAddress.Normalize(m.Groups[1].Value))).FirstOrDefault(host => IsElsewhere(host) && !WellKnownDomains.HasOnlyOwnContent(host));
                if (other is not null)
                {
                    Count(25, $"A script on the page sends something to another site, '{other}', and the page asks for a password.");
                }
                else
                {
                    findings.Add($"The page asks for a password and has scripts, which were not run, so where they send it {AnalysisGap.Marker}.");
                }
            }
        }

        // Instructions for tools explain the same, but at length
        if (!isTrusted && visible <= MaxLurePageText && Lures.FindDeviceCode($"{ReadableText.Of(words)}\n{string.Join('\n', page.Links.Where(l => l.Target.Contains("device", StringComparison.OrdinalIgnoreCase)).Select(l => l.Target))}", ReadableText.Of(words)) is { } device)
        {
            Count(50, $"The page leads to '{device}' and tells the visitor to enter a code there. Whoever made the code gets into the account.");
        }

        if (page.Links.Select(l => Lures.FindAccessRequest(l.Target)).FirstOrDefault(found => found is not null) is { } access && !isTrusted)
        {
            // So does the button of many applications to sign in with an account from there
            findings.Add($"A link on the page gives an application access to the account of whoever agrees: {access}.");
        }

        if (HiddenMarkup().IsMatch(html) && WritesMarkup().IsMatch(html))
        {
            findings.Add($"The page has another page in a text field and a script that can show it, so what a visitor sees {AnalysisGap.Marker}.");
        }

        if (ClipboardWrite().IsMatch(html) && CommandInterpreter().IsMatch(html))
        {
            // The text can be in the page or in a script that writes it
            words = ReadableText.Of(words);
            bool Says(Regex pattern) => pattern.IsMatch(html) || pattern.IsMatch(words);
            var (opensRunDialog, namesKeys, asksForProof) = (Says(RunDialog()), Says(PasteKeys()), Says(HumanCheck()));
            var tellsToPaste = namesKeys || Says(PasteWord());
            var (opensTerminal, opensFolder) = (Says(OtherPrompt()), Says(FolderPrompt()));
            if ((opensRunDialog && (tellsToPaste || asksForProof)) || (asksForProof && tellsToPaste && (opensTerminal || opensFolder)) || (namesKeys && (asksForProof || Says(CheckLabel()))))
            {
                Count(60, $"The page copies a command and tells the visitor to run it{(opensRunDialog ? " with Win+R" : string.Empty)}, a trick known as {ClickFix}.");
            }
            else if (opensRunDialog || (tellsToPaste && (opensFolder || asksForProof)) || (namesKeys && Says(Explorer())))
            {
                Count(30, "The page copies a command and explains how to open something that runs it. Instructions for computers do this, too.");
            }
            else if (asksForProof || (tellsToPaste && (opensTerminal || Says(Explorer()))))
            {
                findings.Add($"The page copies a command for its visitor to run, so what that does {AnalysisGap.Marker}.");
            }
        }

        // The evidence is here, wherever the page leads afterwards
        var score = reasons.Sum(r => r.Points);
        if (redirect is not null && refresh is null && (score > 0 || page.AsksForPassword || html.Length - commentLength > MaxRedirectPageCode))
        {
            findings.Add($"A script on the page can send its visitor on to '{redirect}'. This was not followed.");
            redirect = null;
        }

        // Where it fills the page or stands almost alone, a visitor sees the other site, and thinks that it is this one. Of several
        // that fill it, the last one is on top.
        bool IsAnotherSite(HtmlFrame candidate) => Uri.TryCreate(candidate.Target, UriKind.Absolute, out var inside) && inside.Scheme is "http" or "https" &&
            PhishingInspector.GetRegistrableDomain(inside.SafeHost()) != site && !WellKnownDomains.HasOnlyOwnContent(inside.SafeHost());
        var frames = refresh is not null || redirect is not null ? [] : page.Frames.Where(IsAnotherSite).ToList();
        var frame = (frames.LastOrDefault(f => f.FillsPage) ?? (visible <= MaxEmptyPageText && score == 0 && !page.AsksForPassword && !address.IsFile ? frames.FirstOrDefault() : null))?.Target;
        if (frame is not null)
        {
            findings.Add($"The page shows another site in a frame, '{ArchiveInspector.Printable(new Uri(frame).SafeHost())}'.");
        }

        if (frames.Count(f => f.FillsPage) > 1)
        {
            findings.Add($"The page has several frames that fill it, and only one was opened, so what a visitor sees {AnalysisGap.Marker}.");
        }

        // Nobody reads "One moment, please" for a minute, and kits wait that long because scanners do not. All else comes first.
        var later = frame is null && redirect is null && refresh is null && visible <= MaxRedirectPageText ? page.SlowRefresh : null;

        if (address.IsFile && score == 0 && !page.AsksForPassword && visible <= MaxRedirectPageText && Uri.TryCreate(refresh ?? redirect ?? frame ?? later, UriKind.Absolute, out var next) && next.Scheme is "http" or "https" && !WellKnownDomains.IsWithin(next.SafeHost(), ownDomains ?? []))
        {
            findings.Add($"{OnlySendsOn} '{ArchiveInspector.Printable(next.SafeHost())}'.");
        }

        // Applications draw themselves with scripts, and so do phishing kits and the checks in front of them
        var needsScripts = visible <= MaxEmptyPageText && !page.AsksForPassword && score == 0 &&
            html.Contains("<script", StringComparison.OrdinalIgnoreCase) && !WellKnownDomains.HasOnlyOwnContent(address.SafeHost());
        var note = needsScripts ? $"The page shows next to nothing without its scripts, which were not run, so what a visitor sees {AnalysisGap.Marker}." : null;
        if (note is not null && refresh is null && redirect is null && (frame ?? later) is not null)
        {
            // The visitor stays on this page, or stays for a while, so what is behind it does not make up for this
            findings.Add(note);
            note = null;
        }

        return new PageEvidence(score, findings, refresh ?? redirect ?? frame ?? later, note)
        {
            Reasons = reasons
        };
    }

    /// <summary>Reads "5; url=https://..." as browsers do, for which "url=" can be missing. Null when it only loads the page again.</summary>
    public static (string Target, bool IsSlow)? ReadRefresh(string content)
    {
        const int maxSeconds = 30;
        const string label = "url";

        // Line breaks and tabs are no part of an address
        var text = string.Concat(content.Where(ch => ch is not ('\r' or '\n' or '\t'))).AsSpan().TrimStart();
        var time = text.IndexOfAnyExcept("0123456789.") is var end && end < 0 ? text : text[..end];
        var rest = text[time.Length..];
        if (rest.IsEmpty || (time.IsEmpty && rest[0] is not (';' or ',')) || !(rest[0] is ';' or ',' || char.IsWhiteSpace(rest[0])))
        {
            return null;
        }

        rest = rest.TrimStart();
        rest = (rest.Length > 0 && rest[0] is ';' or ',' ? rest[1..] : rest).TrimStart();
        if (rest.StartsWith(label, StringComparison.OrdinalIgnoreCase) && rest[label.Length..].TrimStart() is ['=', .. var address])
        {
            rest = address.TrimStart();
        }

        var target = rest.Trim("'\" ").ToString();
        return target.Length == 0 ? null : (target, double.TryParse(time, NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds) && seconds > maxSeconds);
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

    [GeneratedRegex(@"(?:\.action\s*=\s*|\bsetAttribute\(\s*[""']action[""']\s*,\s*)[""'`]([^""'`\s]{4,2000})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptedForm();

    /// <summary>An address in the call of a function that sends something.</summary>
    [GeneratedRegex(@"(?:(?:\b(?:fetch|sendBeacon|WebSocket|EventSource|axios(?:\.\w{1,10})?|jQuery\.(?:post|get|ajax))|\$\.(?:post|get|ajax|getJSON))\s*\(\s*|\.open\(\s*[""'`]\w{3,7}[""'`]\s*,\s*|\burl\s*:\s*|\bnew Image\b[^{}]{0,100}?\.src\s*=\s*)[""'`]((?:https?:|wss?:|[\\/]{2})[^""'`\s]{4,2000})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptedRequest();

    [GeneratedRegex(@"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks/", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MessengerBot();

    [GeneratedRegex(@"\son(?:click|submit|load|change|input|keyup|keydown|keypress|blur|error)\s*=", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EventHandler();

    [GeneratedRegex(@"<textarea\b[^<>]{0,500}>[^<]{0,2000}&lt;(?:form|input|iframe|script|html|!doctype|body)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HiddenMarkup();

    [GeneratedRegex(@"\bdocument\s*\.\s*write|\.\s*(?:innerHTML|outerHTML|srcdoc)\s*=|insertAdjacentHTML|createContextualFragment|parseFromString", RegexOptions.CultureInvariant)]
    private static partial Regex WritesMarkup();

    [GeneratedRegex(@"\blocation(?:(?:\.href)?\s*=\s*|\.(?:replace|assign)\(\s*)[""']([^""'\s]{4,2000})[""']", RegexOptions.CultureInvariant)]
    private static partial Regex ScriptRedirect();

    [GeneratedRegex(@"\blocation(?:\.href)?\s*=\s*[\w$]|\blocation\.(?:replace|assign)\(\s*[\w$]", RegexOptions.CultureInvariant)]
    private static partial Regex VariableRedirect();

    [GeneratedRegex(@"\b(?:sign[ \-]?(?:in|on)|log[ \-]?(?:in|on)|verif(?:y|ication)|password|account|security|webmail|anmeld\w*|einloggen|konto|passwort|connexion|connecte[rz]|compte|iniciar sesi[o\u00F3]n|cuenta|acced[ei]|accesso|entrar|conta|inloggen|aanmelden|zaloguj|logowanie|logga in|log(?:g)? p[a\u00E5]|kirjaudu|bejelentkez\w*|\u0432\u0445\u043E\u0434|\u0432\u043E\u0439\u0442\u0438)\b|\u30ED\u30B0\u30A4\u30F3|\u30B5\u30A4\u30F3\u30A4\u30F3|\uB85C\uADF8\uC778|\u767B\u5F55|\u767B\u5165|\u062A\u0633\u062C\u064A\u0644 \u0627\u0644\u062F\u062E\u0648\u0644", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SignInWords();

    [GeneratedRegex(@"\bwin(?:dows)?(?:<[^<>]{0,80}>|\s|&nbsp;|key|logo|button){0,8}(?:\+|and\b|&plus;|&#43;)(?:<[^<>]{0,80}>|\s|&nbsp;){0,8}R\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RunDialog();

    [GeneratedRegex(@"\b(?:powershell|pwsh|mshta|msiexec|cmd(?:\.exe)?\s*/c|rundll32|conhost|regsvr32|certutil|bitsadmin|wscript|cscript|forfiles|wmic|curl(?:\.exe)?\s|schtasks|explorer(?:\.exe)?\s|ssh(?:\.exe)?\s)|(?:Text|copy)[^\r\n]{0,300}\\\\\\\\\w", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CommandInterpreter();

    [GeneratedRegex(@"(?:\b(?:ctrl|control|strg|cmd|command)|\u2318)(?:<[^<>]{0,80}>|\s|&nbsp;|key){0,8}(?:\+|and\b|&plus;|&#43;|-)(?:<[^<>]{0,80}>|\s|&nbsp;|key){0,8}V\b|\b(?:shift|umschalt)(?:<[^<>]{0,80}>|\s|&nbsp;|key){0,8}(?:\+|and\b|&plus;|&#43;)(?:<[^<>]{0,80}>|\s|&nbsp;|key){0,8}(?:ins|insert|einfg)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PasteKeys();

    [GeneratedRegex(@"\b(?:paste|pasting|einf\u00FCgen|f\u00FCge\b[^.<>]{0,60}\bein|pega(?:r|lo)?|p\u00E9guelo|peguen?|coller|collez|incolla(?:re|te|lo)?|colar|cole|plak(?:ken)?|wklej|\u0432\u0441\u0442\u0430\u0432(?:\u044C|\u044C\u0442\u0435|\u0438\u0442\u044C))\b|\u7C98\u8D34|\u8CBC\u4E0A|\u8CBC\u308A\u4ED8\u3051|\uBD99\uC5EC\uB123\uAE30", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PasteWord();

    [GeneratedRegex(@"\bwin(?:dows)?(?:<[^<>]{0,80}>|\s|&nbsp;|key|logo|button){0,8}(?:\+|and\b|&plus;|&#43;)(?:<[^<>]{0,80}>|\s|&nbsp;){0,8}X\b|\b(?:terminal|command prompt|command line|powershell window|console)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OtherPrompt();

    [GeneratedRegex(@"\b(?:file|windows) explorer\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Explorer();

    /// <summary>The address bar of a folder starts programs as well.</summary>
    [GeneratedRegex(@"\b(?:file|windows) explorer\b[\s\S]{0,300}?(?:\baddress bar\b|\b(?:ctrl|strg)(?:<[^<>]{0,80}>|\s|&nbsp;){0,8}\+(?:<[^<>]{0,80}>|\s|&nbsp;){0,8}L\b|\balt(?:<[^<>]{0,80}>|\s|&nbsp;){0,8}\+(?:<[^<>]{0,80}>|\s|&nbsp;){0,8}D\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FolderPrompt();

    /// <summary>Said to the visitor. Descriptions of such checks speak about "a visitor".</summary>
    [GeneratedRegex(@"\b(?:verify|prove|confirm|check)(?:ing)?\b(?: that| if| whether)? you(?: are|'re|\u2019re|&#39;re)(?: not)?(?: an?)? (?:real )?(?:human|person|robot|bot)\b|\bhuman verification\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HumanCheck();

    /// <summary>Also in the documentation of the check that shows it.</summary>
    [GeneratedRegex(@"\bI(?: am|'m|\u2019m|&#39;m) not a robot\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CheckLabel();

    /// <summary>The address of a page where people sign in, as text on the page.</summary>
    [GeneratedRegex(@">[^<>]{0,40}?((?:https?://)?\b(?:login\.microsoftonline\.com|login\.microsoft\.com|login\.live\.com|login\.windows\.net|accounts\.google\.com|appleid\.apple\.com|account\.apple\.com|www\.facebook\.com/login|store\.steampowered\.com|steamcommunity\.com/openid|github\.com/login)\b[^<>\s]{0,80})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ShownAddress();

    [GeneratedRegex(@"\btype\s{0,3}=\s{0,3}[""']?password", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PasswordType();

    /// <summary>Finds such an address a little above a field for a password. A forum can have both, but not next to each other.</summary>
    private static string? FindDrawnWindow(string html)
    {
        const int maxDistance = 3000;
        var fields = PasswordType().Matches(html).Select(m => m.Index).ToArray();
        return ShownAddress().Matches(html).FirstOrDefault(address =>
        {
            var next = Array.BinarySearch(fields, address.Index);
            next = next < 0 ? ~next : next;
            return next < fields.Length && fields[next] - address.Index <= maxDistance;
        })?.Groups[1].Value;
    }

    /// <summary>Settings of the sign-in page of Microsoft, where a page has its code. A forum shows the same as text.</summary>
    private static bool HasSignInCode(string html)
    {
        foreach (var name in SignInSetting().Matches(html).Select(m => m.Index))
        {
            var script = html.LastIndexOf("<script", name, StringComparison.OrdinalIgnoreCase);
            var end = script < 0 ? -1 : html.IndexOf("</script", script, StringComparison.OrdinalIgnoreCase);
            if (script >= 0 && (end < 0 || end > name))
            {
                return html.AsSpan(script, (end < 0 ? html.Length : end) - script).Contains("urlPost", StringComparison.Ordinal);
            }
        }

        return false;
    }

    [GeneratedRegex(@"\burlGetCredentialType[""']?\s{0,3}:", RegexOptions.CultureInvariant)]
    private static partial Regex SignInSetting();

    /// <summary>Browsers write this into a page that someone saves.</summary>
    [GeneratedRegex(@"<!-- saved from url=\(\d{1,6}\)(https?://[^\s<>]{4,500})", RegexOptions.CultureInvariant)]
    private static partial Regex SavedFrom();

    /// <summary>The address of a page where people sign in, as a host for it or as the end of a path.</summary>
    [GeneratedRegex(@"^(?:login|signin|sign-in|accounts?|auth|sso|idp?|appleid|identity)\.|/(?:[\w\-]{1,40}[\-_])?(?:log-?in|sign-?in|sign-?on)(?:\.\w{2,5})?/?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SignInAddress();

    [GeneratedRegex(@"clipboard\s*\.\s*write|execCommand\s*\(\s*['""]copy|clipboardData", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ClipboardWrite();
}
