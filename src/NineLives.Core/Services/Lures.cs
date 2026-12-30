using System.Text;
using System.Text.RegularExpressions;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// What a message wants its reader to do. The links in these are genuine, or there are none, so only the words and the
/// address of a genuine site give them away.
/// </summary>
internal static partial class Lures
{
    /// <summary>So much of a message is read.</summary>
    public const int MaxText = 500_000;

    /// <param name="email">Its subject and text, in all ways to read them.</param>
    /// <param name="links">Where the links lead.</param>
    /// <param name="isFromUs">The sender belongs to the organisation, as the receiving server has found out.</param>
    public static IEnumerable<YaraRuleMatch> InEmail(Readings email, IEnumerable<string> links, string senderDomain, bool isFromUs)
    {
        var readings = email.Joined;
        var text = readings[0];
        var targets = links.Concat(AddressInText().Matches(text).Select(m => m.Value)).Where(IsOfInterest).Distinct(StringComparer.Ordinal).ToList();
        if (readings.Select(reading => FindDeviceCode($"{reading}\n{string.Join('\n', targets)}", reading)).FirstOrDefault(found => found is not null) is { } code)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-011", "Email_Asks_For_A_Device_Code", "High",
                "The email leads to the page of a provider where a code signs in another device. Whoever sent the code gets into the account, without the password and despite a second factor.", [code]);
        }

        if (targets.Select(FindAccessRequest).FirstOrDefault(found => found is not null) is { } access)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-012", "Email_Asks_For_Access_To_An_Account", "High",
                "A link in the email gives an application access to the account of whoever agrees. The access stays when the password is changed.", [access]);
        }

        if (!isFromUs && WellKnownDomains.IsMailbox(senderDomain) && readings.Select(reading => FindCallAboutPayment(reading, _ => true)).FirstOrDefault(found => found is not null) is { } call)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-013", "Email_Asks_To_Call_About_A_Payment", "High",
                "A private mailbox announces a payment and gives a telephone number to cancel it. At the other end, someone asks for access to the computer or the bank account.", [call.Amount, call.Number]);
        }

        // Shops write about gift cards and codes as well, but not from a private mailbox
        Match? FindMoney(string reading)
        {
            if (WellKnownDomains.IsMailbox(senderDomain) && GiftCards().Match(reading) is { Success: true } cards && CodesOfCards().IsMatch(reading))
            {
                return cards;
            }

            if (NamesBankAccount(reading) && NewBankDetails().Match(reading) is { Success: true } details)
            {
                return details;
            }

            if (FindStageOneBankChange(reading) is { } stageOne)
            {
                return stageOne;
            }

            return NewPayroll().Match(reading) is { Success: true } payroll ? payroll : null;
        }
        if (!isFromUs && email.InPairs.Select(FindMoney).FirstOrDefault(found => found is not null) is { } money)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-014", "Email_Asks_For_Money", "High",
                "The email asks for gift cards or names another bank account, as fraudsters do in the name of a manager or a supplier. Call them under a number that you already have.", [money.Value.Trim()]);
        }
    }

    /// <summary>The ways to read a text, for all rules that go by its words. A long email has several megabytes of them.</summary>
    /// <param name="seen">The same in the order and without the hidden parts of the page, once for each way to find those, or null.</param>
    public sealed class Readings(string text, IReadOnlyCollection<string>? seen)
    {
        private List<string>? _joined;
        private List<string>? _inPairs;

        public List<string> Joined => _joined ??= ReadingsOf(text, seen);

        /// <summary>For rules about things that can also be in a list: each line only together with the next one.</summary>
        public List<string> InPairs => _inPairs ??= ReadingsOf(text, seen, joinsLines: false);
    }

    /// <summary>
    /// A text as a person reads it, who does not see where its lines end in the file, which letters only look like others, and
    /// what is hidden. Each of these can be wrong as well, so all of them are searched. The first is the text as it is.
    /// </summary>
    /// <param name="joinsLines">Whether to join all lines of a sentence. Otherwise each only with the next, because they can also be
    /// those of a list.</param>
    private static List<string> ReadingsOf(string text, IReadOnlyCollection<string>? seen, bool joinsLines = true)
    {
        var readings = new List<string>();
        foreach (var source in new[] { text }.Concat(seen ?? []).SelectMany(source => new[] { source, ReadableText.Composed(source) }).Distinct(StringComparer.Ordinal))
        {
            var plain = SpacedDigits().Replace(ReadableText.Unwrapped(ReadableText.Of(source[..Math.Min(source.Length, MaxText)])), digits => digits.Value.Replace(" ", string.Empty, StringComparison.Ordinal));
            foreach (var reading in new[] { plain, joinsLines ? ShortLine().Replace(plain, " ") : InPairs(plain) })
            {
                readings.AddRange(new[] { reading, WithLatinLetters(reading, keepsAccents: true), WithLatinLetters(reading, keepsAccents: false) }.Where(r => !readings.Contains(r)));
            }
        }

        return readings;
    }

    /// <summary>Each line together with the next one, when a sentence can go on there.</summary>
    private static string InPairs(string text)
    {
        var lines = text.Split('\n', StringSplitOptions.TrimEntries);
        return string.Join('\n', lines.Select((line, i) => NextOf(line, i) is { Length: > 0 } next ? $"{line} {next}" : line));

        // Between two paragraphs, there is an empty line
        string? NextOf(string line, int i) => i + 1 >= lines.Length ? null
            : GoesOn().IsMatch(line) ? lines[i + 1].Length > 0 || i + 2 >= lines.Length ? lines[i + 1] : lines[i + 2]
            : lines[i + 1].Length > 0 && (char.IsLower(lines[i + 1][0]) || char.IsDigit(lines[i + 1][0])) ? lines[i + 1] : null;
    }

    /// <summary>Nobody ends a line of a list with one of these.</summary>
    [GeneratedRegex(@"\b(?:(?:(?<!\b(?:things?|stuff|what|where|how|list|items?|gifts?|presents?|food|drinks?|books?|toys?|groceries|supplies|ideas?|still|left|lots?|more|nothing|something|anything) )to|please|you|I|we|and) (?:buy|purchase|get)|some|the|a|an|of|for|our|my|your|and|or)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GoesOn();

    /// <summary>With ordinary letters for those that look like them.</summary>
    /// <param name="keepsAccents">Whether to replace only those of other alphabets, because many languages have accents.</param>
    private static string WithLatinLetters(string text, bool keepsAccents)
    {
        var lastLatin = keepsAccents ? '\u024F' : '\u007F';
        if (!text.AsSpan().ContainsAnyExceptInRange('\0', lastLatin))
        {
            return text;
        }

        var known = new Dictionary<char, string>();
        var result = new StringBuilder(text.Length);
        foreach (var letter in text)
        {
            if (letter <= lastLatin || (keepsAccents && letter is >= '\u1E00' and <= '\u1EFF') || !char.IsLetter(letter))
            {
                result.Append(letter);
                continue;
            }

            if (!known.TryGetValue(letter, out var plain))
            {
                plain = BrandImpersonation.ReadLetters(letter.ToString());
                known[letter] = plain = char.IsUpper(letter) ? plain.ToUpperInvariant() : plain;
            }

            result.Append(plain);
        }

        return result.ToString();
    }

    /// <summary>The end of a line, or of a cell, in the middle of a sentence.</summary>
    [GeneratedRegex(@"(?<=[\p{L}\p{N},)]) {0,5}\r?\n\s{0,50}(?=[\p{Ll}\p{N}(+])", RegexOptions.CultureInvariant)]
    private static partial Regex ShortLine();

    /// <summary>A telephone number with a blank behind each digit.</summary>
    [GeneratedRegex(@"(?<!\d|\d[.,])(?:\d ){9,14}\d(?!\d|[.,]\d)", RegexOptions.CultureInvariant)]
    private static partial Regex SpacedDigits();

    /// <summary>In front of a number that only a link has.</summary>
    [GeneratedRegex(@"\b(?:call|contact|phone|dial|anrufen|rufen Sie|appele[rz]|ll[a\u00E1]m(?:e|enos|ar)|chiam(?:i|ate|are)|bel(?:len)?)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CallWord();

    /// <summary>
    /// Why an email that announces a payment and wants a call says nothing about itself, or null. Its sender can be genuine:
    /// services for invoices, contracts and appointments send whatever their customers write into a note.
    /// </summary>
    public static string? DescribeCall(Readings email, string senderDomain) => DescribeCall(email.Joined, senderDomain);

    private static string? DescribeCall(List<string> readings, string senderDomain)
    {
        var isPlatform = WellKnownDomains.IsUsedByMany(senderDomain);
        return WellKnownDomains.IsMailbox(senderDomain) || readings.Select(reading => FindCallAboutPayment(reading, call => StopsPayment(reading, call, isPlatform))).FirstOrDefault(found => found is not null) is not { } call ? null
            : $"The email announces a payment ({call.Amount}) and gives a telephone number to stop it ({call.Number}). {(isPlatform ? $"'{senderDomain}' also sends what its customers write, for example in the note of an invoice" : "Nothing in it shows whose number that is")}, so the one of a fraudster {AnalysisGap.Marker}. Call the company under a number from its own site.";
    }

    /// <summary>
    /// Requests in an attached or uploaded file, which are the same as in an email. Without a sender, nothing says whether they
    /// are meant well: a supplier can really have another bank account, and a manual can explain how to sign in on a device.
    /// </summary>
    /// <param name="links">Where the links in the file lead, also those that are not in the text.</param>
    /// <param name="number">The telephone number that a link in the file dials, when the text need not name it.</param>
    private static readonly System.Buffers.SearchValues<char> AsciiLetters =
        System.Buffers.SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");

    public static IEnumerable<(string Kind, string Description)> InFile(string text, IReadOnlyCollection<string> links, string? number)
    {
        // Every lure check (payment/phone, bank account, paste-command, secret request, or device-code link)
        // needs at least one space, digit, or punctuation character (or a link). A huge uninterrupted run of
        // plain letters (such as 10 MB of padding 'A's) can never match any lure.
        if (text.Length > 100 && links.Count == 0 && number is null && !text.AsSpan().ContainsAnyExcept(AsciiLetters))
        {
            yield break;
        }

        var readings = ReadingsOf(text, null);
        if ((DescribeCall(readings, string.Empty) ?? (number is null ? null : DescribeCall([.. readings.Select(reading => CallWord().Replace(reading, word => $"{word.Value} {number}"))], string.Empty))) is { } call)
        {
            yield return ("call", call.Replace("The email", "The file", StringComparison.Ordinal));
        }

        if (readings.Exists(HasNewBankAccount))
        {
            yield return ("account", $"The file has a bank account in it and says that one is new or has changed, so a fraud {AnalysisGap.Marker}. Call the sender under a number that you already have.");
        }

        if (readings.Exists(AsksToPasteACommand))
        {
            yield return ("command", $"The file asks its reader to paste something into the window for commands, as attackers do, so something harmful {AnalysisGap.Marker}. Nobody should do that before it is clear what it is.");
        }

        if (readings.Exists(SecretRequest.IsIn))
        {
            yield return ("secret", $"The file asks its reader to send a password or a code, which nobody else needs, so the theft of an account {AnalysisGap.Marker}.");
        }

        var pages = string.Join('\n', links.Where(IsOfInterest));
        if (readings.Select(reading => FindDeviceCode($"{reading}\n{pages}", reading)).FirstOrDefault(found => found is not null) is { } page)
        {
            yield return ("device", $"The file leads to the page of a provider where a code signs in another device ({page}), so an attempt to get into an account {AnalysisGap.Marker}. Nobody should enter a code there that somebody else has sent.");
        }
    }

    /// <summary>Whether the text wants to have the reader's own password, or a code that only they get.</summary>
    public static bool AsksForSecret(Readings email) => email.Joined.Exists(SecretRequest.IsIn);

    /// <summary>Attackers have their command on the clipboard already, or next to these words. Manuals say what to type.</summary>
    private static bool AsksToPasteACommand(string text)
    {
        const int near = 250;
        const int most = 200;
        return PasteRequest().Matches(text).Take(most).Where(paste => !SecretRequest.IsNoticeAt(text, paste.Index)).Select(paste => text[Math.Max(0, paste.Index - near)..Math.Min(text.Length, paste.Index + near)])
            .Any(around => CommandWindow().Matches(around).Any(window => !window.Value.Equals("terminal", StringComparison.OrdinalIgnoreCase) || !OtherTerminal().IsMatch(around) || OpensTerminal().IsMatch(around)));
    }

    /// <summary>Not what a program can do, and not its output for somebody else.</summary>
    [GeneratedRegex(@"(?:(?<![\w\-]|\b(?:can|could|may) )paste|(?<=\byou (?:can|could|may) )paste(?= (?:the|it|this|that|what|your|our|a command)\b))\b(?! (?:the |any |its |your )?(?:output|results?|errors?|error messages?|logs?|screenshots?) (?:below|here|(?:in|into|to) (?:the |your |our |a |this )?(?:[#\w\-]+ )?(?:channel|ticket|chat|report|e-?mail|form|issue|document|reply|field|comment|message))\b)|" +
        @"(?<![\w\-])(?:(?:Ctrl|Strg|Cmd|Command|\u2318)(?: key)?\s?(?:\+|and|und)?\s?V|(?:f\u00FCgen|einf\u00FCgen|collez|coller|pegue|pegar|incolla(?:re)?|plak(?:ken)?))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PasteRequest();

    [GeneratedRegex(@"\bWin(?:dows)?(?:[- ](?:logo[- ]?)?(?:key|taste|toets))?\s?\+\s?[RX]\b(?!&)|\bWin(?:dows)?[- ](?:logo[- ]?)?(?:key|taste|toets)\b[^.\n]{0,40}\bR\b|\b(?:touche|tecla|tasto) Windows\b|\bTerminal\b(?!\s(?:\d|[A-Z]\b))|\b(?:PowerShell|command prompt|run (?:box|dialog|window)|Eingabeaufforderung|invite de commandes|s\u00EDmbolo del sistema|prompt dei comandi|opdrachtprompt)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CommandWindow();

    [GeneratedRegex(@"\b(?:flight|airport|gate|boarding|departures?|arrivals?|ferry|bus|train|cruise|parking|payment|card|checkout|Flug\w{0,10}|Abflug|Gep\u00E4ck)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OtherTerminal();

    [GeneratedRegex(@"\b(?:open|start|type|launch|search for|\u00F6ffnen Sie)\s(?:the\s|your\s|a\s|das\s|ein\s)?(?:new\s)?Terminal\b(?!\s(?:\d|[A-Z]\b)|[^.\n]{0,40}\binsert (?:\w+ ){0,2}(?:card|receipt)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OpensTerminal();

    /// <summary>A contract has both on some of its pages, so in a long text, they have to be near each other.</summary>
    private static bool HasNewBankAccount(string text)
    {
        const int near = 1_500;
        const int most = 20;
        return NamesBankAccount(text) && NewBankDetails().Matches(text).Take(most).Concat(OtherBankAccount().Matches(text).Take(most))
            .Any(found => NamesBankAccount(text[Math.Max(0, found.Index - near)..Math.Min(text.Length, found.Index + found.Length + near)]));
    }

    /// <param name="isMeant">Whether this number is the one to call because of the payment.</param>
    private static (string Amount, string Number)? FindCallAboutPayment(string text, Func<Match, bool> isMeant) =>
        Payment().Match(text) is { Success: true } payment && Renewal().IsMatch(text) && NotMine().IsMatch(text) && CallUs().Matches(text).FirstOrDefault(isMeant) is { } call
            ? (payment.Value.Trim(), call.Groups[1].Value.Trim())
            : null;

    /// <summary>
    /// Bills, bookings and newsletters have a hotline and say how to cancel. They seldom ask whether the reader has paid at all,
    /// which is what makes people call. A service that sends the notes of others also counts when both are in one sentence.
    /// </summary>
    private static bool StopsPayment(string text, Match call, bool isPlatform)
    {
        const int near = 300;
        var start = Math.Max(0, call.Index - near);
        var around = text[start..Math.Min(text.Length, call.Index + call.Length + near)];
        if (NotAuthorized().IsMatch(around))
        {
            return true;
        }

        var (from, to) = (call.Index - start, call.Index - start + call.Length);
        var ends = SentenceEnd().Matches(around);
        var begin = ends.LastOrDefault(e => e.Index < from) is { } before ? before.Index + before.Length : 0;
        var end = ends.FirstOrDefault(e => e.Index >= to)?.Index ?? around.Length;
        return isPlatform && NotMine().IsMatch(around[begin..end]);
    }

    [GeneratedRegex(@"[.!](?=\s)|\n", RegexOptions.CultureInvariant)]
    private static partial Regex SentenceEnd();

    [GeneratedRegex(@"\b(?:unauthori[sz]ed|(?:did|do)(?: not|n['\u2019]t) (?:make|authori[sz]e|place|request|recogni[sz]e)|not (?:made|authori[sz]ed|placed) by you|nicht (?:autorisiert|veranlasst|beauftragt)|pas (?:autoris\u00E9|effectu\u00E9|demand\u00E9)|no (?:ha |has |he )?(?:autoriza|realiza|reconoce)|non (?:ha |hai )?(?:autorizza|effettua|riconosc)|niet (?:geautoriseerd|gedaan|herken))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NotAuthorized();

    /// <summary>A message can have thousands of long links.</summary>
    private static bool IsOfInterest(string address) =>
        address.Contains("oauth", StringComparison.OrdinalIgnoreCase) || address.Contains("consent", StringComparison.OrdinalIgnoreCase) ||
        address.Contains("device", StringComparison.OrdinalIgnoreCase) || address.Contains("microsoft.com/link", StringComparison.OrdinalIgnoreCase);

    /// <summary>Finds the page of a provider for the code of another device, together with such a code.</summary>
    public static string? FindDeviceCode(string textWithLinks, string text) =>
        IsOfInterest(textWithLinks) && DeviceSignIn().Match(textWithLinks) is { Success: true } page && (DeviceCode().Match(text) is { Success: true } || EnterCode().IsMatch(text)) ? page.Value : null;

    /// <summary>
    /// Finds a QR code that adds another device to an account, as messengers show it on a computer that wants to sign in.
    /// Whoever scans one from an email gives the sender the conversations.
    /// </summary>
    public static string? FindDeviceLink(string code) => DeviceLink().Match(code) is { Success: true } link ? link.Value : null;

    [GeneratedRegex(@"^\s*(?:sgnl://linkdevice|tg://login|(?:https?://)?(?:www\.)?discord(?:app)?\.com/ra/|(?:https?://)?s\.team/q/|https://wa\.me/settings/linked_devices|2@[\w+/=,-]{40})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DeviceLink();

    /// <summary>
    /// Finds a request to give an application access to emails or files. The page is Microsoft's or Google's own, and only
    /// the address says who gets the access.
    /// </summary>
    public static string? FindAccessRequest(string address)
    {
        if (!IsOfInterest(address) || !Uri.TryCreate(address, UriKind.Absolute, out var uri) || !ConsentPage().IsMatch($"{uri.SafeHost()}{uri.AbsolutePath}"))
        {
            return null;
        }

        // Only these say what the application gets. The address to return to can have any name in it.
        var settings = uri.Query.TrimStart('?').Split('&').Select(pair => pair.Split('=', 2)).Where(pair => pair.Length == 2).ToLookup(pair => pair[0].ToLowerInvariant(), pair => Uri.UnescapeDataString(pair[1].Replace('+', ' ')));
        var scopes = string.Join(' ', settings["scope"].Concat(settings["resource"]));
        return uri.AbsolutePath.EndsWith("/adminconsent", StringComparison.OrdinalIgnoreCase) || settings["prompt"].Contains("admin_consent", StringComparer.OrdinalIgnoreCase) ? $"everything that it asks for, for the whole organisation, at {uri.SafeHost()}"
            : AccessToData().Match(scopes) is { Success: true } scope ? $"{scope.Value} at {uri.SafeHost()}"

            // The visitor is told to copy the address of an empty page, which holds the key to the account
            : settings["redirect_uri"].Any(target => LocalAddress().IsMatch(target)) ? $"an answer to this computer at {uri.SafeHost()}"
            : null;
    }

    [GeneratedRegex(@"\bhttps?://[^\s<>""']{8,2000}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AddressInText();

    [GeneratedRegex(@"(?<![\w.\-])(?:(?:www\.)?microsoft\.com/(?:devicelogin|link)|aka\.ms/devicelogin|login\.microsoftonline\.(?:com|us)/[\w./\-]{0,60}deviceauth|login\.microsoft\.com/device|(?:www\.)?google\.com/device|github\.com/login/device|[\w\-]{1,60}\.awsapps\.com/start/#/device|device\.sso\.[\w\-]{1,30}\.amazonaws\.com)(?![\w\-])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DeviceSignIn();

    [GeneratedRegex(@"\b(?=[A-Z\-]{0,9}[0-9])(?=[0-9\-]{0,9}[A-Z])[A-Z0-9]{4}-?[A-Z0-9]{4,5}\b|\b[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}\b", RegexOptions.CultureInvariant)]
    private static partial Regex DeviceCode();

    [GeneratedRegex(@"\b(?:enter|use|type|copy|paste|with)\b[^.\n]{0,40}\bcode\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EnterCode();

    [GeneratedRegex(@"^(?:login\.(?:microsoftonline\.(?:com|us)|microsoft\.com|windows\.net)/.*(?:/authorize|/adminconsent)|login\.live\.com/oauth20_authorize|accounts\.google\.com/(?:o/oauth2|signin/oauth))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ConsentPage();

    [GeneratedRegex(@"\b(?:(?:Mail|MailboxSettings|Files|Sites|Notes|Contacts|Calendars|Chat|Channel\w{0,10}|Directory|Group|Application|RoleManagement|SecurityEvents)\.\w{4,20}(?:\.\w{2,20})?|User\.ReadWrite(?:\.All)?|EWS\.AccessAsUser\.All|full_access_as_user|IMAP\.AccessAsUser\.All|SMTP\.Send|POP\.AccessAsUser\.All|user_impersonation|https://graph\.microsoft\.com/\.default|https://mail\.google\.com/|https://www\.googleapis\.com/auth/(?:gmail|drive|contacts|calendar|admin)[\w.]{0,40})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AccessToData();

    [GeneratedRegex(@"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?![\w.])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LocalAddress();

    [GeneratedRegex(@"(?:[$\u20AC\u00A3]|\b(?:USD|EUR|GBP|AUD|CAD|US\$|A\$))\s?(?:\d{1,3}(?:[.,]\d{3}){1,3}|\d{2,3})(?:[.,]\d{2})?\b|(?<![\d.,])(?:\d{1,3}(?:[.,]\d{3}){1,3}|\d{2,3})[.,]\d{2}\s?(?:USD|EUR|GBP|AUD|CAD|[$\u20AC\u00A3])", RegexOptions.CultureInvariant)]
    private static partial Regex Payment();

    [GeneratedRegex(@"\b(?:call|contact|phone|dial|reach|helpline|toll[ \-]?free|support|customer (?:care|service)|anruf(?:en)?|rufen Sie|Hotline|Telefon|appele[rz]|t\u00E9l\u00E9phone|ll[a\u00E1]m(?:e|enos|ar)|tel\u00E9fono|chiam(?:i|ate|are)|telefono|bel(?:len)?|telefoon)\b[^\n]{0,80}?((?:\+?\d{1,3}[ .\-]{0,2})?\(?\d{3,4}(?:\)[ .\-]{0,3}|[ .\-]{1,3})\d{3,4}[ .\-]{1,2}\d{3,4}\b|\+?1?[2-9]\d{9}\b|\+\d{8,15}\b|(?:\+|\b0)\d{1,4}[ .\-/]{1,3}\d{1,5}[ .\-/]{1,3}\d{2,8}(?:[ .\-]\d{2,4}){0,3}\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CallUs();

    [GeneratedRegex(@"\b(?:cancel|refund|dispute|unauthori[sz]ed|did(?: not|n['\u2019]t) (?:make|authori[sz]e|place|request)|not (?:made|authori[sz]ed|placed) by you|stop (?:the|this) (?:payment|charge|renewal)|k\u00FCndig|widerruf|stornier|nicht (?:autorisiert|veranlasst|beauftragt)|annul|r\u00E9sili|rembours|pas autoris\u00E9|cancelar|reembols|no (?:ha |has |he )?(?:autoriza|realiza)|disdi|rimbors|non (?:ha |hai )?autorizza|opzeg|terugbetal|niet geautoriseerd)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NotMine();

    [GeneratedRegex(@"\b(?:subscription|membership|auto-?renew\w{0,4}|renew(?:al|ed|s)|(?:will|has) be(?:en)? (?:charged|debited|deducted)|(?:charged|debited|deducted) (?:from|to)|Abonnements?|Abo|Mitgliedschaft|verl\u00E4ngert|abgebucht|renouvel\w{1,8}|pr\u00E9lev\w{1,6}|suscripci\u00F3n|renova\w{1,6}|abbonamento|rinnov\w{1,6}|addebit\w{1,6}|verlengd|afgeschreven)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Renewal();

    [GeneratedRegex(@"\b(?:buy|purchase|pick up|need|arrange)\b[^.!?\n]{0,60}\b(?:gift|itunes|steam|amazon|google play|apple) ?cards?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GiftCards();

    [GeneratedRegex(@"\b(?:send|email|text|share|forward)\b[^.!?\n]{0,60}\b(?:codes?|pins?|photos?|pictures?|numbers?)\b|\bscratch\b|\bbetween (?:us|you and me)\b|\bconfidential\b|\breimburse", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CodesOfCards();

    /// <summary>The sender's own account. Banks and shops write about the one of the reader.</summary>
    [GeneratedRegex(@"(?<!\b(?:if|should|when|whenever|tells?|claims?|says?|(?:scams?|fraud(?:sters?)?|phish(?:ing)?|attackers?|criminals?|anyone|someone|e-?mails?|messages?|letters?|calls?) asking (?:you )?to|wenn|falls)\b[^.!?\n]{0,60}|\b(?:never|not|won['\u2019]t) (?:\w{1,15} ){0,2}?(?:send|e-?mail|tell|inform|notify|give|text|call|write|announce|share)(?: (?:you|any(?:one|body)?|customers|clients|suppliers|to|of|about|with|in|over|on|an?|our|the|such|these|via|by|phone|e-?mails?|text|messages?|letters?|containing|saying|that)){0,9} )(?:\b(?:our|my) (?:new|changed|updated|revised) (?:bank(?:ing)?|payment|wire|remittance) (?:accounts?|details?|information|instructions?)\b|\b(?:note|use|find) (?:the|our|my) (?:new|changed|updated|revised) (?:bank(?:ing)?|remittance|wire) (?:accounts?|details?|instructions?)\b|" +
        @"\b(?:(?:our|my) (?:bank(?:ing)?|payment|wire|remittance) (?:accounts?|details?|information|instructions?)|the bank(?:ing)? (?:accounts?|details?))\b[^.!?\n]{0,20}\b(?:(?:is|are) (?:not the same|no longer (?:valid|active|correct|in use))|(?:has|have|is|are)\b(?!\s{1,3}(?:not|never|(?:always |still )?(?:the same|unchanged)|on|in|at|below|above|attached|available)\b)[^.!?\n]{0,20}\b(?:changed|updated|new|different))\b|\bwe have a new bank(?:ing)? account\b|" +
        @"\b(?:we|I)(?: have|['\u2019]ve)? (?:recently )?(?:(?:changed|updated|switched) (?:our |my |the |to (?:a (?:new|different)|another) )?bank(?:s|ing)?\b(?! holiday| opening)|moved (?:our (?:bank )?account|to (?:a (?:new|different)|another) bank(?:ing)?)\b)|\b(?:use|pay (?:in)?to|transfer to) (?:the|our|this|my) (?:new|updated|following new) (?:bank )?(?:account|details)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NewBankDetails();

    /// <summary>
    /// Stage-1 BEC bank-change request before the attacker sends account numbers: requires an explicit bank/banking/wire/remittance
    /// change (never generic "updated payment information" on a billing portal) within 1,500 chars of a payment/invoice reference.
    /// </summary>
    private static Match? FindStageOneBankChange(string reading)
    {
        const int near = 1_500;
        foreach (Match match in StageOneBankChange().Matches(reading))
        {
            var start = Math.Max(0, match.Index - near);
            var length = Math.Min(reading.Length - start, match.Length + (near * 2));
            if (PaymentContext().IsMatch(reading.AsSpan(start, length)))
            {
                return match;
            }
        }

        return null;
    }

    [GeneratedRegex(@"(?<!\b(?:if|should|when|whenever|tells?|claims?|says?|(?:scams?|fraud(?:sters?)?|phish(?:ing)?|attackers?|criminals?|anyone|someone|e-?mails?|messages?|letters?|calls?) asking (?:you )?to|warn(?:ing)? (?:about|of)|beware of|wenn|falls)\b[^.!?\n]{0,80}|\b(?:never|not|won['\u2019]t) (?:\w{1,15} ){0,2}?(?:send|e-?mail|tell|inform|notify|give|text|call|write|announce|share)(?: (?:you|any(?:one|body)?|customers|clients|suppliers|to|of|about|with|in|over|on|an?|our|the|such|these|via|by|phone|e-?mails?|text|messages?|letters?|containing|saying|that)){0,9} )(?:\bhold off on (?:our|my) old bank(?:ing)? account\b|\b(?:our|my) (?:new|changed|updated|revised) (?:bank(?:ing)?|wire|remittance) (?:accounts?|details?|instructions?)\b|\b(?:our|my) bank(?:ing)? (?:accounts?|details?)\b[^.!?\n]{0,20}\b(?:(?:is|are) (?:not the same|no longer (?:valid|active|correct|in use))|(?:has|have|is|are)\b(?!\s{1,3}(?:not|never|(?:always |still )?(?:the same|unchanged)|on|in|at|below|above|attached|available)\b)[^.!?\n]{0,20}\b(?:changed|updated|new|different))\b|\bwe have a new bank(?:ing)? account\b|\b(?:we|I)(?: have|['\u2019]ve)? (?:recently )?(?:(?:changed|updated|switched) (?:our |my |the |to (?:a (?:new|different)|another) )?bank(?:s|ing)?\b(?! holiday| opening)|moved (?:our (?:bank )?account|to (?:a (?:new|different)|another) bank(?:ing)?)\b))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StageOneBankChange();

    /// <summary>Payment or invoice context that pairs with a bank-change claim even before the attacker sends the new account number.</summary>
    [GeneratedRegex(@"\b(?:invoices?|payments?|remittances?|wires?|bank transfers?|retainers?|settlements?|payables?|disbursements?|remit|release (?:the )?(?:payments?|funds))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PaymentContext();

    /// <summary>Written in the name of an employee, to get the next salary.</summary>
    [GeneratedRegex(@"\b(?:change|update|switch) my (?:direct deposit|payroll|salary|bank(?:ing)?)\b[^.!?\n]{0,60}\b(?:pay(?:roll|day|check|slip| period)?|salary|deposit|details|information|account)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NewPayroll();

    /// <summary>In other words than those of the rule, also in other languages. Banks write about the new account of the reader.</summary>
    public static bool NamesNewBankAccount(Readings email) => email.Joined.Exists(reading => NamesBankAccount(reading) && OtherBankAccount().IsMatch(reading));

    [GeneratedRegex(@"(?<!\b(?:if|should|when|whenever|tells?|claims?|says?|wenn|falls)\b[^.!?\n]{0,60}|\b(?:never|not|won['\u2019]t) (?:\w{1,15} ){0,2}?(?:send|e-?mail|tell|inform|notify|give|text|call|write|announce|share)(?: (?:you|any(?:one|body)?|customers|clients|suppliers|to|of|about|with|in|over|on|an?|our|the|such|these|via|by|phone|e-?mails?|text|messages?|letters?|containing|saying|that)){0,9} )(?:(?<!\byour )\b(?:new|changed|updated) bank(?:ing)? (?:details|account number)\b|\bbank(?:ing)? details have changed\b|\bchange (?:to|of|in) our bank\b|\bfuture payments? to this account\b|\b(?:our|my) (?:new|changed|updated|different) (?:account (?:number|details)|iban)\b|\b(?:our|my) (?:bank(?:ing)? (?:accounts?|details?|data|information)|account (?:number|details)|iban)\b[^.!?\n]{0,20}\b(?:has|have|is|are)\s{1,3}(?:now |been |recently ){0,2}(?:changed|new|updated|different|no longer)\b|\bbank with (?:another|a new|a different)\b)|" +
        @"\b(?:pay|transfer|remit)\b[^.!?\n]{0,80}\b(?:from now on|in future|going forward|with immediate effect|effective immediately)\b|\b(?:from now on|effective immediately|with immediate effect)\b[^.!?\n]{0,40}\b(?:pay|transfer|remit)\b|" +
        @"\b(?:neue|ge\u00E4nderte)n? (?:Bankverbindung|Kontoverbindung|Kontonummer|Bankdaten|Kontodaten|IBAN)\b|\bwir haben ein neues Konto\b|\b(?:\u00FCberweisen|zahlen)\b[^.!?\n]{0,30}\b(?:ab sofort|k\u00FCnftig)\b|\b(?:die|unser(?:e|er|es)?) (?:neues Konto|(?:Bankverbindung|Kontoverbindung|Kontonummer|Bankdaten|Kontodaten|IBAN|Konto)\b(?![^.!?\n]{0,25}\b(?:not|never|nicht|pas|no(?! longer)|non|niet|the same|unchanged|unver\u00E4ndert)\b)[^.!?\n]{0,40}\b(?:ge\u00E4ndert|neu|anders)\b)|" +
        @"\bnouve(?:lles|au|l) (?:coordonn\u00E9es bancaires|RIB|IBAN|compte bancaire)\b|\bnos coordonn\u00E9es bancaires\b(?![^.!?\n]{0,25}\b(?:not|never|nicht|pas|no(?! longer)|non|niet|the same|unchanged|unver\u00E4ndert)\b)[^.!?\n]{0,40}\b(?:chang|modifi)|" +
        @"\bnuev[oa]s? (?:cuenta bancaria|datos bancarios|IBAN)\b|\bnuestr[oa]s? (?:cuenta|datos bancarios|IBAN)\b(?![^.!?\n]{0,25}\b(?:not|never|nicht|pas|no(?! longer)|non|niet|the same|unchanged|unver\u00E4ndert)\b)[^.!?\n]{0,40}\b(?:cambiad|modificad)|" +
        @"\bnuov[oaei] (?:coordinate bancarie|IBAN|conto corrente)\b|\bnostr[oaei] (?:coordinate bancarie|IBAN|conto)\b(?![^.!?\n]{0,25}\b(?:not|never|nicht|pas|no(?! longer)|non|niet|the same|unchanged|unver\u00E4ndert)\b)[^.!?\n]{0,40}\b(?:cambiat|modificat)|" +
        @"\bnieuwe? (?:bankgegevens|bankrekening(?:nummer)?|rekeningnummer|IBAN)\b|\bon(?:s|ze) (?:bankgegevens|bankrekening(?:nummer)?|rekeningnummer|IBAN)\b(?![^.!?\n]{0,25}\b(?:not|never|nicht|pas|no(?! longer)|non|niet|the same|unchanged|unver\u00E4ndert)\b)[^.!?\n]{0,40}\b(?:gewijzigd|veranderd)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OtherBankAccount();

    private static bool NamesBankAccount(string text) => DomesticAccount().IsMatch(text) || InternationalAccount().Matches(text).Any(m => IsInternationalAccount(m.Value));

    [GeneratedRegex(@"\b(?:BSB|sort code|routing (?:no|number)|ABA)\b[^\d\n]{0,25}\d(?:[ \-]?\d){5,}", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex DomesticAccount();

    [GeneratedRegex(@"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", RegexOptions.CultureInvariant)]
    private static partial Regex InternationalAccount();

    /// <summary>An IBAN proves itself: as one long number, with letters from 10 for "A", it leaves 1 when divided by 97.</summary>
    private static bool IsInternationalAccount(string text)
    {
        var number = text.Replace(" ", string.Empty, StringComparison.Ordinal);
        var rest = 0;
        foreach (var sign in $"{number.AsSpan(4)}{number.AsSpan(0, 4)}")
        {
            rest = char.IsAsciiDigit(sign) ? ((rest * 10) + sign - '0') % 97 : ((rest * 100) + sign - 'A' + 10) % 97;
        }

        return number.Length >= 15 && rest == 1;
    }
}
