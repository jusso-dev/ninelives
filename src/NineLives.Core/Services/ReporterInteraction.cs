using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Detects whether a colleague's own note on a reported email affirmatively says that someone interacted with the
/// email (clicked a link, opened/downloaded/ran an attachment, entered credentials/signed in, or paid/wired funds),
/// while ignoring quoted older email replies (top-posting, bottom-posting, inline replies between <c>&gt;</c> lines,
/// phone replies, wrapped attribution headers, and Outlook/forward blocks), email signatures, automatic replies,
/// questions/hypotheticals, harmless mail-client reporting/triage actions ("clicked Report", "opened a ticket",
/// "opened Outlook", "ran a virus scan"), and per-clause negations across all seven supported languages.
/// </summary>
public static partial class ReporterInteraction
{
    private const int MatchTimeoutMs = 250;

    public static bool WasReported(string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return false;
        }

        try
        {
            var ownText = ExtractOwnText(message);
            if (string.IsNullOrWhiteSpace(ownText) || AutoReplyPrefix().IsMatch(ownText))
            {
                return false;
            }

            foreach (var rawClause in SplitClauses(ownText))
            {
                var isQuestion = rawClause.EndsWith('?');
                var clause = rawClause.TrimEnd('?').Trim();
                if (clause.Length == 0)
                {
                    continue;
                }

                if (MatchesClause(clause, isQuestion))
                {
                    return true;
                }
            }

            return false;
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static List<string> SplitClauses(string text)
    {
        var clauses = new List<string>();
        var start = 0;
        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            if (ch == '?')
            {
                var segment = text[start..(i + 1)].Trim();
                if (segment.Length > 0)
                {
                    clauses.Add(segment);
                }

                start = i + 1;
            }
            else if (ch is '\n' or '.' or '!' or ';' or ',' or '—' or '–' or ':')
            {
                var segment = text[start..i].Trim();
                if (segment.Length > 0)
                {
                    clauses.Add(segment);
                }

                start = i + 1;
            }
            else if (ch == '-' && i > start && i + 1 < text.Length && text[i - 1] == ' ' && text[i + 1] == ' ')
            {
                var segment = text[start..i].Trim();
                if (segment.Length > 0)
                {
                    clauses.Add(segment);
                }

                start = i + 1;
            }
        }

        if (start < text.Length)
        {
            var tail = text[start..].Trim();
            if (tail.Length > 0)
            {
                clauses.Add(tail);
            }
        }

        return clauses;
    }

    private static bool MatchesClause(string rawClause, bool isQuestion)
    {
        // Strip harmless mail-client/reporting/helpdesk actions and hypothetical/indirect-question sub-clauses first
        // rather than discarding the entire clause, so "I clicked the link and then clicked Report",
        // "My manager asked if I clicked it and I told her I entered my password", and
        // "Can you help because I clicked the link and entered my password?" all preserve their real confessions.
        var clause = StripHarmlessActions(rawClause);
        clause = StripHypotheticalClauses(clause, isQuestion);
        if (string.IsNullOrWhiteSpace(clause))
        {
            return false;
        }

        var deHyp = GermanHypothetical().IsMatch(clause);

        // On questions ("Opened anything?"), disallow bare terse claims ("Clicked X" / "Opened X" without subject)
        // while keeping explicit first-person confessions ("Can you help because I clicked the link?").
        return ((EnglishClickClaim().IsMatch(clause) || (!isQuestion && EnglishTerseClickClaim().IsMatch(clause))) && !EnglishClickNegation().IsMatch(clause))
            || ((EnglishOpenClaim().IsMatch(clause) || (!isQuestion && EnglishTerseOpenClaim().IsMatch(clause))) && !EnglishOpenNegation().IsMatch(clause))
            || (EnglishDownloadClaim().IsMatch(clause) && !EnglishDownloadNegation().IsMatch(clause))
            || (EnglishRunClaim().IsMatch(clause) && !EnglishRunNegation().IsMatch(clause))
            || (EnglishCredClaim().IsMatch(clause) && !EnglishCredNegation().IsMatch(clause))
            || (EnglishSignInClaim().IsMatch(clause) && !EnglishSignInNegation().IsMatch(clause))
            || (EnglishPayClaim().IsMatch(clause) && !EnglishPayNegation().IsMatch(clause))
            || (!deHyp && GermanClickClaim().IsMatch(clause) && !GermanClickNegation().IsMatch(clause))
            || (!deHyp && GermanOpenClaim().IsMatch(clause) && !GermanOpenNegation().IsMatch(clause))
            || (!deHyp && GermanCredClaim().IsMatch(clause) && !GermanCredNegation().IsMatch(clause))
            || (!deHyp && GermanPayClaim().IsMatch(clause) && !GermanPayNegation().IsMatch(clause))
            || (FrenchClickClaim().IsMatch(clause) && !FrenchClickNegation().IsMatch(clause))
            || (FrenchOpenClaim().IsMatch(clause) && !FrenchOpenNegation().IsMatch(clause))
            || (FrenchCredClaim().IsMatch(clause) && !FrenchCredNegation().IsMatch(clause))
            || (FrenchPayClaim().IsMatch(clause) && !FrenchPayNegation().IsMatch(clause))
            || (SpanishClickClaim().IsMatch(clause) && !SpanishClickNegation().IsMatch(clause))
            || (SpanishOpenClaim().IsMatch(clause) && !SpanishOpenNegation().IsMatch(clause))
            || (SpanishCredClaim().IsMatch(clause) && !SpanishCredNegation().IsMatch(clause))
            || (SpanishPayClaim().IsMatch(clause) && !SpanishPayNegation().IsMatch(clause))
            || (ItalianClickClaim().IsMatch(clause) && !ItalianClickNegation().IsMatch(clause))
            || (ItalianOpenClaim().IsMatch(clause) && !ItalianOpenNegation().IsMatch(clause))
            || (ItalianCredClaim().IsMatch(clause) && !ItalianCredNegation().IsMatch(clause))
            || (ItalianPayClaim().IsMatch(clause) && !ItalianPayNegation().IsMatch(clause))
            || (DutchClickClaim().IsMatch(clause) && !DutchClickNegation().IsMatch(clause))
            || (DutchOpenClaim().IsMatch(clause) && !DutchOpenNegation().IsMatch(clause))
            || (DutchCredClaim().IsMatch(clause) && !DutchCredNegation().IsMatch(clause))
            || (DutchPayClaim().IsMatch(clause) && !DutchPayNegation().IsMatch(clause))
            || (PolishClickClaim().IsMatch(clause) && !PolishClickNegation().IsMatch(clause))
            || (PolishOpenClaim().IsMatch(clause) && !PolishOpenNegation().IsMatch(clause))
            || (PolishCredClaim().IsMatch(clause) && !PolishCredNegation().IsMatch(clause))
            || (PolishPayClaim().IsMatch(clause) && !PolishPayNegation().IsMatch(clause));
    }

    private static string StripHypotheticalClauses(string clause, bool isQuestion)
    {
        var s = EnglishHypothetical().Replace(clause, " ");
        s = OtherLanguageHypothetical().Replace(s, " ");
        if (isQuestion)
        {
            s = DirectInteractionQuestion().Replace(s, " ");
        }

        return s.Trim();
    }

    private static string StripHarmlessActions(string clause)
    {
        var s = EnglishHarmlessClick().Replace(clause, " ");
        s = EnglishHarmlessOpen().Replace(s, " ");
        s = EnglishHarmlessRun().Replace(s, " ");
        s = EnglishHarmlessTransfer().Replace(s, " ");
        s = GermanHarmlessClick().Replace(s, " ");
        s = GermanHarmlessOpen().Replace(s, " ");
        s = FrenchHarmlessClick().Replace(s, " ");
        s = FrenchHarmlessOpen().Replace(s, " ");
        s = SpanishHarmlessClick().Replace(s, " ");
        s = SpanishHarmlessOpen().Replace(s, " ");
        s = ItalianHarmlessClick().Replace(s, " ");
        s = ItalianHarmlessOpen().Replace(s, " ");
        s = DutchHarmlessClick().Replace(s, " ");
        s = DutchHarmlessOpen().Replace(s, " ");
        s = PolishHarmlessClick().Replace(s, " ");
        s = PolishHarmlessOpen().Replace(s, " ");
        return s.Trim();
    }

    /// <summary>
    /// Extracts the reporter's own non-quoted text: skips <c>&gt;</c>-prefixed lines without discarding bottom-posted,
    /// inline, or phone replies that appear after a <c>&gt;</c> quote block, stops at email signatures (<c>--</c>),
    /// un-prefixed Outlook/forward dividers, or un-prefixed <c>On ... wrote:</c> attribution blocks (including 2-line
    /// wrapped attributions), and unwraps soft continuation line breaks within a paragraph so wrapped negations stay
    /// attached to their verb while preserving paragraph and quote boundaries.
    /// </summary>
    internal static string ExtractOwnText(string message)
    {
        var normalized = message
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace('\r', '\n')
            .Replace('\u2019', '\'')
            .Replace('\u2018', '\'');

        var lines = normalized.Split('\n');
        var result = new StringBuilder(normalized.Length);
        var currentParagraph = new StringBuilder();

        void FlushParagraph()
        {
            if (currentParagraph.Length == 0)
            {
                return;
            }

            if (result.Length > 0)
            {
                result.Append('\n');
            }

            result.Append(currentParagraph);
            currentParagraph.Clear();
        }

        for (var i = 0; i < lines.Length; i++)
        {
            var trimmed = lines[i].Trim();
            if (trimmed.Length == 0)
            {
                FlushParagraph();
                continue;
            }

            if (trimmed[0] == '>')
            {
                FlushParagraph();
                continue;
            }

            if (trimmed == "--" || IsHardQuoteDivider(trimmed) || IsHeaderBlockStart(lines, i))
            {
                break;
            }

            if (ReplyAttributionLine().IsMatch(trimmed))
            {
                FlushParagraph();
                if (NextNonEmptyLineStartsWithQuote(lines, i + 1))
                {
                    continue;
                }

                break;
            }

            // Gmail and Apple Mail plain-text replies often wrap long "On ... <email> wrote:" lines onto two lines.
            if (i + 1 < lines.Length && AttributionStartPrefix().IsMatch(trimmed))
            {
                var nextTrimmed = lines[i + 1].Trim();
                if (nextTrimmed.Length > 0 && nextTrimmed[0] != '>' && nextTrimmed[^1] == ':' &&
                    ReplyAttributionLine().IsMatch($"{trimmed} {nextTrimmed}"))
                {
                    FlushParagraph();
                    i++;
                    if (NextNonEmptyLineStartsWithQuote(lines, i + 1))
                    {
                        continue;
                    }

                    break;
                }
            }

            if (currentParagraph.Length > 0)
            {
                var prevLast = currentParagraph[^1];
                if (prevLast is '.' or '!' or '?' or ':' or ';')
                {
                    FlushParagraph();
                }
                else
                {
                    currentParagraph.Append(' ');
                }
            }

            currentParagraph.Append(trimmed);
        }

        FlushParagraph();
        return result.ToString();
    }

    private static bool IsHardQuoteDivider(string trimmed) =>
        trimmed.StartsWith("-----", StringComparison.Ordinal)
        || trimmed.StartsWith("_____", StringComparison.Ordinal)
        || ForwardedHeaderLine().IsMatch(trimmed);

    private static bool IsHeaderBlockStart(string[] lines, int index)
    {
        if (!FromHeaderLine().IsMatch(lines[index].Trim()))
        {
            return false;
        }

        var checkedNonEmpty = 0;
        for (var j = index + 1; j < lines.Length && checkedNonEmpty < 4; j++)
        {
            var next = lines[j].Trim();
            if (next.Length == 0)
            {
                continue;
            }

            checkedNonEmpty++;
            if (CompanionHeaderLine().IsMatch(next))
            {
                return true;
            }
        }

        return false;
    }

    private static bool NextNonEmptyLineStartsWithQuote(string[] lines, int startIndex)
    {
        for (var j = startIndex; j < lines.Length; j++)
        {
            var next = lines[j].Trim();
            if (next.Length == 0)
            {
                continue;
            }

            return next[0] == '>';
        }

        return false;
    }

    // Automatic out-of-office replies across supported languages
    [GeneratedRegex(@"^(?:automatic\s+reply|auto-?reply|out\s+of\s+(?:the\s+)?office|automatische\s+antwort|abwesenheitsnotiz|r[eé]ponse\s+automatique|absence\s+du\s+bureau|respuesta\s+autom[aá]tica|fuera\s+de\s+la\s+oficina|risposta\s+automatica|fuori\s+ufficio|automatisch\s+antwoord|afwezigheidsmelding|odpowied[źz]\s+automatyczna|poza\s+biurem)\s*:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex AutoReplyPrefix();

    // Quote headers across supported languages
    [GeneratedRegex(@"^(?:begin forwarded message|anfang der weitergeleiteten nachricht|d[eé]but du message r[eé]exp[eé]di[eé]|inicio del mensaje reenviado|inizio messaggio inoltrato|begin doorgestuurd bericht|pocz[aą]tek przekazywanej wiadomo[sś]ci)\s*:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ForwardedHeaderLine();

    [GeneratedRegex(@"^(?:from|von|de|da|van|od)\s*:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex FromHeaderLine();

    [GeneratedRegex(@"^(?:sent|date|to|cc|subject|gesendet|datum|an|betreff|envoy[eé]|[àa]|objet|enviado|para|asunto|inviato|oggetto|verzonden|aan|onderwerp|wys[łl]ano|do|temat)\s*:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex CompanionHeaderLine();

    [GeneratedRegex(@"^(?:on|am|le|el|il|op|dnia|w\s+dniu)\s+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex AttributionStartPrefix();

    [GeneratedRegex(@"^(?:on\s.{1,180}wrote|am\s.{1,80}\bschrieb\b.{0,120}|le\s.{1,180}a\s+[eé]crit|el\s.{1,180}escribi[oó]|il\s.{1,180}ha\s+scritto|op\s.{1,80}\bschreef\b.{0,120}|(?:dnia|w\s+dniu)\s.{1,180}napisa[łl](?:a|\(a\))?)\s*:$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ReplyAttributionLine();

    // Direct yes/no questions asking whether interaction occurred ("Has anyone clicked this?", "Have you opened it?",
    // "Hat jemand geklickt?", "Quelqu'un a-t-il cliqué?", "Czy ktoś kliknął?") — stripped only on clauses ending with '?'.
    [GeneratedRegex(@"\b(?:(?:has|have|did)\s+(?:anyone|anybody|someone|somebody|you|they|she|he)\s+(?:clicked|opened|downloaded|ran|entered|signed|logged|paid|wired|transferred)|(?:hat|haben)\s+(?:jemand|irgendjemand|sie|ihr)\b(?:(?!\bund\b)[^.,;!?\n]){0,35}\b(?:(?:an)?geklickt|ge[öo]ffnet|eingegeben|bezahlt|[üu]berwiesen)|(?:quelqu'un|alguien|qualcuno|iemand|kto[śs])\b(?:(?!\b(?:et|y|e|en|i)\b)[^.,;!?\n]){0,35}\b(?:cliqu[eé]|ouvert|clic|abr[ií]|abierto|cliccato|aperto|(?:aan)?geklikt|geopend|klikn[aą][łl]|otworzy[łl]))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex DirectInteractionQuestion();

    // Non-English indirect question / hypothetical sub-clauses (scoped so an independent factual confession before or
    // after the indirect question — e.g. "Ho inserito la password e il capo ha chiesto se qualcuno ha cliccato" — survives).
    [GeneratedRegex(@"\b(?:demand[eé]\s+si|pregunt[oó]\s+si|chiesto\s+se|vroeg\s+of|pyta[łl]a?\s+czy|si\s+quelqu'un|si\s+alguien|se\s+qualcuno|als\s+iemand|je[śs]li\s+kto[śs])\b(?:(?!\b(?:et|y|e|en|i)\s+(?:j'ai|je|he|ho|ik|ja)\b)[^.,;!?\n]){0,60}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex OtherLanguageHypothetical();

    // --- English ---
    // Matches hypothetical/indirect-question sub-clauses while stopping before a coordinating new factual claim
    // ("and I told her I entered my password", "but I clicked it") so real confessions stay intact.
    [GeneratedRegex(@"(?:\b(?:asked|asking|wonder\w*|check|checking|see|seeing)\s+(?:me\s+|us\s+)?(?:if|whether)\b(?:(?!\s+\b(?:and|but|so)\s+(?:i|i've|we|we've)\b)[^.,;!?\n]){0,80}|\b(?:what\s+if|what\s+happens\s+if)\b(?:(?!\s+\b(?:and|but|so)\s+(?:i|i've|we|we've)\b)[^.,;!?\n]){0,80}|\b(?:if|whether)\s+(?:i|we|you|someone|anyone|she|he|they)\s+(?:had\s+|have\s+)?(?:clicked|opened|downloaded|ran|entered|signed|logged|paid|wired|transferred)\b(?:(?!\s+\b(?:and|but|so)\s+(?:i|i've|we|we've)\b)[^.,;!?\n]){0,60})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishHypothetical();

    [GeneratedRegex(@"(?:^|\b)(?:(?:i|i've|we|we've|have|already|just|accidentally|mistakenly|unfortunately|colleague|someone|she|he|they)\s+clicked\b|(?:i|we|she|he|they|colleague|someone)\s+did\s+click\b|clicked\s+(?:on|the|it|this|that|a|here|link|through)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishClickClaim();

    [GeneratedRegex(@"^clicked\s+\S+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishTerseClickClaim();

    [GeneratedRegex(@"\b(?:did not|didn't|have not|haven't|never|not|don't|do not|without|no one|nobody|nor)\b(?:[^.,;!?\n]{0,35}\b(?:or|nor)\b)?(?:\s+(?:yet|even|actually|really|once|ever)){0,2}\s+(?:click|clicked|clicking)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishClickNegation();

    // Exclude link/attachment/file nouns immediately following the word (e.g. "I clicked the Block link in the email").
    [GeneratedRegex(@"\bclicked\s+(?:on\s+)?(?:the\s+)?[""']?(?:report(?:\s+(?:phishing|message|junk|spam))?(?:\s+button)?|phishing\s+button|forward|delete|trash|junk|spam|block)[""']?(?!\s+(?:link|url|here|attachment|file|pdf|doc|document)\b)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishHarmlessClick();

    [GeneratedRegex(@"(?:^|\b)(?:(?:i|i've|we|we've|have|already|just|accidentally|mistakenly|colleague|someone|she|he|they)\s+opened\b|opened\s+(?:the|it|this|that|an?)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishOpenClaim();

    [GeneratedRegex(@"^opened\s+\S+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishTerseOpenClaim();

    [GeneratedRegex(@"\b(?:did not|didn't|have not|haven't|never|not|don't|do not|without|no one|nobody|nor)\b(?:[^.,;!?\n]{0,35}\b(?:or|nor)\b)?(?:\s+(?:yet|even|actually|really|once|ever)){0,2}\s+(?:open|opened|opening)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishOpenNegation();

    // Exclude attachment/file/link compounds such as "I opened the email attachment" or "opened the message link".
    [GeneratedRegex(@"\bopened\s+(?:an?\s+|the\s+|this\s+|that\s+|my\s+)?(?:(?:support|it|service\s+desk|helpdesk)\s+)?(?:ticket|case|incident|request|outlook|gmail|teams|(?:e-?mail|mail|message|inbox|preview)(?!\s+(?:attachment|file|link|url|pdf|doc|document|invoice|zip|macro|script|exe|html)\b))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishHarmlessOpen();

    [GeneratedRegex(@"(?:^|\b)(?:(?:i|i've|we|we've|have|already|just|accidentally|mistakenly|colleague|someone|she|he|they)\s+downloaded\b|downloaded\s+(?:the|it|this|that|an?)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishDownloadClaim();

    [GeneratedRegex(@"\b(?:did not|didn't|have not|haven't|never|not|don't|do not|without|no one|nobody|nor)\b(?:[^.,;!?\n]{0,35}\b(?:or|nor)\b)?(?:\s+(?:yet|even|actually|really|once|ever)){0,2}\s+(?:download|downloaded|downloading)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishDownloadNegation();

    [GeneratedRegex(@"(?:^|\b)(?:(?:i|i've|we|we've|have|already|just|accidentally|mistakenly|colleague|someone|she|he|they)\s+ran\b|ran\s+(?:the|it|this|that|an?)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishRunClaim();

    [GeneratedRegex(@"\b(?:did not|didn't|have not|haven't|never|not|don't|do not|without|no one|nobody|nor)\b(?:[^.,;!?\n]{0,35}\b(?:or|nor)\b)?(?:\s+(?:yet|even|actually|really|once|ever)){0,2}\s+(?:run|ran|running)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishRunNegation();

    [GeneratedRegex(@"\bran\s+(?:(?:an?\s+|the\s+)?(?:virus|malware|antivirus|defender|security|quick|full)\s+scan\b|(?:it|this|that)\s+by\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishHarmlessRun();

    [GeneratedRegex(@"\b(?:(?:entered|typed|submitted|shared)\s+(?:my|the|his|her|their|our)\s+(?:password|credentials|login|details|mfa|code)\b|(?:entered|typed|submitted)\s+my\b|gave\s+(?:them\s+)?(?:my|the|his|her|their|our)\b|put\s+in\s+(?:my|the|his|her|their|our)\s+(?:password|credentials|login|code)\b|(?:i|i've|we|we've|have|already|just|accidentally|colleague|someone|she|he|they)\s+(?:entered|typed|put\s+in|gave|submitted|sent|shared)\b[^.,;!?\n]{0,30}\b(?:password|credentials)\b|\b(?:my|the|his|her|their|our)\s+(?:password|credentials)\b[^.,;!?\n]{0,30}\b(?:entered|typed|submitted|sent|shared|given)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishCredClaim();

    [GeneratedRegex(@"\b(?:did not|didn't|have not|haven't|never|not|don't|do not|without|no one|nobody|nor)\b(?:[^.,;!?\n]{0,35}\b(?:or|nor)\b)?(?:\s+(?:yet|even|actually|really|once|ever)){0,2}\s+(?:enter|entered|entering|type|typed|typing|put|give|gave|given|submit|submitted|send|sent|sending|share|shared|sharing)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishCredNegation();

    [GeneratedRegex(@"\b(?:(?:i|i've|we|we've|have|already|just|accidentally|colleague|someone|she|he|they|and)\s+(?:signed|logged)\s+in(?:to)?\b|(?:signed|logged)\s+into\b|(?:signed|logged)\s+in\s+to\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishSignInClaim();

    [GeneratedRegex(@"\b(?:did not|didn't|have not|haven't|never|not|don't|do not|without|no one|nobody|nor)\b(?:[^.,;!?\n]{0,35}\b(?:or|nor)\b)?(?:\s+(?:yet|even|actually|really|once|ever)){0,2}\s+(?:sign|signed|log|logged)\s+in(?:to)?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishSignInNegation();

    [GeneratedRegex(@"\b(?:(?:i|i've|we|we've|already|just|accidentally|colleague|finance|she|he|they)\s+(?:paid|wired|transferred)\b|sent\s+the\s+(?:payment|money|funds)\b|paid\s+the\s+invoice\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishPayClaim();

    [GeneratedRegex(@"\b(?:did not|didn't|have not|haven't|never|not|don't|do not|without|no one|nobody|nor)\b(?:[^.,;!?\n]{0,35}\b(?:or|nor)\b)?(?:\s+(?:yet|even|actually|really|once|ever)){0,2}\s+(?:pay|paid|wire|wired|transfer|transferred|send|sent)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishPayNegation();

    [GeneratedRegex(@"\btransferred\s+(?:the\s+|a\s+|this\s+|that\s+)?(?:call|caller|ticket|case|e-?mail|message|request)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex EnglishHarmlessTransfer();

    // --- German ---
    [GeneratedRegex(@"(?:\bwas\s+w[äa]re\b|\b(?:wenn|falls|ob)\s+(?:ich|wir|sie|man|jemand)\b[^.,;!?\n]{0,35}\b(?:(?:an)?geklickt|ge[öo]ffnet|heruntergeladen|ausgef[üu]hrt|eingegeben|bezahlt|[üu]berwiesen)\b|\b(?:(?:an)?geklickt|ge[öo]ffnet|eingegeben|bezahlt|[üu]berwiesen)\s+h[äa]tte\w*\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex GermanHypothetical();

    [GeneratedRegex(@"\b(?:an)?geklickt\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex GermanClickClaim();

    [GeneratedRegex(@"(?:\b(?:nicht|nichts|nie|niemals|niemand|kein\w*|ohne)\b(?:(?!\bund\b)[^.,;!?\n]){0,35}\b(?:an)?geklickt\b|\b(?:an)?geklickt\b(?:(?!\bund\b)[^.,;!?\n]){0,15}\bnicht\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex GermanClickNegation();

    [GeneratedRegex(@"\b(?:auf\s+)?(?:den\s+|die\s+|das\s+)?[""']?(?:(?:phishing|spam|junk)\s+)?(?:melden|weiterleiten|l[öo]schen)(?:-?button)?[""']?\s+(?:an)?geklickt\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex GermanHarmlessClick();

    [GeneratedRegex(@"(?:\b(?:anhang|datei|pdf|dokument|link|es|das)\b[^.,;!?\n]{0,25}\b(?:ge[öo]ffnet|heruntergeladen|ausgef[üu]hrt)\b|\b(?:ich\s+habe|wir\s+haben|versehentlich|bereits|schon|kolleg\w*)\b[^.,;!?\n]{0,35}\b(?:ge[öo]ffnet|heruntergeladen|ausgef[üu]hrt)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex GermanOpenClaim();

    [GeneratedRegex(@"(?:\b(?:nicht|nichts|nie|niemals|niemand|kein\w*|ohne)\b(?:(?:(?!\bund\b)[^.,;!?\n]){0,35}|\s+(?:(?:an)?geklickt|ge[öo]ffnet|heruntergeladen)\s+und\s+(?:(?!\b(?:ich|wir|habe|haben)\b)[^.,;!?\n]){0,20})\b(?:ge[öo]ffnet|heruntergeladen|ausgef[üu]hrt)\b|\b(?:ge[öo]ffnet|heruntergeladen|ausgef[üu]hrt)\b(?:(?!\bund\b)[^.,;!?\n]){0,15}\bnicht\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex GermanOpenNegation();

    [GeneratedRegex(@"\b(?:ticket|fall|e-?mail|nachricht|outlook)\b(?:(?!\b(?:und|anhang|datei|link)\b)[^.,;!?\n]){0,25}\bge[öo]ffnet\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex GermanHarmlessOpen();

    [GeneratedRegex(@"(?:\b(?:passwort|kennwort|zugangsdaten|anmeldedaten)\b[^.,;!?\n]{0,30}\b(?:eingegeben|eingetippt|gesendet|[üu]bermittelt|geteilt)\b|\b(?:eingegeben|eingetippt)\b[^.,;!?\n]{0,30}\b(?:passwort|kennwort|zugangsdaten)\b|\b(?:habe\s+mich|mich)\b[^.,;!?\n]{0,25}\b(?:angemeldet|eingeloggt)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex GermanCredClaim();

    [GeneratedRegex(@"(?:\b(?:nicht|nichts|nie|niemals|niemand|kein\w*|ohne)\b(?:(?:(?!\bund\b)[^.,;!?\n]){0,35}|\s+(?:(?:an)?geklickt|ge[öo]ffnet)\s+und\s+(?:(?!\b(?:ich|wir|habe|haben)\b)[^.,;!?\n]){0,25})\b(?:eingegeben|eingetippt|angemeldet|eingeloggt|gesendet|[üu]bermittelt|geteilt)\b|\b(?:eingegeben|angemeldet|eingeloggt|[üu]bermittelt|geteilt)\b(?:(?!\bund\b)[^.,;!?\n]){0,15}\bnicht\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex GermanCredNegation();

    [GeneratedRegex(@"\b(?:ich\s+habe|wir\s+haben|bereits|schon|versehentlich|rechnung|betrag|geld)\b[^.,;!?\n]{0,30}\b(?:[üu]berwiesen|bezahlt)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex GermanPayClaim();

    [GeneratedRegex(@"\b(?:nicht|nichts|nie|niemals|niemand|kein\w*|ohne)\b(?:(?!\bund\b)[^.,;!?\n]){0,35}\b(?:[üu]berwiesen|bezahlt)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex GermanPayNegation();

    // --- French ---
    [GeneratedRegex(@"(?:\bcliqu[é]\b|\b(?:ai|avons|a)\s+cliqu[eé]\b|\bcliqu[eé]\s+(?:sur|le|la|l'|un)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex FrenchClickClaim();

    [GeneratedRegex(@"\b(?:pas|jamais|rien|sans|aucun\w*|personne)\b(?:(?!\bet\b)[^.,;!?\n]){0,35}\bcliqu[eé]r?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex FrenchClickNegation();

    [GeneratedRegex(@"\bcliqu[eé]\s+sur\s+(?:le\s+bouton\s+)?(?:signaler|transf[eé]rer|supprimer|ind[eé]sirable|courrier\s+ind[eé]sirable)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex FrenchHarmlessClick();

    [GeneratedRegex(@"\b(?:j'ai|nous\s+avons|d[eé]j[àa]|accidentellement|coll[eè]gue|pi[eè]ce\s+jointe|fichier|lien|document)\b[^.,;!?\n]{0,35}\b(?:ouvert|t[eé]l[eé]charg[eé]|ex[eé]cut[eé])\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex FrenchOpenClaim();

    [GeneratedRegex(@"\b(?:pas|jamais|rien|sans|aucun\w*|personne)\b(?:(?:(?!\bet\b)[^.,;!?\n]){0,35}|\s+(?:cliqu[eé]|ouvert|t[eé]l[eé]charg[eé])(?:(?!\bet\b)[^.,;!?\n]){0,20}\bet\s+(?:(?!\b(?:j'ai|je|nous|ai|avons)\b)[^.,;!?\n]){0,20})\b(?:ouvert|t[eé]l[eé]charg[eé]|ex[eé]cut[eé]|ouvrir|t[eé]l[eé]charger|ex[eé]cuter)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex FrenchOpenNegation();

    [GeneratedRegex(@"\bouvert\s+(?:un\s+|le\s+|ce\s+|cet\s+)?(?:ticket|dossier|incident|e-?mail|mail|message|courriel|outlook)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex FrenchHarmlessOpen();

    [GeneratedRegex(@"(?:\b(?:mot\s+de\s+passe|identifiants?)\b[^.,;!?\n]{0,30}\b(?:saisi|entr[eé]|tap[eé]|envoy[eé]|donn[eé])\b|\b(?:saisi|entr[eé]|tap[eé]|envoy[eé]|donn[eé])\b[^.,;!?\n]{0,30}\b(?:mot\s+de\s+passe|identifiants?)\b|\b(?:me\s+suis|suis)\s+connect[eé]e?\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex FrenchCredClaim();

    [GeneratedRegex(@"\b(?:pas|jamais|rien|sans|aucun\w*|personne)\b(?:(?:(?!\bet\b)[^.,;!?\n]){0,35}|\s+(?:cliqu[eé]|ouvert)(?:(?!\bet\b)[^.,;!?\n]){0,20}\bet\s+(?:(?!\b(?:j'ai|je|nous|ai|avons)\b)[^.,;!?\n]){0,20})\b(?:saisi|entr[eé]|tap[eé]|envoy[eé]|donn[eé]|connect[eé]e?)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex FrenchCredNegation();

    [GeneratedRegex(@"\b(?:j'ai|nous\s+avons|d[eé]j[àa]|accidentellement)\b[^.,;!?\n]{0,25}\b(?:pay[eé]|vir[eé]|transf[eé]r[eé])\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex FrenchPayClaim();

    [GeneratedRegex(@"\b(?:pas|jamais|rien|sans|aucun\w*|personne)\b(?:(?!\bet\b)[^.,;!?\n]){0,35}\b(?:pay[eé]|vir[eé]|transf[eé]r[eé])\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex FrenchPayNegation();

    // --- Spanish ---
    [GeneratedRegex(@"\b(?:hice\s+clic|he\s+hecho\s+clic|di\s+clic|hizo\s+clic|pinch[eé]|he\s+pinchado|pulsé|puls[eé]\s+(?:en|el|la|un|sobre)|he\s+pulsado|clique[eé])\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex SpanishClickClaim();

    [GeneratedRegex(@"\b(?:no|ni|nunca|jam[aá]s|sin|nadie)\b(?:(?!\by\b)[^.,;!?\n]){0,35}\b(?:hice\s+clic|hecho\s+clic|di\s+clic|pinch[eé]|pinchado|puls[eé]|pulsado|clique[eé]|hacer\s+clic|clic)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex SpanishClickNegation();

    [GeneratedRegex(@"\b(?:clic|pinch[eé]|pinchado|puls[eé]|pulsado)\s+en\s+(?:el\s+bot[oó]n\s+(?:de\s+)?)?[""']?(?:informar|reportar|denunciar|reenviar|eliminar|correo\s+no\s+deseado)[""']?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex SpanishHarmlessClick();

    [GeneratedRegex(@"\b(?:abr[ií]|he\s+abierto|abri[oó]|descargu[eé]|he\s+descargado|descarg[oó]|ejecut[eé]|he\s+ejecutado)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex SpanishOpenClaim();

    [GeneratedRegex(@"\b(?:no|ni|nunca|jam[aá]s|sin|nadie)\b(?:(?!\by\b)[^.,;!?\n]){0,35}\b(?:abr[ií]|abierto|abrir|descargu[eé]|descargado|descargar|ejecut[eé]|ejecutado)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex SpanishOpenNegation();

    [GeneratedRegex(@"\b(?:abr[ií]|abierto)\s+(?:un\s+|el\s+|este\s+)?(?:ticket|caso|incidente|correo|mensaje|e-?mail|outlook)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex SpanishHarmlessOpen();

    [GeneratedRegex(@"(?:\b(?:contrase[ñn]a|clave|credenciales)\b[^.,;!?\n]{0,30}\b(?:ingres[eé]|ingresado|introduje|introducido|escrib[ií]|puse|envi[eé])\b|\b(?:ingres[eé]|ingresado|introduje|introducido|escrib[ií]|puse|envi[eé])\b[^.,;!?\n]{0,30}\b(?:contrase[ñn]a|clave|credenciales)\b|\b(?:inici[eé]|he\s+iniciado|inici[oó])\s+sesi[oó]n\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex SpanishCredClaim();

    [GeneratedRegex(@"\b(?:no|ni|nunca|jam[aá]s|sin|nadie)\b(?:(?!\by\b)[^.,;!?\n]){0,35}\b(?:ingres[eé]|ingresado|introduje|introducido|escrib[ií]|puse|envi[eé]|inici[eé]|iniciado)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex SpanishCredNegation();

    [GeneratedRegex(@"\b(?:pagu[eé]|he\s+pagado|transfer[ií]|he\s+transferido)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex SpanishPayClaim();

    [GeneratedRegex(@"\b(?:no|ni|nunca|jam[aá]s|sin|nadie)\b(?:(?!\by\b)[^.,;!?\n]){0,35}\b(?:pagu[eé]|pagado|transfer[ií]|transferido)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex SpanishPayNegation();

    // --- Italian ---
    [GeneratedRegex(@"\b(?:ho\s+cliccato|abbiamo\s+cliccato|ha\s+cliccato|cliccato\s+(?:sul|su|il|lo|la))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ItalianClickClaim();

    [GeneratedRegex(@"\b(?:non|mai|senza|nessuno)\b(?:(?!\be\b)[^.,;!?\n]){0,35}\b(?:cliccato|cliccare)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ItalianClickNegation();

    [GeneratedRegex(@"\bcliccato\s+su(?:l\s+pulsante)?\s+(?:segnala|inoltra|elimina|posta\s+indesiderata)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ItalianHarmlessClick();

    [GeneratedRegex(@"\b(?:ho|abbiamo|ha)\s+(?:aperto|scaricato|eseguito)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ItalianOpenClaim();

    [GeneratedRegex(@"\b(?:non|mai|senza|nessuno)\b(?:(?:(?!\be\b)[^.,;!?\n]){0,35}|\s+(?:ho\s+)?(?:cliccato|aperto)(?:(?!\be\b)[^.,;!?\n]){0,20}\be\s+(?:(?!\b(?:ho|abbiamo|ha)\b)[^.,;!?\n]){0,20})\b(?:aperto|scaricato|eseguito|aprire|scaricare)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ItalianOpenNegation();

    [GeneratedRegex(@"\baperto\s+(?:un\s+|il\s+|questo\s+|questa\s+)?(?:ticket|caso|segnalazione|e-?mail|mail|messaggio|outlook)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ItalianHarmlessOpen();

    [GeneratedRegex(@"(?:\b(?:password|credenziali)\b[^.,;!?\n]{0,30}\b(?:inserito|immesso|digitato|inviato|dato)\b|\b(?:inserito|immesso|digitato|inviato|dato)\b[^.,;!?\n]{0,30}\b(?:password|credenziali)\b|\b(?:ho|abbiamo|ha)\s+(?:effettuato|fatto)\s+l'accesso\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ItalianCredClaim();

    [GeneratedRegex(@"\b(?:non|mai|senza|nessuno)\b(?:(?:(?!\be\b)[^.,;!?\n]){0,35}|\s+(?:ho\s+)?(?:cliccato|aperto)(?:(?!\be\b)[^.,;!?\n]){0,20}\be\s+(?:(?!\b(?:ho|abbiamo|ha)\b)[^.,;!?\n]){0,20})\b(?:inserito|immesso|digitato|inviato|dato|effettuato|fatto)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ItalianCredNegation();

    [GeneratedRegex(@"\b(?:ho|abbiamo|ha)\s+(?:pagato|trasferito|fatto\s+il\s+bonifico)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ItalianPayClaim();

    [GeneratedRegex(@"\b(?:non|mai|senza|nessuno)\b(?:(?!\be\b)[^.,;!?\n]){0,35}\b(?:pagato|trasferito|bonifico)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex ItalianPayNegation();

    // --- Dutch ---
    [GeneratedRegex(@"\b(?:aan)?geklikt\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex DutchClickClaim();

    [GeneratedRegex(@"(?:\b(?:niet|nooit|zonder|geen|niemand)\b(?:(?!\ben\b)[^.,;!?\n]){0,35}\b(?:aan)?geklikt\b|\b(?:aan)?geklikt\b(?:(?!\ben\b)[^.,;!?\n]){0,15}\bniet\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex DutchClickNegation();

    [GeneratedRegex(@"\b(?:op\s+)?(?:(?:phishing|spam|ongewenst\w*)\s+)?(?:rapporteren|melden|doorsturen|verwijderen)\s+(?:aan)?geklikt\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex DutchHarmlessClick();

    [GeneratedRegex(@"(?:\b(?:ik\s+heb|we\s+hebben|per\s+ongeluk|al|collega)\b[^.,;!?\n]{0,35}\b(?:geopend|gedownload|uitgevoerd)\b|\b(?:bijlage|bestand|link|pdf|document)\b[^.,;!?\n]{0,20}\b(?:geopend|gedownload|uitgevoerd)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex DutchOpenClaim();

    [GeneratedRegex(@"(?:\b(?:niet|nooit|zonder|geen|niemand)\b(?:(?:(?!\ben\b)[^.,;!?\n]){0,35}|\s+(?:(?:aan)?geklikt|geopend)(?:(?!\ben\b)[^.,;!?\n]){0,20}\ben\s+(?:(?!\b(?:ik|we|heb|hebben)\b)[^.,;!?\n]){0,20})\b(?:geopend|gedownload|uitgevoerd)\b|\b(?:geopend|gedownload|uitgevoerd)\b(?:(?!\ben\b)[^.,;!?\n]){0,15}\bniet\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex DutchOpenNegation();

    [GeneratedRegex(@"\b(?:ticket|melding|e-?mail|mail|bericht|outlook)\b(?:(?!\b(?:en|bijlage|bestand|link)\b)[^.,;!?\n]){0,25}\bgeopend\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex DutchHarmlessOpen();

    [GeneratedRegex(@"(?:\b(?:wachtwoord|inloggegevens)\b[^.,;!?\n]{0,30}\b(?:ingevoerd|ingevuld|ingetypt|gestuurd)\b|\b(?:ingevoerd|ingevuld|ingetypt|gestuurd)\b[^.,;!?\n]{0,30}\b(?:wachtwoord|inloggegevens)\b|\bingelogd\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex DutchCredClaim();

    [GeneratedRegex(@"(?:\b(?:niet|nooit|zonder|geen|niemand)\b(?:(?:(?!\ben\b)[^.,;!?\n]){0,35}|\s+(?:(?:aan)?geklikt|geopend)(?:(?!\ben\b)[^.,;!?\n]){0,20}\ben\s+(?:(?!\b(?:ik|we|heb|hebben)\b)[^.,;!?\n]){0,20})\b(?:ingevoerd|ingevuld|ingetypt|ingelogd|gestuurd)\b|\b(?:ingevoerd|ingevuld|ingelogd)\b(?:(?!\ben\b)[^.,;!?\n]){0,15}\bniet\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex DutchCredNegation();

    [GeneratedRegex(@"\b(?:ik\s+heb|we\s+hebben|al|per\s+ongeluk|factuur|geld)\b[^.,;!?\n]{0,30}\b(?:betaald|overgemaakt)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex DutchPayClaim();

    [GeneratedRegex(@"\b(?:niet|nooit|zonder|geen|niemand)\b(?:(?!\ben\b)[^.,;!?\n]){0,35}\b(?:betaald|overgemaakt)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex DutchPayNegation();

    // --- Polish ---
    [GeneratedRegex(@"\b(?:klikn[aą][łl]em|klikn[eę][łl]am|klikn[eę][łl]a|klikn[aą][łl])\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex PolishClickClaim();

    [GeneratedRegex(@"\b(?:nie|nigdy|bez|nikt)\b(?:(?!\bi\b)[^.,;!?\n]){0,35}\b(?:klikn[aą][łl]em|klikn[eę][łl]am|klikn[eę][łl]a|klikn[aą][łl]|klika[ćc]|klikn[aą][ćc])\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex PolishClickNegation();

    [GeneratedRegex(@"\b(?:klikn[aą][łl]em|klikn[eę][łl]am|klikn[eę][łl]a|klikn[aą][łl])\s+(?:(?:w|na)\s+)?(?:przycisk\s+)?[""']?(?:zg[łl]o[śs]|przeka[żz]|usu[ńn]|spam)[""']?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex PolishHarmlessClick();

    [GeneratedRegex(@"\b(?:otworzy[łl]em|otworzy[łl]am|otworzy[łl]a?|pobra[łl]em|pobra[łl]am|uruchomi[łl]em|uruchomi[łl]am)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex PolishOpenClaim();

    [GeneratedRegex(@"\b(?:nie|nigdy|bez|nikt)\b(?:(?!\bi\b)[^.,;!?\n]){0,35}\b(?:otworzy[łl]em|otworzy[łl]am|otworzy[łl]a?|pobra[łl]em|pobra[łl]am|uruchomi[łl]em|uruchomi[łl]am)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex PolishOpenNegation();

    [GeneratedRegex(@"\b(?:otworzy[łl]em|otworzy[łl]am|otworzy[łl]a?)\s+(?:zg[łl]oszenie|ticket|wiadomo[śs][ćc]|e-?mail|mail|outlook)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex PolishHarmlessOpen();

    [GeneratedRegex(@"(?:\b(?:has[łl]o|dane\s+logowania)\b[^.,;!?\n]{0,30}\b(?:wpisa[łl]em|wpisa[łl]am|poda[łl]em|poda[łl]am|wys[łl]a[łl]em|wys[łl]a[łl]am)\b|\b(?:wpisa[łl]em|wpisa[łl]am|poda[łl]em|poda[łl]am|wys[łl]a[łl]em|wys[łl]a[łl]am)\b[^.,;!?\n]{0,30}\b(?:has[łl]o|dane\s+logowania)\b|\b(?:zalogowa[łl]em|zalogowa[łl]am|zalogowa[łl]a?)\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex PolishCredClaim();

    [GeneratedRegex(@"\b(?:nie|nigdy|bez|nikt)\b(?:(?!\bi\b)[^.,;!?\n]){0,35}\b(?:wpisa[łl]em|wpisa[łl]am|poda[łl]em|poda[łl]am|wys[łl]a[łl]em|wys[łl]a[łl]am|zalogowa[łl]em|zalogowa[łl]am|zalogowa[łl]a?)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex PolishCredNegation();

    [GeneratedRegex(@"\b(?:zap[łl]aci[łl]em|zap[łl]aci[łl]am|przela[łl]em|przela[łl]am)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex PolishPayClaim();

    [GeneratedRegex(@"\b(?:nie|nigdy|bez|nikt)\b(?:(?!\bi\b)[^.,;!?\n]){0,35}\b(?:zap[łl]aci[łl]em|zap[łl]aci[łl]am|przela[łl]em|przela[łl]am)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeoutMs)]
    private static partial Regex PolishPayNegation();
}
