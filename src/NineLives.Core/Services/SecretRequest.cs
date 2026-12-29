using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Finds a sentence that wants to have the reader's own password, or a code that only they get. Help texts, warnings and emails
/// that bring a password have the same words, so it goes by what is sent, who sends it and to whom.
/// </summary>
internal static partial class SecretRequest
{
    private const int MaxSecrets = 300;

    /// <param name="text">As a person reads it, with whole sentences on one line.</param>
    public static bool IsIn(string text)
    {
        var left = MaxSecrets;
        foreach (var secret in Secret().EnumerateMatches(text))
        {
            const int most = 300;
            if (--left < 0)
            {
                break;
            }

            var start = Math.Max(0, secret.Index - most);
            start += text.AsSpan(start, secret.Index - start).LastIndexOfAny(".!?\n") + 1;
            var end = Math.Min(text.Length, secret.Index + secret.Length + 120);
            if (IsWanted(text[start..secret.Index], text.Substring(secret.Index, secret.Length), text[(secret.Index + secret.Length)..end]))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsWanted(string before, string secret, string behind)
    {
        // Mostly the verb next to it. In "reply to this and confirm your password", it is the first one.
        const int most = 4;
        return (!IsOwnCode().IsMatch(secret) || !Booking().IsMatch(behind)) && Verb().Matches(before).Reverse().Take(most).Any(verb => IsWanted(verb, before, secret, behind));
    }

    private static bool IsWanted(Match verb, string before, string secret, string behind)
    {
        var (subject, between) = (before[..verb.Index], before[(verb.Index + verb.Length)..]);
        var isOwnCode = IsOwnCode().IsMatch(secret);
        if (!(isOwnCode || IsOfReader().IsMatch(between)) || AboutSomethingElse().IsMatch(between) || SenderDoesIt().IsMatch(subject) || IsWarning(subject, behind))
        {
            return false;
        }

        return verb.Groups["answer"].Success ? With().IsMatch(between)
            : verb.Groups["other"].Success || ToSender().IsMatch(between) || (!isOwnCode && Recipient().IsMatch(behind));
    }

    /// <summary>
    /// "We will never ask you to", "you do not need to", "whoever asks you to". In "if you do not reply with", the request stays one,
    /// and what was not done in another part of the sentence does not matter.
    /// </summary>
    private static bool IsWarning(string subject, string behind)
    {
        var part = After(PartOfSentence(), subject);
        if (NeverAsks().IsMatch(subject) || OthersAsk().IsMatch(part))
        {
            return true;
        }

        // "If you ignore this and do not reply" is one condition when something follows from it. Otherwise it is advice.
        var condition = Consequence().IsMatch(behind) || ConsequenceFirst().IsMatch(subject) ? After(OtherPart(), subject) : part;
        return Negation().IsMatch(part) && !Condition().IsMatch(condition[..Negation().Matches(condition)[^1].Index]);
    }

    /// <summary>Whether the sentence in front of a place says what attackers want, as notices about security do.</summary>
    public static bool IsAboutAttackersAt(string text, int at) => AttackersWant().IsMatch(PartInFrontOf(text, at));

    [GeneratedRegex(@"\b(?:e-?mails|messages|callers?|websites|anyone|anybody|someone|people|attackers?|hackers?|scammers?|fraudsters?|criminals?)\b.{0,30}\b(?:asks?|asking|tells?|telling|wants?) you\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MessagesAsk();

    [GeneratedRegex(@"\b(?:attackers?|hackers?|scammers?|fraudsters?|criminals?|Angreifer|Betr\u00FCger)\b.{0,80}\b(?:(?:asks?|asking|tells?|telling|trick\w{0,3}|want|get) (?!to\b|your\b)(?:\w+ ){1,4}(?:to|into)|bitten|auffordern)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AttackersWant();

    private static string PartInFrontOf(string text, int at)
    {
        const int most = 300;
        var start = Math.Max(0, at - most);
        start += text.AsSpan(start, at - start).LastIndexOfAny(".!?\n") + 1;
        return After(PartOfSentence(), text[start..at]);
    }

    /// <summary>Whether the sentence in front of a place is about what others want, or says not to do it: a notice about attackers.</summary>
    public static bool IsNoticeAt(string text, int at)
    {
        var part = PartInFrontOf(text, at);
        return MessagesAsk().IsMatch(part) || AttackersWant().IsMatch(part) || DirectlyNot().IsMatch(part);
    }

    [GeneratedRegex(@"(?:\b(?:never|not|nie|niemals|nicht|jamais|nunca)|n['\u2019]t) (?:\w{1,10} )?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DirectlyNot();

    private static string After(Regex separator, string text) => separator.Matches(text).LastOrDefault() is { } last ? text[(last.Index + last.Length)..] : text;

    [GeneratedRegex(@"\b(?:passwords?|passcode|passphrase|pin(?: code)?|(?:(?:verification|security|confirmation|one[- ]time|login|sign-in|authentication|(?:six|6|four|4|eight|8)[- ]digit) (?:pass)?)code|code (?:that |which )?(?:you (?:will |have |just )?(?:get|got|receive|received)|(?:is|was|will be) (?:being )?(?:sent|texted) to you)|Passwort|Kennwort|TAN|(?:Sicherheits|Best\u00E4tigungs|Anmelde|Zugangs|SMS-?)code|mots? de passe|contrase\u00F1a)\b(?! (?:reset|link|manager|policy|hint|change|expir))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Secret();

    [GeneratedRegex("code", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex IsOwnCode();

    [GeneratedRegex(@"\b(?:your|you|user ?name|login|e-?mail address|Ihr\w{0,2}|dein\w{0,2}|vo(?:tre|s)|ton|tes|sus?|tus?|sua|tua)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex IsOfReader();

    /// <summary>Those that end up as "answer" need a "with", and "send" somebody who gets it.</summary>
    [GeneratedRegex(@"\b(?:(?<answer>reply|respond|answer|write back|antworten Sie|antworte|r\u00E9pond(?:re|ez|s)|respond(?:a|e|er)|rispond(?:a|i|ere))|(?<other>(?:schicken|senden|teilen|mailen|nennen|geben) Sie|(?:schick|sende|nenn|gib) (?:mir|uns)|envoyer|envoyez|envoie|communique[rz]|transmett(?:re|ez)|env[i\u00ED](?:ar|e|a)(?:nos|me)?|invi(?:are|i|aci|ami|ateci))|(?<send>send|give|tell|forward|submit|provide|confirm|(?<!\b(?:this|the|an?|by|via|your|our|my) )(?:text(?! message)|e-?mail(?! address))))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Verb();

    [GeneratedRegex(@"\b(?:if|when|whenever|whether|about|because|so that|how|where|never|not|a (?:call|ring|ticket)|an? (?:e-?mail|message|text|line)(?!(?: (?!(?:for|about|if|when)\b)\w+){0,5} (?:with|including|containing|stating)\b)|(?:we|I)(?:['\u2019]ll| (?:will|can|shall|have|are|then|send|give|tell))|(?<!\byour )(?:sign|log) in(?! (?:name|id|details|e-?mail|data|password))|visit|click|wenn|falls|weil|nicht|nie|si vous|quand|jamais|cuando|nunca|quando|mai)\b|" +
        @"\b(?:forgot\w{0,3}|lost|reset\w{0,4}|chang\w{1,3}|recover|unlock|restore|choose|create|protect)(?: (?:your|the|an?|new|\w{1,15})){0,3} $", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AboutSomethingElse();

    [GeneratedRegex(@"\b(?:with|including|stating|following|and (?:\w+ )?(?:confirm|verify|provide|send|give|include|(?:re-?)?enter|tell|state|submit|update|supply|type|share)|mit|avec|con)\b|:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex With();

    [GeneratedRegex(@"^ (?:it |them )?(?:back )?(?:to )?(?:us|me|back)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ToSender();

    [GeneratedRegex(@"^[^.!?\n]{0,30}? (?:to|at) (?:us\b|me\b|this (?:address|number|e-?mail)\b|(?:the |our )?(?:IT|help ?desk|help team|support team|service desk|admin\w{0,10}|security team|webmaster)\b|[\w.+\-]{1,60}@)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Recipient();

    /// <summary>A code can also be the one of a room, a ticket or a discount.</summary>
    [GeneratedRegex(@"^[^.!?\n]{0,30}\b(?:booking|reservation|order|ticket|check[- ]in|arrival|delivery)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Booking();

    [GeneratedRegex(@"\b(?:we|I)(?:['\u2019]ll| (?:will|can|could|would|shall|may|have|also|then|now|just|never|not|do)){0,3} $", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SenderDoesIt();

    /// <summary>What went wrong before a request, or where another part of the sentence begins.</summary>
    private const string Other = @"(?:so|but|therefore|because|we|I|verif\w*|confirm\w*|validat\w*|receiv\w*|find|reach\w*|process\w*|complet\w*|deliver\w*|updat\w*|answer\w*|repl\w*|able|been|got|paid|signed)";

    /// <summary>"We do not come to you and ask" is a warning, but "we could not verify you and ask" wants something.</summary>
    [GeneratedRegex(@"\b(?:never|nobody|no one)\b(?:[ ,]+(?!" + Other + @"\b)[\w'\u2019]+){0,12}[ ,]+asks\b|" +
        @"\b(?:never|nobody|no one|nie|niemals|jamais|nunca|mai)\b(?:(?!\b(?:so|but|therefore|because|received|verified|confirmed|completed|updated|answered|replied|got|paid|signed)\b).){0,150}(?<!\b(?:we|I)(?: (?:kindly|now|must))? )\b(?:ask|request you|require you|tell you|want you|bitten|fragen|auffordern)\b|" +
        @"(?:\bnot|n['\u2019]t) ask(?: [\w'\u2019]+){1,4} to\b|" +
        @"(?:\bnot|n['\u2019]t)(?: (?!" + Other + @"\b)[\w'\u2019]+){1,10} and (?:ask|tell|request|require) (?:you|anyone|customers)\b|" +
        @"(?:\bnot|\bnicht|n['\u2019]t)(?:,[^,]{1,80},)?(?: (?!(?:and|so|but|we|I)\b)[\w'\u2019]+){0,6}? (?:ask|request|require|tell|want|bitten|fragen|auffordern) (?:you|anyone|customers|Sie)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NeverAsks();

    [GeneratedRegex(@"\b(?:any(?:one|body)|some(?:one|body)|people|callers?|e?-?mails?|messages?|who|whoever|that|which|scammers?|fraudsters?|criminals?)\b.{0,30}(?<!\b(?:we|I)(?: \w{1,15})? )\b(?:asks?|asking|wants?|tells?)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OthersAsk();

    [GeneratedRegex(@"\b(?:never|not|cannot|nobody|nie|niemals|nicht|jamais|nunca|non|no|ne)\b|n['\u2019]t\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Negation();

    [GeneratedRegex(@"[,;:\u2013\u2014]| - |\b(?:so|please|therefore|but|and|then|(?<!\b(?:will|would|do|should|must|not|no) )you (?:must|should|have to|need to)|bitte|und|aber|et|mais|y|pero|e|ma)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PartOfSentence();

    [GeneratedRegex(@"[,;:\u2013\u2014]| - |\b(?:so|please|therefore|but|then|(?<!\b(?:will|would|do|should|must|not|no) )you (?:must|should|have to|need to)|bitte|aber|mais|pero|ma)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OtherPart();

    private const string Loss = @"(?:delet|clos|block|lock|los[et]|suspend|terminat|deactivat|disabl|expir|remov|restrict|cancel|fr[eo]ez|frozen|shut|inactive|unavailable|gel\u00F6scht|gesperrt|supprim|bloq)";

    /// <summary>What happens to whoever does not answer. "As you may lose your account" is the reason for an advice.</summary>
    [GeneratedRegex(@"^(?:(?!\b(?:as|because|since) (?:you|your|we|it|the|otherwise)\b)[^.!?\n]){0,40}?\b(?:your|you|the|we|it|Ihr|Sie|votre|su)\b[^.!?\n]{0,50}?" + Loss, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Consequence();

    [GeneratedRegex(@"\b(?:will|would|wird)\b.{0,50}" + Loss + @".{0,50}\b(?:if|unless|when|wenn)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ConsequenceFirst();

    [GeneratedRegex(@"\b(?:if|unless|when|in case|wenn|falls|si|se)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Condition();
}
