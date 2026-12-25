using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <param name="Text">The script with one blank between words, so that a search finds commands however they are written.</param>
/// <param name="Listing">What the script fetches or starts, in a form the detection rules can match.</param>
/// <param name="Gap">What the script uses that is not in it, or null.</param>
internal sealed record CommandsOfScript(string Text, string Listing, string? Gap)
{
    public static readonly CommandsOfScript None = new(string.Empty, string.Empty, null);
}

internal enum ScriptLanguage
{
    Batch,
    PowerShell,
    VisualBasic,
    UnixShell,

    /// <summary>JavaScript, or several in one file.</summary>
    Other
}

/// <summary>
/// Finds the commands with which a script fetches something and starts it. A few words are enough for that, and none of
/// them is unusual on its own.
/// </summary>
internal static partial class ScriptCommands
{
    /// <summary>The line for such a command, which a rule looks for.</summary>
    public const string Loads = "script loads: ";

    public const string RunsTextGap = $"The script runs text that it gets or puts together while it runs, so what that does {AnalysisGap.Marker}.";

    private const int MaxListed = 20;
    private const int MaxShown = 300;
    private const int MaxDownloads = 200;

    /// <summary>
    /// A signed script ends with its signature, which names the addresses of those who issued the certificate. Anything else
    /// in its place is kept, because a script can read it from there.
    /// </summary>
    /// <param name="signature">The text in the signature, which is still searched for words of attackers.</param>
    public static string WithoutSignature(string script, out string signature)
    {
        var texts = new StringBuilder();
        var rest = SignatureBlock().Replace(script, block =>
        {
            var text = string.Concat(block.Groups["line"].Captures.Select(line => line.Value));
            var bytes = new byte[text.Length / 4 * 3];
            if (!Convert.TryFromBase64String(text, bytes, out var length) || SignedFile.Detect(bytes.AsSpan(0, length)) is not { } type || SignedFile.HasOtherText(bytes[..length], type))
            {
                return block.Value;
            }

            texts.Append(Encoding.Latin1.GetString(bytes, 0, length)).Append('\n');
            return string.Empty;
        });
        signature = texts.ToString();
        return rest;
    }

    public static CommandsOfScript Read(string script, ScriptLanguage language)
    {
        // In these languages, a backslash is only a backslash, so addresses are written as they are
        var hasPlainPaths = language is ScriptLanguage.Batch or ScriptLanguage.PowerShell or ScriptLanguage.VisualBasic;
        script = script.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        script = WithoutComments(language == ScriptLanguage.UnixShell ? script.Replace("\\\n", " ", StringComparison.Ordinal) : script, language);
        var text = SeparatedArgument().Replace(Blanks().Replace(script, " "), " ");
        var listing = new StringBuilder();
        var isComplete = true;
        var commands = Find(Loading(), LoadingWords, text, MaxListed, ref isComplete);
        var programs = Find(DownloadedProgram(), DownloadWords, text, MaxDownloads, ref isComplete);
        var downloads = Find(DownloadedFile(), DownloadWords, text, MaxDownloads, ref isComplete);
        foreach (var pattern in new[] { DownloadedInto(), DownloadedByAddress() })
        {
            downloads.AddRange(Find(pattern, DownloadWords, text, MaxDownloads - Math.Min(downloads.Count, MaxDownloads - 1), ref isComplete));
        }

        isComplete &= programs.Count < MaxDownloads && downloads.Count < MaxDownloads;
        foreach (var command in commands.Select(m => m.Value).Concat(FindStarted([.. downloads, .. programs], text, ref isComplete)).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxListed))
        {
            listing.Append(Loads).Append(ArchiveInspector.Printable(command.Length > MaxShown ? command[..MaxShown] : command)).Append('\n');
        }

        foreach (var share in hasPlainPaths ? NetworkShare.InText().Matches(text).Select(m => m.Value).Where(a => HasShare().IsMatch(a) && NetworkShare.IsServerName(a)).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxListed) : [])
        {
            listing.Append(OfficeText.LinkedAddress).Append(ArchiveInspector.Printable(share)).Append('\n');
        }

        return new CommandsOfScript(text, listing.ToString(),
            Persists().IsMatch(text) ? $"The script arranges that something is started later, so what that does {AnalysisGap.Marker}."
            : (language == ScriptLanguage.PowerShell && RunsText().IsMatch(text)) || (language == ScriptLanguage.VisualBasic && RunsVisualBasic().IsMatch(text)) ? RunsTextGap
            : !isComplete ? $"The script fetches more files than are followed, so what it does with them {AnalysisGap.Marker}."
            : FtpScript().IsMatch(text) ? $"The script takes commands for FTP from another file, so what these do {AnalysisGap.Marker}."
            : programs.Count > 0 ? $"The script fetches a program from another computer, so what that does {AnalysisGap.Marker}."
            : TemporaryProgram().IsMatch(text) || (language == ScriptLanguage.UnixShell && TemporaryCommand().IsMatch(text)) ? $"The script uses a program in a folder for temporary files, which is not part of it, so what that does {AnalysisGap.Marker}."
            : null);
    }

    /// <summary>
    /// The instructions of a script often have a command in them that nobody runs. A line of a batch file can go on with
    /// another command.
    /// </summary>
    private static string WithoutComments(string script, ScriptLanguage language)
    {
        var comment = language switch { ScriptLanguage.Batch => "rem ", ScriptLanguage.PowerShell or ScriptLanguage.UnixShell => "#", ScriptLanguage.VisualBasic => "'", _ => null };
        if (comment is null)
        {
            return script;
        }

        if (language == ScriptLanguage.PowerShell)
        {
            // Someone can want one way of reading to take a command for a comment, but hardly both
            var rest = WithoutPowerShellComments(script);
            var lines = rest.Split('\n').ToHashSet(StringComparer.Ordinal);
            var others = WithoutLines(WithoutBlocks(script)).Split('\n').Where(line => !lines.Contains(line) && !IsCommented(line));
            return $"{rest}\n{string.Join('\n', others)}";

            // The usual comment behind a command, with nothing in front of it that could be read in two ways. Windows PowerShell
            // even takes a dash for a quote, when the file does not say that it is UTF-8.
            bool IsCommented(string line)
            {
                var sign = line.IndexOf(" #", StringComparison.Ordinal);
                var front = sign < 0 ? string.Empty : line[..(sign + 1)];
                return front.Length > 0 && Ascii.IsValid(front) && !front.AsSpan().ContainsAny("`{}") && front.Count(ch => ch == '"') % 2 == 0 && front.Count(ch => ch == '\'') % 2 == 0 && lines.Contains(front);
            }
        }

        return WithoutLines(script);

        string WithoutLines(string script) => string.Join('\n', script.Split('\n').Where(line => !line.AsSpan().TrimStart(" \t@").StartsWith(comment, StringComparison.OrdinalIgnoreCase) ||
            line.StartsWith("#!", StringComparison.Ordinal) || (language == ScriptLanguage.Batch && line.AsSpan().ContainsAny('&', '|'))));
    }

    private static string WithoutBlocks(string script)
    {
        var rest = new StringBuilder(script.Length);
        var at = 0;
        while (script.IndexOf("<#", at, StringComparison.Ordinal) is var start and >= 0 && script.IndexOf("#>", start, StringComparison.Ordinal) is var end and >= 0)
        {
            rest.Append(script, at, start - at).Append('\n');
            at = end + 2;
        }

        return rest.Append(script, at, script.Length - at).ToString();
    }

    /// <summary>
    /// Here, a comment can have several lines, and what begins one can be in a text or in another comment. So the script is
    /// read from the beginning. In doubt, something stays, because a command that is left out is not found.
    /// </summary>
    internal static string WithoutPowerShellComments(string script)
    {
        // These count as quotes as well, and each one ends a text that another one of its kind began
        const int maxName = 300;
        const string doubleQuotes = "\"\u201C\u201D\u201E";
        const string singleQuotes = "'\u2018\u2019\u201A\u201B";
        var rest = new StringBuilder(script.Length);
        for (var at = 0; at < script.Length;)
        {
            var next = script.AsSpan(at).IndexOfAny(PowerShellSigns);
            rest.Append(script, at, next < 0 ? script.Length - at : next);
            if (next < 0)
            {
                break;
            }

            at += next;
            var before = at > 0 ? script[at - 1] : '\n';
            var end = script[at] switch
            {
                '`' => at + 2,
                '$' => at + 1 < script.Length && script[at + 1] == '{' && script.IndexOf('}', at, Math.Min(maxName, script.Length - at)) is var close and > 0 ? close + 1 : at + 1,
                '#' => EndOfComment(at, before),
                _ => EndOfText(at, before, doubleQuotes.Contains(script[at], StringComparison.Ordinal) ? doubleQuotes : singleQuotes)
            };
            var isComment = end < 0;
            end = Math.Min(Math.Abs(end), script.Length);
            rest.Append(script, at, isComment ? 0 : end - at);
            at = end;
        }

        return rest.ToString();

        // Below zero when it is one, and otherwise a sign in the middle of a word
        int EndOfComment(int at, char before) =>
            before == '<' ? -(script.IndexOf("#>", at + 1, StringComparison.Ordinal) is var end and >= 0 ? end + 2 : script.Length)
            : char.IsWhiteSpace(before) || before is ';' or '(' or ')' or '{' or '}' or '|' or '&' ? -(script.IndexOf('\n', at) is var line and >= 0 ? line : script.Length)
            : at + 1;

        int EndOfText(int at, char before, string quotes)
        {
            // One that begins with "@" ends in a line of its own
            if (before == '@' && at + 1 < script.Length && script[at + 1] == '\n')
            {
                for (var line = at + 1; line >= 0; line = script.IndexOf('\n', line + 1))
                {
                    if (line + 2 < script.Length && script[line + 2] == '@' && quotes.Contains(script[line + 1], StringComparison.Ordinal))
                    {
                        return line + 3;
                    }
                }

                return script.Length;
            }

            // A doubled quote is a part of the text
            for (var i = at + 1; i < script.Length; i++)
            {
                if (script[i] == '`' && quotes == doubleQuotes)
                {
                    i++;
                }
                else if (quotes.Contains(script[i], StringComparison.Ordinal))
                {
                    if (i + 1 >= script.Length || !quotes.Contains(script[i + 1], StringComparison.Ordinal))
                    {
                        return i + 1;
                    }

                    i++;
                }
            }

            return script.Length;
        }
    }

    /// <summary>Tries a pattern exactly where one of its words is. Anywhere else, it would only take time.</summary>
    private static List<Match> Find(Regex pattern, SearchValues<string> words, string text, int maxMatches, ref bool isComplete)
    {
        const int maxFront = 3;
        const int maxTries = 10_000;
        var found = new List<Match>();
        var tries = 0;
        for (var at = 0; at < text.Length && found.Count < maxMatches && text.AsSpan(at).IndexOfAny(words) is var next and >= 0; at++)
        {
            at += next;
            if (++tries > maxTries)
            {
                isComplete = false;
                break;
            }

            // "sh" is also the end of "bash"
            var start = at;
            while (start > 0 && at - start < maxFront && char.IsAsciiLetter(text[at]) && char.IsAsciiLetter(text[start - 1]))
            {
                start--;
            }

            if (pattern.Match(text, start) is { Success: true } match)
            {
                found.Add(match);
                at = match.Index + match.Length;
            }
        }

        return found;
    }

    /// <summary>Those of the files that are started somewhere behind the command that fetched them.</summary>
    private static List<string> FindStarted(List<Match> downloads, string text, ref bool isComplete)
    {
        const int maxFront = 60;
        const int minName = 2;
        var found = new List<string>();
        var names = new List<(string Name, Match Download)>();
        foreach (var download in downloads)
        {
            // The address of a file ends with the name that it gets
            var file = download.Groups["file"].Value;
            names.Add((file[(file.LastIndexOfAny(['/', '\\']) + 1)..] is { Length: >= minName } name ? name : file, download));
        }

        if (names.Count == 0)
        {
            return found;
        }

        // All at once, because each search on its own takes as long as the script
        var search = SearchValues.Create([.. names.Select(n => n.Name)], StringComparison.OrdinalIgnoreCase);
        var usesLeft = 20_000;
        for (var at = downloads.Min(d => d.Index); usesLeft > 0 && names.Count > 0 && text.AsSpan(at).IndexOfAny(search) is var next and >= 0; usesLeft--)
        {
            // A command begins a line or is right in front of the file
            at += next;
            var line = text.AsSpan(Math.Max(0, at - maxFront), Math.Min(maxFront, at));
            line = line[(line.LastIndexOf('\n') + 1)..];
            if (Starts().IsMatch(line))
            {
                foreach (var use in names.Where(n => n.Download.Index + n.Download.Length <= at && text.AsSpan(at).StartsWith(n.Name, StringComparison.OrdinalIgnoreCase) && (at + n.Name.Length >= text.Length || !char.IsLetterOrDigit(text[at + n.Name.Length]))).ToList())
                {
                    found.Add($"{use.Download.Value.Trim()} ... {line.ToString().Trim()}{use.Name}");
                    names.Remove(use);
                }
            }

            at++;
        }

        isComplete &= usesLeft > 0;
        return found;
    }

    [GeneratedRegex(@"[ \t\u00A0]+", RegexOptions.CultureInvariant)]
    private static partial Regex Blanks();

    /// <summary>A path with a variable in front can begin with two backslashes, too, but has nothing behind the name.</summary>
    [GeneratedRegex(@"^(?:file:)?[\\/]+[^\\/]+[\\/]+[^\\/]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HasShare();

    [GeneratedRegex(@"^(?:# SIG #|'' SIG '') Begin signature block\r?\n(?:(?:# |'' SIG '' )(?<line>[A-Za-z0-9+/=]{1,100})\r?\n){1,20000}(?:# SIG #|'' SIG '') End signature block", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex SignatureBlock();

    /// <summary>"mshta", "https://..." as arguments of a function.</summary>
    [GeneratedRegex(@"[""'] ?, ?[""']", RegexOptions.CultureInvariant)]
    private static partial Regex SeparatedArgument();

    private static readonly SearchValues<char> PowerShellSigns = SearchValues.Create("#`$\"\u201C\u201D\u201E'\u2018\u2019\u201A\u201B");

    private static readonly SearchValues<string> LoadingWords = SearchValues.Create(
        ["mshta", "regsvr32", "msiexec", "rundll32", "cscript", "wscript", "cmstp", "msbuild", "installutil", "odbcconf", "certutil", "bitsadmin", "hh ", "hh\"", "hh.exe", "wmic", "regasm", "regsvcs", "pcalua", "irm ", "iwr ", "curl", "wget",
         "Invoke-", "Download", "iex", "[scriptblock]", "Assembly]", "eval", "source ", ". <(", ". $(", "sh -", "sh <", "powershell", "pwsh", "forfiles", "conhost", "control ", "control.exe", "ssh", "finger", "Win32_Process", ".ShellExecute", "ADODB.Stream"],
        StringComparison.OrdinalIgnoreCase);

    private static readonly SearchValues<string> DownloadWords = SearchValues.Create(["curl", "wget", "irm ", "iwr ", "Invoke-", "Start-BitsTransfer", "DownloadFile", "URLDownloadToFile"], StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Tools that run what an address leads to, downloads that go straight to an interpreter, commands in Base64 or in a
    /// variable, and tools that start another program without need.
    /// </summary>
    [GeneratedRegex(@"\G(?:(?<![\w\-.])(?:mshta|regsvr32|msiexec|rundll32|cscript|wscript|cmstp|msbuild|installutil|odbcconf|certutil|bitsadmin|hh|wmic|regasm|regsvcs|pcalua)(?:\.exe)?(?![\w\-:])[^\r\n]{0,300}?\b(?:https?|javascript|vbscript):[^\r\n]{0,100}" +
        @"|\b(?:(?:irm|iwr|curl|wget|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)? |Download(?:String|Data) ?\()[^\r\n]{0,300}?(?<!\|)\|(?!\|) ?(?:& ?)?(?:sudo (?:-\w+ ){0,3})?(?:env )?(?:/(?:usr/(?:local/)?)?bin/)?(?:(?:iex|Invoke-Expression|cmd|(?:ba|z|da|k|a)?sh|powershell|pwsh|osascript)\b|(?:python[\d.]*|perl|ruby|node|php)\b(?: (?:--[\w=-]+|-(?!\w*[cenprm]\b)\w+)){0,8}(?: ?(?:$|[\r\n;&|<>#)""'`}]|\d>)| -(?:$|[ \r\n;&|<>)""'])| /dev/(?:stdin|fd/0)\b| -\w*[cenpr]\b[^\r\n]{0,300}?(?:\b(?:exec|eval)\b|\bsystem ?\()))" +
        @"|(?:\b(?:iex|Invoke-Expression)\b|\[scriptblock\]::Create|Assembly\]::Load\w*)[^\r\n]{0,100}?\b(?:(?:irm|iwr|curl|wget|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)? |Download(?:String|Data) ?\()[^\r\n]{0,100}" +
        @"|(?:\b(?:eval|source)\b[^\r\n;&|]{0,60}?|(?<![^\s;&|])\. |\b(?:ba|z|da|k|a)?sh (?:-\w+ ){0,3}(?:-\w*c\b[^\r\n]{0,100}?)?)(?:\$\(|`|<\()[^\r\n)]{0,100}?\b(?:(?:irm|iwr|curl|wget|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)? |Download(?:String|Data) ?\()[^\r\n]{0,100}" +
        @"|\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,300}?[ ""'][\-/\u2013-\u2015]e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c\w{0,10})?)?)?)?)?)?)?[: ][""']?(?:[A-Za-z0-9+/=]{12,}|[$%!(]\S[^\r\n]{0,60})" +
        @"|\bforfiles(?:\.exe)?\b[^\r\n]{0,200}? /c\b[^\r\n]{0,60}|(?<=(?:^|[\r\n&|;({""'\\/]|\bstart(?: /\w{1,10}){0,4}) ?)conhost(?:\.exe)? (?:--headless\b|[A-Za-z%$""'])[^\r\n]{0,60}" +
        @"|(?<=(?:^|[\r\n&|;({\\/]|\bstart(?: /\w{1,10}){0,4}) ?)control(?:\.exe)? ?[""']?(?:https?:|\\\\)[^\r\n]{0,100}" +
        @"|\bssh(?:\.exe)?\b[^\r\n]{0,200}?(?:Proxy|Local)Command[= ](?:[""'](?!(?:/usr/bin/)?(?:ssh|nc|ncat|connect|corkscrew|cloudflared|aws|gcloud|none)\b(?![^\r\n""']{0,200}[;&|]))|(?![""'])(?!(?:/usr/bin/)?(?:ssh|nc|ncat|connect|corkscrew|cloudflared|aws|gcloud|none)\b(?![^\s]{0,200}[;&|])))[^\r\n]{1,60}|\bodbcconf(?:\.exe)?\b[^\r\n]{0,100}?\bregsvr\b" +
        @"|\bcmstp(?:\.exe)?\b[^\r\n]{0,200}?\.inf\b|\binstallutil(?:\.exe)?\b[^\r\n]{0,200}? /u\b[^\r\n]{0,60}|\bfinger(?:\.exe)? [^\r\n]{0,200}?\|[^\r\n]{0,60}|\bregsvr32(?:\.exe)?\b[^\r\n]{0,200}? /i:[^\r\n]{0,60}" +
        @"|Win32_Process\b[^\r\n]{0,60}?\bCreate\b[^\r\n]{0,60}|\.ShellExecute\b[^\r\n]{0,60}|\bADODB\.Stream\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Loading();

    [GeneratedRegex(@"\G\b(?:(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)(?:\.exe)?(?= )[^\r\n]{0,300}?(?: -OutFile | -\w{0,8}o (?!-)|(?-i: -[a-zA-Z]{0,8}?o(?!ut|n\b))(?=[\w./~$""'])| --output(?:-document)?[ =]| -Destination )|DownloadFile\w{0,9} ?\([^,\r\n]{1,300}, ?)[""']?(?<file>\$\{?[\w:]{1,60}\}?|%\w{1,60}%|[^\s""'(),;&|]{2,200})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DownloadedFile();

    /// <summary>What a command writes can also be sent into a file.</summary>
    [GeneratedRegex(@"\G\b(?:curl|wget|irm|iwr|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?(?= )(?>(?:[0-9&]>{1,2} ?[^\s;&|]{0,100}|""[^""\r\n]{0,300}""|'[^'\r\n]{0,300}'|[^\r\n;&|""'>]){0,300})(?:>>? ?(?![&>]|/dev/)|\| ?(?:sudo )?(?:tee|Out-File) (?:-\w{1,20} ){0,2})[""']?(?<file>[^\s""'(),;&|]{2,200})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DownloadedInto();

    /// <summary>Without a name for the file, it gets that at the end of the address.</summary>
    [GeneratedRegex(@"\G\b(?:wget|curl(?= [^\r\n;&|]{0,300}?-(?:\w{0,8}O\w{0,8}|-remote-name)\b))(?= )[^\r\n;&|]{0,300}? [""']?(?:(?:https?|ftp)://)?[\w\-]{1,63}(?:\.[\w\-]{1,63}){1,10}(?::[0-9]{1,5})?/(?:[^\s""';&|?#]{0,300}/)?(?<file>[\w.\-]{2,100})(?=$|[\s""';&|?#])", RegexOptions.CultureInvariant)]
    private static partial Regex DownloadedByAddress();

    /// <summary>A program is fetched, whatever happens to it.</summary>
    [GeneratedRegex(@"\G\b(?:(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)(?:\.exe)? |(?:DownloadFile\w{0,9}|URLDownloadToFile\w?) ?\()[^\r\n]{0,300}?(?<file>[^\s""'(),;&|]{1,200}\.(?:exe|scr|pif|msi|msix|appx|bat|cmd|ps1|vbs|vbe|jse|wsf|hta|dll|cpl|lnk|jar|sh|py))\b(?![\w.\-/])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DownloadedProgram();

    /// <summary>What is in front of a program that is started.</summary>
    [GeneratedRegex(@"(?:^|[&|;({]|\b(?:start|call|saps|ii|Start-Process|Invoke-Item|sh|bash|python3?|rundll32|regsvr32|msiexec|java -jar|cmd /c|-FilePath|chmod (?:\+x|[0-7]{3,4}|[ua]\+x)|nohup|sudo|exec|source|then|do|else|perl|ruby|node|php|osascript|open|eval|env|time|nice|setsid|xargs|command|zsh|dash|ksh)(?:\.exe)?(?![\w\-./\\])(?: ""[^""]*"")?(?: [/\-][\w:]{1,20}){0,8}|(?<![^\s;&|(])\.(?= )) ?&? ?[""'(]{0,2}(?:[^\s""'();&|<>]{0,200}[\\/])?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Starts();

    [GeneratedRegex(@"\bschtasks(?:\.exe)? [^\r\n]{0,40}?/create\b|\b(?:New|Register)-ScheduledTask\b|\breg(?:\.exe)? add [^\r\n]{0,200}?\\Run|\\Start Menu\\Programs\\Startup|\bsc(?:\.exe)? (?:\\\\\S+ )?create\b|\bNew-Service\b" +
        @"|\bcrontab (?!-[lr]\b)|/etc/cron|/LaunchAgents/|/LaunchDaemons/|\blaunchctl (?:load|bootstrap|submit|enable)\b|\bsystemctl (?:--\w+ ){0,3}enable\b|/etc/systemd/system/|\.config/(?:autostart|systemd)/|(?:>>? ?|\btee (?:-a )?)[""']?(?:~|\$\{?HOME\}?)/\.(?:bash|z|profile)" +
        @"|(?:>|\b(?:tee|cp|mv|ln|install)\b)[^\r\n;&|]{0,200}/etc/(?:rc\.local|init\.d/)|(?:^|[|;&\n] ?)at (?:-f |now\b|noon\b|midnight\b|[0-9])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Persists();

    [GeneratedRegex(@"\b(?:iex|Invoke-Expression)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RunsText();

    [GeneratedRegex(@"(?<![.\w])Execute(?:Global)?[ (]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RunsVisualBasic();

    [GeneratedRegex(@"\bftp(?:\.exe)? [^\r\n]{0,60}?-s:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FtpScript();

    [GeneratedRegex(@"(?:%(?:TEMP|TMP|PUBLIC|APPDATA|LOCALAPPDATA|ProgramData)%|\$env:(?:TEMP|TMP|PUBLIC|APPDATA|LOCALAPPDATA|ProgramData)|C:\\Users\\Public|/tmp)[\\/][^\r\n""']{0,150}?\.(?:exe|scr|pif|bat|cmd|ps1|vbs|vbe|jse?|wsf|hta|dll|msi)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TemporaryProgram();

    /// <summary>Programs of Unix have no ending, so only their place in a command tells them from other files.</summary>
    [GeneratedRegex(@"(?:^|[;&|(\n]|\b(?:sh|bash|zsh|dash|sudo|exec|nohup|source|open|python3?|perl|then|do|else|env)(?: -\w{1,20}){0,3}|\bchmod [\w+,=]{1,20})[ \t]*[""']?(?:(?:/private)?(?:/var)?/tmp|/dev/shm)/[\w.\-]" +
        @"|\bcd [""']?(?:(?:/private)?(?:/var)?/tmp|/dev/shm)\b[^\n;&|]{0,60}[;&|\n][^\0]{0,300}?(?:^|[;&|(\n ])\./[\w]", RegexOptions.CultureInvariant)]
    private static partial Regex TemporaryCommand();
}
