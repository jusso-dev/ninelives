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

    private const int MaxListed = 20;
    private const int MaxShown = 300;

    /// <summary>
    /// A signed script ends with its signature, which names the addresses of those who issued the certificate. Anything else
    /// in its place is kept, because a script can read it from there.
    /// </summary>
    public static string WithoutSignature(string script) => SignatureBlock().Replace(script, block =>
    {
        const int headerLength = 4;
        var text = string.Concat(block.Groups["line"].Captures.Select(line => line.Value));
        var bytes = new byte[text.Length / 4 * 3];
        return Convert.TryFromBase64String(text, bytes, out var length) && length > headerLength && bytes is [0x30, 0x82, var high, var low, ..] && length - ((high << 8) + low + headerLength) is >= 0 and < headerLength
            ? string.Empty : block.Value;
    });

    public static CommandsOfScript Read(string script, ScriptLanguage language)
    {
        var comment = language switch { ScriptLanguage.Batch => "rem ", ScriptLanguage.PowerShell or ScriptLanguage.UnixShell => "#", ScriptLanguage.VisualBasic => "'", _ => null };

        // In these languages, a backslash is only a backslash, so addresses are written as they are
        var hasPlainPaths = language is ScriptLanguage.Batch or ScriptLanguage.PowerShell or ScriptLanguage.VisualBasic;
        var text = SeparatedArgument().Replace(Blanks().Replace(script, " "), " ");
        text = comment is null ? text : string.Join('\n', text.Split('\n').Where(line => !line.AsSpan().TrimStart(" @").StartsWith(comment, StringComparison.OrdinalIgnoreCase) || line.StartsWith("#!", StringComparison.Ordinal)));
        var listing = new StringBuilder();
        var startedDownloads = FindStartedDownloads(text, out var isComplete);
        foreach (var command in Loading().Matches(text).Select(m => m.Value).Concat(startedDownloads).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxListed))
        {
            listing.Append(Loads).Append(ArchiveInspector.Printable(command.Length > MaxShown ? command[..MaxShown] : command)).Append('\n');
        }

        foreach (var share in hasPlainPaths ? NetworkShare.InText().Matches(text).Select(m => m.Value).Where(a => HasShare().IsMatch(a) && NetworkShare.IsServerName(a)).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxListed) : [])
        {
            listing.Append(OfficeText.LinkedAddress).Append(ArchiveInspector.Printable(share)).Append('\n');
        }

        return new CommandsOfScript(text, listing.ToString(),
            Persists().IsMatch(text) ? $"The script arranges that something is started later, so what that does {AnalysisGap.Marker}."
            : (language == ScriptLanguage.PowerShell && RunsText().IsMatch(text)) || (language == ScriptLanguage.VisualBasic && RunsVisualBasic().IsMatch(text)) ? $"The script runs text that it gets or puts together while it runs, so what that does {AnalysisGap.Marker}."
            : !isComplete ? $"The script fetches more files than are followed, so what it does with them {AnalysisGap.Marker}."
            : FtpScript().IsMatch(text) ? $"The script takes commands for FTP from another file, so what these do {AnalysisGap.Marker}."
            : TemporaryProgram().IsMatch(text) ? $"The script uses a program in a folder for temporary files, which is not part of it, so what that does {AnalysisGap.Marker}."
            : null);
    }

    /// <summary>Files that are fetched, often to a name in a variable, and started somewhere behind that.</summary>
    private static List<string> FindStartedDownloads(string text, out bool isComplete)
    {
        const int maxDownloads = 200;
        const int maxFront = 60;
        var found = new List<string>();
        var usesLeft = 20_000;
        var downloads = DownloadedFile().Matches(text).Take(maxDownloads + 1).ToList();
        foreach (var download in downloads)
        {
            var file = download.Groups["file"].Value;
            var at = download.Index + download.Length;
            for (; usesLeft > 0 && text.IndexOf(file, at, StringComparison.OrdinalIgnoreCase) is var next and >= 0; usesLeft--, at = next + file.Length)
            {
                // A command begins a line or is right in front of the file
                var line = text.AsSpan(Math.Max(0, next - maxFront), Math.Min(maxFront, next));
                line = line[(line.LastIndexOfAny('\r', '\n') + 1)..];
                var isWhole = next + file.Length >= text.Length || !char.IsLetterOrDigit(text[next + file.Length]);
                if (isWhole && Starts().IsMatch(line))
                {
                    found.Add($"{download.Value.Trim()} ... {line.ToString().Trim()}{file}");
                    break;
                }
            }
        }

        isComplete = usesLeft > 0 && downloads.Count <= maxDownloads;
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

    /// <summary>
    /// Tools that run what an address leads to, downloads that go straight to an interpreter or have the name of a program,
    /// commands in Base64, and tools that start another program without need.
    /// </summary>
    [GeneratedRegex(@"\b(?:mshta|regsvr32|msiexec|rundll32|cscript|wscript|cmstp|msbuild|installutil|odbcconf|certutil|bitsadmin|hh|wmic|regasm|regsvcs|pcalua|control)(?:\.exe)?\b[^\r\n]{0,300}?\b(?:https?|javascript|vbscript):[^\r\n]{0,100}" +
        @"|\b(?:(?:irm|iwr|curl|wget|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)? |Download(?:String|Data) ?\()[^\r\n]{0,300}?\| ?(?:& ?)?(?:sudo )?(?:iex|Invoke-Expression|cmd|sh|bash|zsh|powershell|pwsh|python3?|perl|osascript)\b" +
        @"|(?:\b(?:iex|Invoke-Expression|eval|source)\b|\[scriptblock\]::Create|Assembly\]::Load\w*|\b(?:ba|z)?sh -c)[^\r\n]{0,100}?\b(?:(?:irm|iwr|curl|wget|Invoke-RestMethod|Invoke-WebRequest)(?:\.exe)? |Download(?:String|Data) ?\()[^\r\n]{0,100}" +
        @"|\b(?:(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)(?:\.exe)? |(?:DownloadFile\w{0,9}|URLDownloadToFile\w?) ?\()[^\r\n]{0,300}?\.(?:exe|scr|pif|msi|msix|appx|bat|cmd|ps1|vbs|vbe|jse|wsf|hta|dll|cpl|lnk|jar)\b" +
        @"|\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,300}?[ ""'][\-/\u2013-\u2015]e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c\w{0,10})?)?)?)?)?)?)?[: ][""']?[A-Za-z0-9+/=]{12,}" +
        @"|\bforfiles(?:\.exe)?\b[^\r\n]{0,200}? /c\b[^\r\n]{0,60}|\bconhost(?:\.exe)? [^\r\n]{1,100}|\bssh(?:\.exe)?\b[^\r\n]{0,200}?(?:Proxy|Local)Command\b[^\r\n]{0,60}|\bodbcconf(?:\.exe)?\b[^\r\n]{0,100}?\bregsvr\b" +
        @"|\bcmstp(?:\.exe)?\b[^\r\n]{0,200}?\.inf\b|\binstallutil(?:\.exe)?\b[^\r\n]{0,200}? /u\b[^\r\n]{0,60}|\bfinger(?:\.exe)? [^\r\n]{0,200}?\|[^\r\n]{0,60}|\bregsvr32(?:\.exe)?\b[^\r\n]{0,200}? /i:[^\r\n]{0,60}" +
        @"|Win32_Process\b[^\r\n]{0,60}?\bCreate\b[^\r\n]{0,60}|\.ShellExecute\b[^\r\n]{0,60}|\bADODB\.Stream\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Loading();

    [GeneratedRegex(@"\b(?:(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)(?:\.exe)? [^\r\n]{0,300}?(?: -OutFile | -o | --output | -Destination )|DownloadFile\w{0,9} ?\([^,\r\n]{1,300}, ?)[""']?(?<file>\$\{?[\w:]{1,60}\}?|%\w{1,60}%|[^\s""'(),;&|]{3,200})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DownloadedFile();

    /// <summary>What is in front of a program that is started.</summary>
    [GeneratedRegex(@"(?:^|[&|;({]|\b(?:start|call|saps|ii|Start-Process|Invoke-Item|sh|bash|python3?|rundll32|regsvr32|msiexec|cmd /c|-FilePath)(?:\.exe)?(?: ""[^""]*"")?(?: [/\-][\w:]+)*) ?&? ?[""'(]{0,2}(?:\./|\.\\)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Starts();

    [GeneratedRegex(@"\bschtasks(?:\.exe)? [^\r\n]{0,40}?/create\b|\b(?:New|Register)-ScheduledTask\b|\breg(?:\.exe)? add [^\r\n]{0,200}?\\Run|\\Start Menu\\Programs\\Startup|\bsc(?:\.exe)? (?:\\\\\S+ )?create\b|\bNew-Service\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Persists();

    [GeneratedRegex(@"\b(?:iex|Invoke-Expression)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RunsText();

    [GeneratedRegex(@"\bExecute(?:Global)?[ (]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RunsVisualBasic();

    [GeneratedRegex(@"\bftp(?:\.exe)? [^\r\n]{0,60}?-s:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FtpScript();

    [GeneratedRegex(@"(?:%(?:TEMP|TMP|PUBLIC|APPDATA|LOCALAPPDATA|ProgramData)%|\$env:(?:TEMP|TMP|PUBLIC|APPDATA|LOCALAPPDATA|ProgramData)|C:\\Users\\Public|/tmp)[\\/][^\r\n""']{0,150}?\.(?:exe|scr|pif|bat|cmd|ps1|vbs|vbe|jse?|wsf|hta|dll|msi)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TemporaryProgram();
}
