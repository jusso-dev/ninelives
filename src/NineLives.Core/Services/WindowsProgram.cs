using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>Programs of Windows that run what they are told, or fetch and start something.</summary>
internal static partial class WindowsProgram
{
    /// <summary>True for the path or name of such a program.</summary>
    public static bool IsInterpreter(string path) => Name().IsMatch(FileName(path));

    /// <summary>
    /// True when a command line starts such a program. The word alone says little: "Volume control" and "ssh" are in
    /// many settings.
    /// </summary>
    public static bool IsStartedBy(string command) => InCommand().IsMatch(command);

    /// <summary>True when a value names a program or a script, whatever it does. With a number right behind it, the value stands for a picture or a text in the file.</summary>
    public static bool IsNamedIn(string value) => ProgramPath().IsMatch(value) && !Resource().IsMatch(value);

    private static string FileName(string path)
    {
        var name = path.Trim(' ', '"', '\'').TrimEnd('.', ' ');
        return name[(name.LastIndexOfAny(['\\', '/']) + 1)..];
    }

    [GeneratedRegex(@"^(?:cmd|command|powershell|powershell_ise|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|curl|conhost|forfiles|ftp|wmic|hh|msbuild|installutil|schtasks|bash|wsl|ssh|scp|python[w3]?|node|pcalua|cmstp|regasm|regsvcs|odbcconf|msdt|finger|tar|expand|control|scriptrunner|syncappvpublishingserver|%comspec%)(?:\.exe)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Name();

    [GeneratedRegex(@"(?:^|[\\/""'&|;(=,]|\bstart\s|\bcall\s)\s{0,20}(?:(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|conhost|forfiles|wmic|msbuild|installutil|schtasks|pcalua|cmstp|regasm|regsvcs|odbcconf|msdt|scriptrunner|vssadmin)(?:\.exe)?|curl\.exe|%comspec%)(?=$|[\s""'&|;,)/])" +
        @"|(?:^|[\\/""'&|;(=,]|\bstart\s|\bcall\s)\s{0,20}(?:curl\s+(?:-|https?:)|(?:ftp|ssh)(?:\.exe)?\s+-|reg(?:\.exe)?\s+(?:add|import)\s|tar(?:\.exe)?\s+-?x|finger(?:\.exe)?\s+\S{1,100}@)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex InCommand();

    [GeneratedRegex(@"[\w%)~]\.(?:exe|com|scr|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|cpl|dll|msi|msc|lnk)(?=$|[\s""',;)])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProgramPath();

    /// <summary>One file and nothing else in front of the number, because a command can end with one as well.</summary>
    [GeneratedRegex(@"^(?>\s*)@?""?(?>(?:(?!\.(?:exe|com|scr|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|cpl|dll|msi|msc|lnk)\b)[^""\n])*)\.(?:dll|exe|cpl)""?[ ]*,[ ]*-?[0-9]{1,6}\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Resource();
}
