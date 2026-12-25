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

    /// <summary>True when a value names a program or a script, whatever it does. A number behind it stands for a picture or text in the file.</summary>
    public static bool IsNamedIn(string value) => ProgramPath().IsMatch(value) && !Resource().IsMatch(value);

    private static string FileName(string path)
    {
        var name = path.Trim(' ', '"', '\'').TrimEnd('.', ' ');
        return name[(name.LastIndexOfAny(['\\', '/']) + 1)..];
    }

    [GeneratedRegex(@"^(?:cmd|command|powershell|powershell_ise|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|curl|conhost|forfiles|ftp|wmic|hh|msbuild|installutil|schtasks|bash|wsl|ssh|scp|python[w3]?|node|pcalua|cmstp|regasm|regsvcs|odbcconf|msdt|finger|tar|expand|control|scriptrunner|syncappvpublishingserver|%comspec%)(?:\.exe)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Name();

    [GeneratedRegex(@"(?:^|[\\/""'&|;(=,]|\bstart\s|\bcall\s)\s{0,20}(?:(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|conhost|forfiles|wmic|msbuild|installutil|schtasks|pcalua|cmstp|regasm|regsvcs|odbcconf|msdt|scriptrunner)(?:\.exe)?|curl\.exe|curl\s+-|%comspec%)(?=$|[\s""'&|;,)/])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex InCommand();

    [GeneratedRegex(@"[\w%)~]\.(?:exe|com|scr|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi)(?=$|[\s""',;)])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProgramPath();

    [GeneratedRegex(@",[ ]*-?[0-9]{1,6}\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex Resource();
}
