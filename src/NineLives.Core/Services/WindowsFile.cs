using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Reads text files that make Windows or Excel do something as soon as they are opened: connect to a computer, look into
/// a folder on it, change settings or start a program. To everything else, they are notes. What they do depends on the
/// extension of their name.
/// </summary>
internal static partial class WindowsFile
{
    public const string RemoteDesktop = "Remote Desktop Connection";
    public const string Registry = "Windows Registry File";
    public const string Query = "Excel Query";
    public const string Sylk = "Excel Text Document (SYLK)";
    public const string Settings = "Windows Settings File";

    /// <summary>The line for a file on a computer outside the organisation, which a rule looks for.</summary>
    public const string Share = "shortcut to a file share: ";

    /// <summary>The line for a program that is told what to do, which a rule looks for.</summary>
    public const string Command = "shortcut command: ";

    private const int MaxListed = 20;

    /// <summary>Returns null for a file that only shows its text.</summary>
    public static string? Detect(string fileName, ReadOnlySpan<char> beginning) => Path.GetExtension(fileName.TrimEnd(' ', '.')).ToLowerInvariant() switch
    {
        ".rdp" => RemoteDesktop,
        ".reg" when beginning.StartsWith("Windows Registry Editor", StringComparison.OrdinalIgnoreCase) || beginning.StartsWith("REGEDIT4", StringComparison.OrdinalIgnoreCase) => Registry,
        ".iqy" or ".oqy" or ".dqy" or ".rqy" => Query,
        ".library-ms" or ".searchconnector-ms" or ".search-ms" or ".settingcontent-ms" or ".scf" or ".theme" or ".website" or ".msc" or
            ".application" or ".appref-ms" or ".appinstaller" or ".jnlp" => Settings,
        ".slk" => Sylk,
        // Excel goes by these letters whatever the name of the spreadsheet is
        ".csv" or ".tsv" or ".xls" or ".xlsx" or ".txt" when beginning.StartsWith("ID;P", StringComparison.Ordinal) => Sylk,
        ".ini" when fileName.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase) => Settings,
        _ => null
    };

    public static OfficeContents Read(string type, string fileName, string text)
    {
        var listing = new StringBuilder();
        var notes = new List<string>();
        var gap = type switch
        {
            RemoteDesktop => ReadConnection(text, listing, notes),
            Registry => ReadRegistry(text, listing, notes),
            Query => ReadQuery(text, listing),
            Sylk => ReadSylk(text, listing),
            Settings => ReadSettings(fileName, text, listing, notes),
            _ => ReadCells(fileName, text, listing)
        };
        return OfficeContents.None with { Listing = listing.ToString(), Notes = notes, Gap = gap };
    }

    /// <summary>Lists files on other computers, which are loaded or shown without a click.</summary>
    /// <returns>Why something may have been missed, or null.</returns>
    public static string? AddShares(IEnumerable<string> addresses, StringBuilder listing)
    {
        var shares = addresses.Where(NetworkShare.IsShare).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxListed).ToList();
        foreach (var share in shares.Where(NetworkShare.IsExternal))
        {
            listing.Append(Share).Append(ArchiveInspector.Printable(share)).Append('\n');
        }

        return shares.Count > 0 ? $"The file opens something on another computer, so what that is {AnalysisGap.Marker}." : null;
    }

    private static string? ReadConnection(string text, StringBuilder listing, List<string> notes)
    {
        // name:type:value
        var settings = text.Split('\n').Select(line => line.Trim().Split(':', 3)).Where(parts => parts.Length == 3)
            .GroupBy(parts => parts[0], StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Last()[2].Trim(), StringComparer.OrdinalIgnoreCase);
        var computers = new[] { "full address", "alternate full address" }.Select(name => settings.GetValueOrDefault(name, string.Empty)).Where(value => value.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (computers.Count == 0)
        {
            return $"The file does not name the computer it connects to, so what it opens {AnalysisGap.Marker}.";
        }

        notes.Add($"The file connects to the computer '{ArchiveInspector.Printable(string.Join("' or '", computers))}'.");
        var sharesDrives = settings.GetValueOrDefault("drivestoredirect", string.Empty).Length > 0 || settings.GetValueOrDefault("redirectdrives") == "1";
        foreach (var computer in computers.Where(c => sharesDrives && NetworkShare.IsExternal($@"\\{(c.Count(ch => ch == ':') == 1 ? c.Split(':')[0] : c)}\")))
        {
            listing.Append("remote desktop gets the drives: ").Append(ArchiveInspector.Printable(computer)).Append('\n');
        }

        return $"What the other computer shows {AnalysisGap.Marker}.";
    }

    private static string? ReadRegistry(string text, StringBuilder listing, List<string> notes)
    {
        var key = string.Empty;
        var count = 0;
        var listed = 0;
        foreach (var line in text.Split('\n').Select(l => l.Trim()))
        {
            if (line.StartsWith('['))
            {
                key = line;
                continue;
            }

            if (line.IndexOf('=', StringComparison.Ordinal) is var equals && (equals <= 0 || line[0] is not ('"' or '@')))
            {
                continue;
            }

            count++;
            if (listed < MaxListed && !line.EndsWith("=-", StringComparison.Ordinal) && (StartsPrograms().IsMatch(key) || StartsPrograms().IsMatch(line) || ShortcutFile.Interpreter().IsMatch(line[equals..])))
            {
                listed++;
                listing.Append("registry command: ").Append(ArchiveInspector.Printable($"{key} {line}")).Append('\n');
            }
        }

        notes.Add($"The file changes {count:N0} settings in the registry of Windows.");
        return null;
    }

    private static string? ReadQuery(string text, StringBuilder listing)
    {
        foreach (Match address in WebAddress().Matches(text).Take(MaxListed))
        {
            listing.Append("external query: ").Append(ArchiveInspector.Printable(address.Value)).Append('\n');
        }

        return $"Excel gets the content from somewhere else, so what it is {AnalysisGap.Marker}.";
    }

    /// <summary>One cell or setting on each line. Macros of Excel 4.0 work in this format, too, without a warning in old versions.</summary>
    private static string? ReadSylk(string text, StringBuilder listing)
    {
        foreach (var line in text.Split('\n').Select(l => l.Trim()))
        {
            if (line.StartsWith("O;", StringComparison.Ordinal) && line.Contains(";E", StringComparison.Ordinal) || line.StartsWith("O;E", StringComparison.Ordinal))
            {
                listing.Append(LegacyOffice.MacroSheet).Append('\n');
            }
            else if (line.StartsWith("C;", StringComparison.Ordinal) && line.IndexOf(";E", StringComparison.Ordinal) is var formula and > 0 && OfficeText.DdeFormula().IsMatch(line[(formula + 2)..]))
            {
                OfficeText.AddField(new StringBuilder("DDE ").Append(line, formula + 2, line.Length - formula - 2), listing, new StringBuilder());
            }
        }

        return null;
    }

    /// <summary>Excel calculates the cells of a text file that begin like a formula.</summary>
    private static string? ReadCells(string fileName, string text, StringBuilder listing)
    {
        if (Path.GetExtension(fileName.TrimEnd(' ', '.')).ToLowerInvariant() is ".csv" or ".tsv")
        {
            foreach (Match cell in ConnectedCell().Matches(text).Take(MaxListed))
            {
                OfficeText.AddField(new StringBuilder("DDE ").Append(cell.Groups[1].Value), listing, new StringBuilder());
            }
        }

        return null;
    }

    private static string? ReadSettings(string fileName, string text, StringBuilder listing, List<string> notes)
    {
        var gap = AddShares(NetworkShare.InText().Matches(text).Select(m => m.Value), listing);
        foreach (Match command in SettingsCommand().Matches(text).Take(MaxListed))
        {
            if (command.Groups[1].Value is var value && (ShortcutFile.Interpreter().IsMatch(value) || ScriptAddress().IsMatch(value)))
            {
                listing.Append(Command).Append(ArchiveInspector.Printable(value.Trim())).Append('\n');
            }
        }

        if (Path.GetExtension(fileName.TrimEnd(' ', '.')).ToLowerInvariant() is ".application" or ".appref-ms" or ".appinstaller" or ".jnlp" &&
            WebAddress().Matches(text).Select(m => m.Value).FirstOrDefault(a => Uri.TryCreate(a, UriKind.Absolute, out var uri) && !WellKnownDomains.IsInfrastructure(uri.SafeHost())) is { } source)
        {
            notes.Add($"The file installs a program from '{ArchiveInspector.Printable(source)}'.");
            gap ??= $"The program is not part of the file, so what it does {AnalysisGap.Marker}.";
        }

        return gap;
    }

    /// <summary>Settings that name a program to start, or that switch off a protection.</summary>
    [GeneratedRegex(@"\\shell\\[^\\\]]{1,60}\\command\b|\\CurrentVersion\\(?:Policies\\Explorer\\)?Run(?:Once|Services)?(?:Ex)?\b|\\Image File Execution Options\\|\\Winlogon\b|""AppInit_DLLs""|\\InprocServer32\b|\\Windows Defender\b|""EnableLUA""=dword:0+\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StartsPrograms();

    [GeneratedRegex(@"https?://[^\s""'<>]{4,2000}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WebAddress();

    /// <summary>The value of an element or attribute, one after the other.</summary>
    [GeneratedRegex(@"(?:>|=\s*[""']|=)([^<>""'\r\n]{4,2000})", RegexOptions.CultureInvariant)]
    private static partial Regex SettingsCommand();

    [GeneratedRegex(@"\b(?:java|vb)script:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptAddress();

    /// <summary>A program, a bar and a topic in a cell: "=cmd|'/c calc'!A0", also behind other calculations.</summary>
    [GeneratedRegex(@"(?:^|[,;\t""])[ ]*([=+\-@][^\r\n|,;\t]{0,200}\|[^\r\n]{0,400}?!)", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex ConnectedCell();
}
