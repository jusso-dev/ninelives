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
    public const string Table = "Table in a Text File (CSV)";
    public const string Sylk = "Excel Text Document (SYLK)";
    public const string Settings = "Windows Settings File";

    /// <summary>The line for a program that is told what to do, which a rule looks for.</summary>
    public const string Command = "shortcut command: ";

    private const int MaxListed = 20;

    /// <summary>Of a longer cell, only the beginning is looked at.</summary>
    private const int MaxCell = 20_000;
    private const int MaxShown = 300;

    // SharePoint and Power BI write such files themselves when someone exports a list or a report
    // Explorer shows these with the account of the person who works there
    private static readonly string[] FoldersOfMicrosoft = ["sharepoint.com", "onedrive.com"];

    private static readonly string[] QueriesOfMicrosoft = ["login.microsoftonline.com", "login.windows.net", "analysis.windows.net", "powerbi.com", "sharepoint.com"];

    public static bool Is(string type) => type is RemoteDesktop or Registry or Query or Table or Sylk or Settings;

    /// <summary>Returns null for a file that only shows its text.</summary>
    /// <param name="extension">In lower case.</param>
    public static string? Detect(string fileName, string extension, ReadOnlySpan<char> beginning) => extension switch
    {
        ".rdp" => RemoteDesktop,
        ".reg" when beginning.StartsWith("Windows Registry Editor", StringComparison.OrdinalIgnoreCase) || beginning.StartsWith("REGEDIT4", StringComparison.OrdinalIgnoreCase) => Registry,
        ".iqy" or ".oqy" or ".dqy" or ".rqy" or ".odc" => Query,
        ".library-ms" or ".searchconnector-ms" or ".search-ms" or ".settingcontent-ms" or ".scf" or ".theme" or ".website" or ".msc" or
            ".inf" or ".application" or ".appref-ms" or ".appinstaller" or ".jnlp" or ".vsto" or ".wsh" or
            // Lists of music are loaded like settings
            ".asx" or ".wax" or ".wvx" or ".m3u" or ".m3u8" or ".pls" or ".wpl" or ".xspf" => Settings,
        ".slk" => Sylk,
        // Excel goes by these letters whatever the name of the spreadsheet is
        ".csv" or ".tsv" or ".xls" or ".xlsx" or ".txt" when beginning.StartsWith("ID;P", StringComparison.Ordinal) => Sylk,
        ".csv" or ".tsv" => Table,
        ".xls" or ".xlt" when !beginning.StartsWith("<?xml") && !WholePage().IsMatch(beginning) => Table,
        ".ini" when fileName.TrimEnd(' ', '.').EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase) => Settings,
        _ => null
    };

    /// <param name="extension">In lower case.</param>
    public static OfficeContents Read(string type, string extension, string text, AnalysisBudget budget)
    {
        var listing = new StringBuilder();
        var notes = new List<string>();
        text = text.Contains('\r', StringComparison.Ordinal) ? text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n') : text;
        var gap = type switch
        {
            RemoteDesktop => ReadConnection(text, listing, notes, budget),
            Registry => ReadRegistry(text, listing, notes, budget),
            Query => ReadQuery(text, listing, budget),
            Table => ReadCells(text, listing),
            Sylk => ReadSylk(text, listing, budget),
            _ => ReadSettings(extension, text, listing, notes, budget)
        };
        var cells = type is Table or Sylk ? PutTogether(type, text, listing) : null;
        return OfficeContents.None with
        {
            Listing = listing.ToString(),
            Notes = notes,
            Text = cells,
            Gap = budget.IsOutOfTime ? TooLong : gap ?? OfficeText.GapOf(listing.ToString()),

            // Excel takes a table of a web page for one of its own when the name says so, and loads the pictures in it
            HoldsPage = type == Table && extension is ".xls" or ".xlt" && PageElement().IsMatch(text)
        };
    }

    private const string TooLong = $"The file is too long to be read completely, so something in it {AnalysisGap.Marker}.";

    public const string OnAnotherComputer = $"The file opens something on another computer, so what that is {AnalysisGap.Marker}.";

    private static string? ReadConnection(string text, StringBuilder listing, List<string> notes, AnalysisBudget budget)
    {
        // name:type:value
        var settings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var parts in text.Split('\n').Select(line => line.Trim().Split(':', 3)).Where(parts => parts.Length == 3))
        {
            settings[parts[0]] = parts[2].Trim();
        }

        var computers = new[] { "full address", "alternate full address" }.Select(name => settings.GetValueOrDefault(name, string.Empty)).Where(value => value.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (computers.Count == 0)
        {
            return $"The file does not name the computer it connects to, so what it opens {AnalysisGap.Marker}.";
        }

        notes.Add($"The file connects to the computer '{Shorten(string.Join("' or '", computers))}'.");
        var sharesDrives = settings.GetValueOrDefault("drivestoredirect", string.Empty).Length > 0 || settings.GetValueOrDefault("redirectdrives") == "1";
        foreach (var computer in computers.Where(c => sharesDrives && NetworkShare.IsExternal($@"\\{(c.Count(ch => ch == ':') == 1 ? c.Split(':')[0] : c)}\", budget.OwnDomains)))
        {
            listing.Append("remote desktop gets the drives: ").Append(ArchiveInspector.Printable(computer)).Append('\n');
        }

        return $"What the other computer shows {AnalysisGap.Marker}.";
    }

    private static string? ReadRegistry(string text, StringBuilder listing, List<string> notes, AnalysisBudget budget)
    {
        const int maxKey = 1000;
        var key = string.Empty;
        var startsPrograms = false;
        var count = 0;
        var listed = 0;
        foreach (var line in text.Split('\n').Select(l => l.Trim()))
        {
            if (line.StartsWith('['))
            {
                // No key of Windows is that long
                key = line[..Math.Min(line.Length, maxKey)];
                startsPrograms = StartsPrograms().IsMatch(key);
                continue;
            }

            if (line.Length == 0 || line[0] is not ('"' or '@') || line.IndexOf('=', StringComparison.Ordinal) is var equals && equals <= 0)
            {
                continue;
            }

            count++;
            if (listing.Length < MaxListed * MaxShown)
            {
                // The desktop and other programs load what a setting names. Whether they do is not known here.
                OfficeText.AddFormula(line[equals..].Replace(@"\\", @"\", StringComparison.Ordinal), listing);
            }

            if (listed < MaxListed && !line.EndsWith("=-", StringComparison.Ordinal) && (startsPrograms || StartsProgram().IsMatch(line) || WindowsProgram.IsStartedBy(line[equals..])))
            {
                listed++;
                listing.Append("registry command: ").Append(ArchiveInspector.Printable($"{key} {line[..Math.Min(line.Length, MaxShown)]}")).Append('\n');
            }

            if (budget.IsOutOfTime)
            {
                break;
            }
        }

        notes.Add($"The file changes {count:N0} settings in the registry of Windows.");
        return null;
    }

    private static string? ReadQuery(string text, StringBuilder listing, AnalysisBudget budget)
    {
        bool IsOrdinary(string address) => Uri.TryCreate(address, UriKind.Absolute, out var uri) &&
            (WellKnownDomains.IsInfrastructure(uri.SafeHost()) || WellKnownDomains.IsWithin(uri.SafeHost(), QueriesOfMicrosoft) || WellKnownDomains.IsWithin(uri.SafeHost(), budget.OwnDomains));
        foreach (var address in WebAddress().Matches(text).Where(m => !IsOrdinary(m.Value)).Take(MaxListed))
        {
            listing.Append("external query: ").Append(ArchiveInspector.Printable(address.Value)).Append('\n');
        }

        return $"Excel gets the content from somewhere else, so what it is {AnalysisGap.Marker}.";
    }

    /// <summary>One cell or setting on each line. Macros of Excel 4.0 work in this format, too, without a warning in old versions.</summary>
    private static string? ReadSylk(string text, StringBuilder listing, AnalysisBudget budget)
    {
        foreach (var line in text.Split('\n').Select(l => l.Trim()))
        {
            if (line.StartsWith("O;", StringComparison.Ordinal) && line.Contains(";E", StringComparison.Ordinal))
            {
                listing.Append(LegacyOffice.MacroSheet).Append('\n');
            }
            else if (line.StartsWith("C;", StringComparison.Ordinal) && line.IndexOf(";E", StringComparison.Ordinal) is var formula and > 0)
            {
                OfficeText.AddFormula(line[(formula + 2)..], listing);
            }

            if (budget.IsOutOfTime)
            {
                break;
            }
        }

        // Excel shows a table after all when the rest is not in this format
        return ReadCells(text, listing);
    }

    /// <summary>
    /// The table with the texts that its formulas put together, as in "https://sign-in" &amp; ".example/a". Null when there are none.
    /// </summary>
    private static string? PutTogether(string type, string text, StringBuilder listing)
    {
        var isChanged = false;
        string Read(string formula)
        {
            var (joined, hidesSite) = SpreadsheetFormula.Read(formula);
            listing.Append(hidesSite ? OfficeText.UnknownSite : string.Empty);
            isChanged = true;
            return $"\n{joined}\n";
        }

        static bool Joins(string formula) => formula.Length < MaxCell && formula.Contains("://", StringComparison.Ordinal) && formula.Contains('"', StringComparison.Ordinal) &&
            (formula.Contains('&', StringComparison.Ordinal) || formula.Contains("CONCAT", StringComparison.OrdinalIgnoreCase));
        var result = type == Sylk
            // A semicolon in a formula is written twice
            ? string.Join('\n', text.Split('\n').Select(line => line.IndexOf(";E", StringComparison.Ordinal) is var start and > 0 && Joins(line) ? line[..start] + Read(line[(start + 2)..].Replace(";;", ";", StringComparison.Ordinal)) : line))
            : CalculatedCell().Replace(text, cell => !Joins(cell.Value) || !BeginsAsFormula().IsMatch(cell.Value) ? cell.Value
                // So is a quotation mark, when the whole cell is in them
                : Read(cell.Value.TrimStart() is ['"', .. var quoted] ? quoted.Replace("\"\"", "\"", StringComparison.Ordinal) : cell.Value));
        return isChanged ? result : null;
    }

    /// <summary>Excel calculates the cells of a text file that begin like a formula.</summary>
    public static string? ReadCells(string text, StringBuilder listing)
    {
        foreach (Match cell in CalculatedCell().Matches(text).Where(c => c.Value.Contains('|', StringComparison.Ordinal) || NetworkShare.InText().IsMatch(c.Value) || LoadingFunction().IsMatch(c.Value)).Take(MaxListed))
        {
            OfficeText.AddFormula(cell.Value, listing);
            if (WebAddress().Match(cell.Value) is { Success: true } address && LoadingFunction().IsMatch(cell.Value))
            {
                listing.Append("external query: ").Append(ArchiveInspector.Printable(address.Value)).Append('\n');
            }
        }

        return null;
    }

    private static string? ReadSettings(string extension, string text, StringBuilder listing, List<string> notes, AnalysisBudget budget)
    {
        // In XML, any sign can be written as a number
        var xml = OfficeText.IsMarkup(Encoding.UTF8.GetBytes(text[..Math.Min(text.Length, 100)])) ? XmlText.Read(Encoding.UTF8.GetBytes(WithoutDeclaration().Replace(text, string.Empty))).Text : null;
        var values = xml is null ? null : XmlText.Values(xml);
        var isDamaged = values is null && text.AsSpan().TrimStart().StartsWith("<", StringComparison.Ordinal);

        // A picture or a name from another computer is loaded, too, although it starts nothing
        // As a whole value, it can also be written with two ordinary slashes.
        var opensShare = NetworkShare.Add(
            NetworkShare.InText().Matches(values ?? text).Select(m => m.Value).Concat((values ?? SettingName().Replace(text, "\n")).Split('\n').Select(v => v.TrimStart(' ', '\t', '@', '"')).Where(v => v.StartsWith("//", StringComparison.Ordinal))),
            budget.OwnDomains, listing);
        var web = WebAddress().Matches(values ?? text).Select(m => m.Value).Distinct(StringComparer.Ordinal).Where(a => Uri.TryCreate(a, UriKind.Absolute, out var uri) && !WellKnownDomains.HasOnlyOwnContent(uri.SafeHost()) && !WellKnownDomains.IsWithin(uri.SafeHost(), FoldersOfMicrosoft)).Take(MaxListed).ToList();
        if (extension is ".library-ms" or ".searchconnector-ms" or ".search-ms")
        {
            // Explorer shows the files of the attacker as if they were in a folder of this computer
            foreach (var address in web.Where(a => !WellKnownDomains.IsWithin(new Uri(a).SafeHost(), budget.OwnDomains)))
            {
                listing.Append(NetworkShare.Listed).Append(ArchiveInspector.Printable(address)).Append('\n');
            }
        }

        // Almost all of these describe a driver and name the files of it
        var isSetup = extension == ".inf" && (SetupCommand().IsMatch(text) || SetupAtSignIn().IsMatch(text));
        if (extension == ".inf" && !isSetup)
        {
            return opensShare ? OnAnotherComputer : null;
        }

        var started = (values is null ? null : XmlText.Values(xml!, withIcons: false)) ?? SettingName().Replace(SettingWithoutProgram().Replace(text, string.Empty), "\n");
        var commands = started.Split('\n').Select(v => v.Trim()).Where(v => v.Length > 3).Distinct(StringComparer.Ordinal).ToList();
        foreach (var command in commands.Where(v => WindowsProgram.IsStartedBy(v) || ScriptAddress().IsMatch(v) || LoadedScript().IsMatch(v)).Take(MaxListed))
        {
            listing.Append(Command).Append(Shorten(command)).Append('\n');
        }

        var isInstaller = extension is ".application" or ".appref-ms" or ".appinstaller" or ".jnlp" or ".vsto";
        if (isInstaller && web.Count > 0)
        {
            notes.Add($"The file installs a program from '{Shorten(web[0])}'.");
        }

        return isInstaller || isSetup || commands.Any(WindowsProgram.IsNamedIn) ? $"The file starts a program that is not part of it, so what that does {AnalysisGap.Marker}."
            : opensShare || (web.Count > 0 && extension is ".library-ms" or ".searchconnector-ms" or ".search-ms") ? OnAnotherComputer
            : isDamaged ? $"The file is damaged, so something in it {AnalysisGap.Marker}."
            : null;
    }

    private static string Shorten(string value) => ArchiveInspector.Printable(value.Length > MaxShown ? $"{value[..(MaxShown - 1)]}…" : value);

    /// <summary>Keys with programs that are started, and settings that switch off a protection.</summary>
    [GeneratedRegex(@"\\shell\\[^\\\]]{1,60}\\command\b|\\CurrentVersion\\(?:Policies\\Explorer\\)?Run(?:Once|Services)?(?:Ex)?\b|\\Image File Execution Options\\|\\Winlogon\b|\\InprocServer32\b|\\LocalServer32\b|\\Windows Defender\b|\\Active Setup\\Installed Components\\|\\AppCertDlls\b|\\ShellServiceObjects\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StartsPrograms();

    /// <summary>The same for single settings, in keys with many others.</summary>
    [GeneratedRegex(@"^""(?:AppInit_DLLs|UserInitMprLogonScript|AutoRun|Load|Run|ImagePath|BootExecute)""=(?:""[^""]|hex\()|^""SCRNSAVE\.EXE""=(?:hex\(|""(?!(?:(?:%SystemRoot%|%windir%|C:\\\\Windows)\\\\(?:system32|syswow64)\\\\)?[^\\/:%""]+""$)[^""])|^""EnableLUA""=dword:0+$|^""(?:VBAWarnings|AccessVBOM)""=dword:0*1$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StartsProgram();

    [GeneratedRegex(@"https?://[^\s""'<>]{4,2000}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WebAddress();

    /// <summary>Functions that send or get something. No one needs them in a list that is exchanged as text.</summary>
    /// <summary>With an equals sign, or with a function, a text or a cell behind another one. Notes often begin with one of these signs.</summary>
    [GeneratedRegex(@"^\s{0,20}""?(?:=(?![=\s])|[+\-@][=+\-@\s(]{0,20}(?:[A-Z_][\w.]{0,60}\(|""|\$?[A-Z]{1,3}\$?\d{1,7}\s{0,5}&|\d{1,20}\s{0,5}&))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BeginsAsFormula();

    [GeneratedRegex(@"\b(?:DDE|WEBSERVICE|IMAGE|IMPORT(?:XML|DATA|HTML|FEED|RANGE))\s*\(", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LoadingFunction();

    [GeneratedRegex(@"^[^=\n]{1,100}=", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex SettingName();

    /// <summary>A picture or a text in a program does not start it, and Windows has screen savers of its own.</summary>
    [GeneratedRegex(@"^[ \t]*(?:(?:Icon\w*|LocalizedResourceName|InfoTip|DisplayName|BrandImage|Logo)[ \t]*=[^\n]*|SCRNSAVE\.EXE[ \t]*=[ \t]*(?:(?:%SystemRoot%|%windir%|C:\\Windows)\\(?:system32|syswow64)\\)?(?:[^\\/:%\s""]+\.scr)?)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex SettingWithoutProgram();

    /// <summary>What makes a text a page of its own, whatever its name is.</summary>
    [GeneratedRegex(@"<(?:html|script|!doctype\s+html)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WholePage();

    [GeneratedRegex(@"<(?:table|t[dhr]|img|link|base|body|head|html|script|style|meta|i?frame|object|embed|a|form)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PageElement();

    [GeneratedRegex(@"^\s*<\?xml[^>]{0,200}>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WithoutDeclaration();

    [GeneratedRegex(@"\b(?:java|vb)script:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptAddress();

    /// <summary>What setup and a drive with a disk in it start.</summary>
    [GeneratedRegex(@"^[ \t]*""?(?:Run(?:Pre|Post)SetupCommands\w*|(?:Un)?RegisterOCXs\w*|open|shellexecute|shell\\[^=\n]{1,100}\\command)""?[ \t]*=", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex SetupCommand();

    [GeneratedRegex(@"^[^;\n]{0,300}\\CurrentVersion\\(?:Policies\\Explorer\\)?Run", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex SetupAtSignIn();

    /// <summary>The part of Windows that runs a script from an address.</summary>
    [GeneratedRegex(@"\bscrobj\.dll[ \t]*,[^,\n]{0,20},[ \t]*\S", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LoadedScript();

    /// <summary>
    /// The rest of a line behind the beginning of a formula, because it depends on the computer which sign ends the cell.
    /// In quotes, a cell can have several lines. Tables of a web page have an element around it.
    /// </summary>
    [GeneratedRegex(@"(?<=^|[,;\t])[ ]{0,20}""[=+\-@](?:[^""]|""""){1,20000}|(?<=^|[,;\t]|<t[dh][^<>\n]{0,500}>)[ ]{0,20}""?[=+\-@][^\n<]{1,20000}", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex CalculatedCell();
}
