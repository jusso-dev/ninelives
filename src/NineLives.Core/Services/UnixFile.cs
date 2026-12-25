using System.Buffers.Binary;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace NineLives.Core.Services;

/// <summary>
/// Reads files that make a Mac, a phone or Linux do something as soon as they are opened: run a command in a terminal,
/// open something on another computer or change the settings of the device. To everything else, they are notes.
/// </summary>
internal static partial class UnixFile
{
    public const string PropertyList = "Apple Property List";
    public const string AppleScript = "AppleScript";
    public const string DesktopEntry = "Linux Desktop Entry";

    /// <summary>The line for a profile that gives someone else a say in the device, which a rule looks for.</summary>
    public const string Profile = "profile takes over: ";

    private const int MaxListed = 20;
    private const int MaxShown = 300;
    private const int MaxValues = 50_000;
    private const int MaxDepth = 64;

    private static readonly Dictionary<string, (string Does, bool TakesOver)> Payloads = new(StringComparer.OrdinalIgnoreCase)
    {
        ["com.apple.mdm"] = ("lets a server manage the device", true),
        ["com.apple.vpn.managed"] = ("sends the traffic through a VPN", true),
        ["com.apple.vpn.managed.applayer"] = ("sends the traffic of apps through a VPN", true),
        ["com.apple.proxy.http.global"] = ("sends the traffic through a proxy", true),
        ["com.apple.dnsSettings.managed"] = ("lets a server answer which address a name has", true),
        ["com.apple.webcontent-filter"] = ("lets a filter see the visited pages", true),
        ["com.apple.relay.managed"] = ("sends the traffic through a relay", true),
        ["com.apple.security.root"] = ("adds a certificate authority", false),
        ["com.apple.security.pem"] = ("adds a certificate", false),
        ["com.apple.security.pkcs1"] = ("adds a certificate", false),
        ["com.apple.webClip.managed"] = ("puts a page on the home screen that looks like an app", false),
        ["com.apple.wifi.managed"] = ("adds a wireless network", false),
        ["com.apple.mail.managed"] = ("adds an email account", false),
        ["com.apple.eas.account"] = ("adds an Exchange account", false)
    };

    public static bool Is(string type) => type is PropertyList or AppleScript or DesktopEntry;

    /// <summary>Returns null for a file that only shows its text.</summary>
    /// <param name="extension">In lower case.</param>
    public static string? Detect(string extension, ReadOnlySpan<char> beginning) => extension switch
    {
        ".terminal" or ".webloc" or ".inetloc" or ".fileloc" or ".mobileconfig" => PropertyList,
        ".applescript" => AppleScript,
        ".desktop" => DesktopEntry,
        _ when beginning.StartsWith("<") && ListRoot().IsMatch(beginning) => PropertyList,
        _ => null
    };

    public static bool IsBinaryList(ReadOnlySpan<byte> content) => content.StartsWith("bplist"u8);

    /// <param name="extension">In lower case.</param>
    public static OfficeContents Read(string type, string extension, byte[] file, string text, AnalysisBudget budget) => type switch
    {
        AppleScript => ReadAppleScript(text),
        DesktopEntry => ReadDesktopEntry(text, budget),
        _ => ReadList(extension, file, text, budget)
    };

    private static OfficeContents ReadList(string extension, byte[] file, string text, AnalysisBudget budget)
    {
        var isBinary = IsBinaryList(file);
        var values = new List<(string Key, string Value)>();
        var isWhole = isBinary ? ReadBinary(file, values)
            : text.AsSpan().TrimStart("\uFEFF \t\r\n").StartsWith("<") ? ReadXml(file, values)
            : ReadOldList(text, values);
        var listing = new StringBuilder();
        var notes = new List<string>();
        var script = new StringBuilder();
        var gap = extension switch
        {
            ".terminal" => ReadTerminal(values, listing, script),
            ".webloc" or ".inetloc" or ".fileloc" => ReadLocation(values, listing, notes, budget),
            ".mobileconfig" => ReadProfile(values, listing, notes, budget),
            _ => ReadJob(values, notes, script)
        };
        return OfficeContents.None with
        {
            Listing = listing.ToString(),
            Notes = notes,
            Script = script.ToString(),

            // As it is, the file has an address of Apple in it, signs as numbers, and in the binary form no text at all
            Text = isWhole ? string.Join('\n', values.Select(v => $"{v.Key} = {v.Value}")) : null,
            Gap = !isWhole ? $"The file is damaged or too long to be read completely, so something in it {AnalysisGap.Marker}." : gap
        };
    }

    /// <summary>Terminal opens a window with these settings and runs the command in it.</summary>
    private static string? ReadTerminal(List<(string Key, string Value)> values, StringBuilder listing, StringBuilder script)
    {
        foreach (var command in ValuesOf(values, "CommandString").Take(MaxListed))
        {
            listing.Append(WindowsFile.Command).Append(Shorten(command)).Append('\n');
            script.Append(command).Append('\n');
        }

        return null;
    }

    private static string? ReadLocation(List<(string Key, string Value)> values, StringBuilder listing, List<string> notes, AnalysisBudget budget)
    {
        var addresses = ValuesOf(values, "URL").Take(MaxListed).ToList();
        if (addresses.Count == 0)
        {
            return $"The file does not name what it opens, so what that is {AnalysisGap.Marker}.";
        }

        string? gap = null;
        foreach (var address in addresses)
        {
            var scheme = address.Split(':')[0].ToLowerInvariant();
            if (scheme is "http" or "https" or "mailto" or "tel")
            {
                notes.Add($"The file opens '{Shorten(address)}'.");
                continue;
            }

            // A Mac mounts what is on another computer with these
            var share = scheme is "smb" or "afp" or "cifs" or "nfs" or "ftp" && ShareAddress().Match(address) is { Success: true } match ? $@"\\{match.Groups[1].Value}\{match.Groups[2].Value}" : address;
            if (NetworkShare.Add([share], budget.OwnDomains, listing))
            {
                gap = WindowsFile.OnAnotherComputer;
                continue;
            }

            if (scheme is "file" && StartsSomething().IsMatch(Uri.UnescapeDataString(address)))
            {
                listing.Append(WindowsFile.Command).Append(Shorten(address)).Append('\n');
            }

            notes.Add($"The file opens '{Shorten(address)}'.");
            gap ??= $"The file opens something that is not part of it, so what that is {AnalysisGap.Marker}.";
        }

        return gap;
    }

    private static string ReadProfile(List<(string Key, string Value)> values, StringBuilder listing, List<string> notes, AnalysisBudget budget)
    {
        var types = ValuesOf(values, "PayloadType").Distinct(StringComparer.OrdinalIgnoreCase).Where(Payloads.ContainsKey).ToList();
        if (types.Count > 0)
        {
            notes.Add($"The file changes the settings of an iPhone, an iPad or a Mac: it {string.Join(", ", types.Select(t => Payloads[t].Does).Distinct(StringComparer.Ordinal))}.");
        }

        // An organisation sends such files to its own people
        var servers = values.Where(v => ServerSetting().IsMatch(v.Key)).Select(v => v.Value.Trim()).Where(v => v.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var isOwn = servers.Count > 0 && servers.TrueForAll(s => WellKnownDomains.IsWithin(ServerOf(s), budget.OwnDomains));
        foreach (var type in types.Where(t => Payloads[t].TakesOver && !isOwn))
        {
            listing.Append(Profile).Append(Shorten($"{type} {string.Join(' ', servers)}")).Append('\n');
        }

        return $"The file changes settings of a device, and what these do {AnalysisGap.Marker}.";
    }

    /// <summary>In a certain folder, such a list makes macOS start a program at every sign-in.</summary>
    private static string? ReadJob(List<(string Key, string Value)> values, List<string> notes, StringBuilder script)
    {
        var command = string.Join(' ', ValuesOf(values, "ProgramArguments").DefaultIfEmpty(ValuesOf(values, "Program").FirstOrDefault() ?? string.Empty));
        if (command.Length == 0 || !values.Exists(v => v.Key == "Label"))
        {
            return null;
        }

        script.Append(command).Append('\n');
        if (OwnProgram().IsMatch(command) && !Interpreter().IsMatch(command))
        {
            return null;
        }

        notes.Add($"In the folder for it, the file makes macOS start '{Shorten(command)}'.");
        return $"The file starts a program that is not part of it, so what that does {AnalysisGap.Marker}.";
    }

    private static OfficeContents ReadAppleScript(string text)
    {
        // Texts can be put together from several, and a sign at the end continues a line
        var script = new StringBuilder();
        foreach (var statement in ShellStatement().Matches(LineContinuation().Replace(text, " ")).Take(MaxListed * 10))
        {
            script.AppendJoin(string.Empty, QuotedText().Matches(statement.Groups[1].Value).Select(m => Unescape(m.Groups[1].Value))).Append('\n');
        }

        return OfficeContents.None with { Script = script.ToString() };
    }

    private static OfficeContents ReadDesktopEntry(string text, AnalysisBudget budget)
    {
        var listing = new StringBuilder();
        var script = new StringBuilder();
        var settings = DesktopSetting().Matches(text).Select(m => (Key: m.Groups[1].Value, Value: Unescape(m.Groups[2].Value).Trim())).Where(s => s.Value.Length > 0).ToList();
        foreach (var (key, command) in settings.Where(s => !s.Key.Equals("URL", StringComparison.Ordinal)))
        {
            script.Append(command).Append('\n');
            if (Interpreter().IsMatch(command) && listing.Length < MaxListed * MaxShown)
            {
                listing.Append(WindowsFile.Command).Append(Shorten(command)).Append('\n');
            }
        }

        var opensShare = NetworkShare.Add(settings.Where(s => s.Key == "URL").Select(s => s.Value), budget.OwnDomains, listing);
        return OfficeContents.None with
        {
            Listing = listing.ToString(),
            Script = script.ToString(),
            Gap = script.Length > 0 ? $"The file starts a program that is not part of it, so what that does {AnalysisGap.Marker}." : opensShare ? WindowsFile.OnAnotherComputer : null
        };
    }

    private static IEnumerable<string> ValuesOf(List<(string Key, string Value)> values, string key) =>
        values.Where(v => v.Key == key && !string.IsNullOrWhiteSpace(v.Value)).Select(v => v.Value.Trim());

    private static string ServerOf(string address) => Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Host.Length > 0 ? uri.SafeHost() : address.Split(':')[0];

    private static bool ReadXml(byte[] file, List<(string Key, string Value)> values)
    {
        var xml = XmlText.Read(file);
        var key = string.Empty;
        var text = new StringBuilder();
        var end = XmlText.ForEach(xml.Text, reader =>
        {
            switch (reader.NodeType)
            {
                case XmlNodeType.Element:
                    text.Clear();
                    break;
                case XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace or XmlNodeType.Whitespace:
                    text.Append(reader.Value);
                    break;
                case XmlNodeType.EndElement when reader.LocalName == "key":
                    key = text.ToString();
                    break;
                case XmlNodeType.EndElement when reader.LocalName == "string":
                    values.Add((key, text.ToString()));
                    break;
            }

            return values.Count >= MaxValues;
        });
        return end == XmlEnd.Whole && xml.IsComplete && values.Count < MaxValues;
    }

    /// <summary>The form from before XML, which macOS still reads: { CommandString = "ls"; }</summary>
    private static bool ReadOldList(string text, List<(string Key, string Value)> values)
    {
        var (key, isValue, last) = (string.Empty, false, string.Empty);
        foreach (Match part in OldPart().Matches(text))
        {
            if (values.Count >= MaxValues)
            {
                break;
            }

            if (part.Value == "=")
            {
                (key, isValue) = (last, true);
            }
            else if (part.Groups["sign"].Success)
            {
                isValue &= part.Value is "(" or ",";
            }
            else if (part.Groups["text"].Success || part.Groups["word"].Success)
            {
                last = part.Groups["text"].Success ? Unescape(part.Groups["text"].Value) : part.Value;
                if (isValue)
                {
                    values.Add((key, last));
                }
            }
        }

        return values.Count is > 0 and < MaxValues;
    }

    /// <summary>The form that programs of Apple write. All objects are in one table and name each other by number.</summary>
    private static bool ReadBinary(ReadOnlySpan<byte> file, List<(string Key, string Value)> values)
    {
        const int trailerLength = 32;
        if (file.Length < trailerLength + 8)
        {
            return false;
        }

        var trailer = file[^trailerLength..];
        var list = new BinaryList(file, trailer[6], trailer[7], BinaryPrimitives.ReadUInt64BigEndian(trailer[8..]), BinaryPrimitives.ReadUInt64BigEndian(trailer[24..]));
        var visited = 0;
        return list.Read(BinaryPrimitives.ReadUInt64BigEndian(trailer[16..]), string.Empty, values, 0, ref visited);
    }

    private readonly ref struct BinaryList(ReadOnlySpan<byte> file, int offsetSize, int referenceSize, ulong count, ulong table)
    {
        private readonly ReadOnlySpan<byte> _file = file;

        /// <returns>False when something could not be read.</returns>
        public bool Read(ulong number, string key, List<(string Key, string Value)> values, int depth, ref int visited)
        {
            // An object can be named many times, and so can the one that names it
            if (depth > MaxDepth || ++visited > MaxValues || !TryFind(number, out var kind, out var length, out var at))
            {
                return false;
            }

            switch (kind)
            {
                case 0x5 or 0x6 or 0x7:
                    var size = kind == 0x6 ? length * 2 : length;
                    if (size > _file.Length - at)
                    {
                        return false;
                    }

                    var text = _file.Slice(at, (int)size);
                    values.Add((key, (kind == 0x6 ? Encoding.BigEndianUnicode : Encoding.UTF8).GetString(text)));
                    return true;
                case 0xA or 0xB or 0xC or 0xD:
                    var isWhole = true;
                    for (var i = 0L; i < length; i++)
                    {
                        var name = key;
                        var value = i;
                        if (kind == 0xD)
                        {
                            var names = new List<(string Key, string Value)>(1);
                            isWhole &= TryNumber(at + (i * referenceSize), referenceSize, out var nameAt) && Read(nameAt, string.Empty, names, depth + 1, ref visited);
                            name = names.Count == 1 ? names[0].Value : string.Empty;
                            value += length;
                        }

                        isWhole &= TryNumber(at + (value * referenceSize), referenceSize, out var reference) && Read(reference, name, values, depth + 1, ref visited);
                        if (visited > MaxValues)
                        {
                            return false;
                        }
                    }

                    return isWhole;
                default:
                    return true;
            }
        }

        private bool TryFind(ulong number, out int kind, out long length, out int at)
        {
            (kind, length, at) = (0, 0, 0);
            if (number >= count || number > int.MaxValue || table >= (ulong)_file.Length || !TryNumber((long)table + ((long)number * offsetSize), offsetSize, out var offset) || offset >= (ulong)_file.Length)
            {
                return false;
            }

            at = (int)offset;
            kind = _file[at] >> 4;
            length = _file[at] & 0xF;
            at++;
            if (length != 0xF || kind is 0 or 1 or 2 or 3 or 8)
            {
                return true;
            }

            // A longer length follows as a number of its own
            if (at >= _file.Length || _file[at] >> 4 != 1 || (_file[at] & 0xF) > 3)
            {
                return false;
            }

            var size = 1 << (_file[at] & 0xF);
            var isKnown = TryNumber(at + 1, size, out var longer) && longer <= (ulong)_file.Length;
            length = (long)longer;
            at += 1 + size;
            return isKnown && at <= _file.Length;
        }

        private bool TryNumber(long at, int size, out ulong number)
        {
            number = 0;
            if (size is < 1 or > 8 || at < 0 || at + size > _file.Length)
            {
                return false;
            }

            foreach (var part in _file.Slice((int)at, size))
            {
                number = (number << 8) | part;
            }

            return true;
        }
    }

    private static string Unescape(string text) => text.Contains('\\', StringComparison.Ordinal) ? Escape().Replace(text, m => m.Groups[1].Value switch { "n" or "r" => "\n", "t" => "\t", "s" => " ", var sign => sign }) : text;

    private static string Shorten(string value) => ArchiveInspector.Printable(value.Length > MaxShown ? $"{value[..(MaxShown - 1)]}…" : value);

    [GeneratedRegex(@"<!DOCTYPE\s+plist\b|<plist[\s>]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ListRoot();

    /// <summary>Programs of a Mac, and what is on a disk image or on another computer.</summary>
    [GeneratedRegex(@"\.(?:app|command|terminal|tool|sh|zsh|bash|scpt|scptd|applescript|workflow|action|pkg|mpkg|dmg|jar|jnlp|py|pl|rb|inetloc|fileloc|mobileconfig|prefpane|saver|osax|kext|plugin)/?(?:[?#]|$)|^file:/{0,3}(?:Volumes|Network|net|tmp|private/tmp)/", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StartsSomething();

    [GeneratedRegex(@"^[a-z]{3,4}:/*(?:[^/@\s]{0,200}@)?([^/:\s]{1,255})(?::[0-9]{1,5})?/*(.{0,300})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex ShareAddress();

    [GeneratedRegex(@"^(?:ServerURL|CheckInURL|RemoteAddress|ServerAddress(?:es)?|ProxyServer|ProxyPACURL|HostName|HTTP3RelayURL|HTTP2RelayURL)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ServerSetting();

    [GeneratedRegex(@"^(?:/System/|/usr/(?!local/)|/s?bin/|/Library/Apple/)", RegexOptions.CultureInvariant)]
    private static partial Regex OwnProgram();

    /// <summary>Programs that run what they are told.</summary>
    [GeneratedRegex(@"(?:^|[\s/""'=;|&(])(?:(?:ba|z|da|k|c|tc)?sh|osascript|python[0-9.]{0,5}|perl|ruby|node|php|env|curl|wget|nc|ncat|base64|xxd|open)(?=$|[\s""';|&)])", RegexOptions.CultureInvariant)]
    private static partial Regex Interpreter();

    [GeneratedRegex(@"\bdo\s+shell\s+script\b([^\n]{0,20000})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ShellStatement();

    [GeneratedRegex(@"¬[ \t]*\n", RegexOptions.CultureInvariant)]
    private static partial Regex LineContinuation();

    [GeneratedRegex(@"""((?>(?:[^""\\]|\\.)*))(?:""|\\?\z)", RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex QuotedText();

    [GeneratedRegex(@"^[ \t]*(Exec|TryExec|URL)(?:\[[^\]\n]{0,20}\])?[ \t]*=([^\r\n]*)", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex DesktopSetting();

    /// <summary>A text, a comment, a sign or a word.</summary>
    [GeneratedRegex(@"""(?<text>(?>(?:[^""\\]|\\.)*))(?:""|\\?\z)|//[^\n]*|/\*(?>(?:[^*]|\*(?!/))*)(?:\*/|\z)|(?<sign>[={};(),])|(?<word>[^\s""={};(),]+)", RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex OldPart();

    [GeneratedRegex(@"\\(.)", RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex Escape();
}
