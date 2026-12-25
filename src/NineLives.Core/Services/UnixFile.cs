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

    /// <summary>Returns null for a file that only shows its text. The programs go by the name, whatever a file begins with.</summary>
    /// <param name="extension">In lower case.</param>
    public static string? Detect(string extension) => extension switch
    {
        ".plist" or ".mobileconfig" or ".terminal" or ".term" or ".wflow" or ".webarchive" or ".textclipping" => PropertyList,
        _ when IsLocation(extension) => PropertyList,
        ".applescript" => AppleScript,
        ".desktop" or ".directory" => DesktopEntry,
        _ => null
    };

    /// <summary>Addresses that Finder, Mail and other programs save as a file.</summary>
    private static bool IsLocation(string extension) => extension is ".webloc" or ".inetloc" or ".fileloc" or ".afploc" or ".ftploc" or ".atloc" or ".nslloc" or ".vncloc" or ".mailloc";

    public static bool IsOnlyALink(string type, string extension) => type == DesktopEntry || (type == PropertyList && IsLocation(extension));

    public static bool IsBinaryList(ReadOnlySpan<byte> content) => content.StartsWith("bplist"u8);

    /// <summary>What a list has in it, without the numbers and dates.</summary>
    private sealed class ListContents
    {
        // The parts of a list can be named many times, so a small file can stand for gigabytes
        private const int MaxSize = 4 * 1024 * 1024;
        private int _size;

        public List<(string Key, string Value)> Values { get; } = [];

        public List<(string Name, byte[] Content)> Files { get; } = [];

        public bool HasMoreFiles { get; private set; }

        public bool IsFull => Values.Count >= MaxValues || _size > MaxSize;

        public void Add(string key, string value)
        {
            // Each value is written with its key, which a list of values names only once
            _size += key.Length + value.Length;
            Values.Add((key, value));
        }

        /// <param name="parent">The setting that the data is a part of. Safari keeps a page and its pictures like that.</param>
        public void Add(string parent, string key, ReadOnlySpan<byte> data)
        {
            const int maxFiles = 200;
            _size += data.Length;

            // Colours, and checksums, of which the signature of an app has thousands. No document is that short.
            const int maxChecksum = 64;
            if (data.Length <= maxChecksum || IsFull)
            {
                return;
            }

            HasMoreFiles |= Files.Count == maxFiles;
            if (!HasMoreFiles)
            {
                Files.Add((key == "WebResourceData" && parent == "WebMainResource" ? "page.html" : "data in the list", data.ToArray()));
            }
        }
    }

    /// <param name="extension">In lower case.</param>
    public static OfficeContents Read(string type, string extension, byte[] file, string text, AnalysisBudget budget) => type switch
    {
        AppleScript => ReadAppleScript(text),
        DesktopEntry => ReadDesktopEntry(text, budget),
        _ => ReadList(extension, file, text, budget)
    };

    private static OfficeContents ReadList(string extension, byte[] file, string text, AnalysisBudget budget)
    {
        var contents = new ListContents();
        var isWhole = IsBinaryList(file) ? ReadBinary(file, contents)
            : text.AsSpan().TrimStart("\uFEFF \t\r\n").StartsWith("<") ? ReadXml(file, contents)
            : ReadOldList(text, contents);
        var values = contents.Values;
        var listing = new StringBuilder();
        var notes = new List<string>();
        var script = new StringBuilder();
        var gap = extension is ".terminal" or ".term" ? ReadTerminal(values, listing, script)
            : IsLocation(extension) ? ReadLocation([.. ValuesOf(values, "URL")], listing, notes, budget)

            // A phone goes by what the server says about the file, and not by its name
            : extension == ".mobileconfig" || ValuesOf(values, "PayloadType").Any(type => type == "Configuration" || Payloads.ContainsKey(type)) ? ReadProfile(values, listing, notes, budget)
            : extension == ".wflow" ? ReadWorkflow(values, script)
            : ReadJob(values, notes, script);
        return OfficeContents.None with
        {
            Listing = listing.ToString(),
            Notes = notes,
            Script = script.ToString(),

            // As it is, the file has an address of Apple in it, signs as numbers, and in the binary form no text at all
            Text = isWhole ? string.Join('\n', values.Select(v => $"{v.Key} = {v.Value}")) : null,
            Files = [.. contents.Files.Select(f => (f.Name, (Func<Stream>?)(() => new MemoryStream(f.Content, writable: false))))],
            Gap = !isWhole || contents.HasMoreFiles ? $"The file is damaged or too long to be read completely, so something in it {AnalysisGap.Marker}." : gap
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

    private static string? ReadLocation(List<string> addresses, StringBuilder listing, List<string> notes, AnalysisBudget budget)
    {
        if (addresses.Count == 0)
        {
            return $"The file does not name what it opens, so what that is {AnalysisGap.Marker}.";
        }

        // When there are several, the last one counts, so all of them are looked at
        var shares = new List<string>();
        var others = 0;
        foreach (var address in addresses.Distinct(StringComparer.Ordinal))
        {
            var scheme = address.Split(':')[0].ToLowerInvariant();
            var isShare = scheme is "smb" or "afp" or "cifs" or "nfs" or "ftp" or "ftps" or "sftp" or "dav" or "davs" && ShareAddress().IsMatch(address);
            shares.Add(isShare ? ShareAddress().Replace(address, @"\\$1\$2") : address);
            isShare |= NetworkShare.IsShare(address);
            others += isShare || scheme is "http" or "https" or "mailto" or "tel" ? 0 : 1;
            if (notes.Count < MaxListed)
            {
                notes.Add($"The file opens '{Shorten(address)}'.");
            }

            if (!isShare && scheme is "file" && listing.Length < MaxListed * MaxShown && StartsSomething().IsMatch(Uri.UnescapeDataString(address)))
            {
                listing.Append(WindowsFile.Command).Append(Shorten(address)).Append('\n');
            }
        }

        return NetworkShare.Add(shares, budget.OwnDomains, listing) ? WindowsFile.OnAnotherComputer
            : others > 0 ? $"The file opens something that is not part of it, so what that is {AnalysisGap.Marker}."
            : null;
    }

    private static string ReadProfile(List<(string Key, string Value)> values, StringBuilder listing, List<string> notes, AnalysisBudget budget)
    {
        var types = ValuesOf(values, "PayloadType").Distinct(StringComparer.OrdinalIgnoreCase).Where(Payloads.ContainsKey).ToList();
        if (types.Count > 0)
        {
            notes.Add($"The file changes the settings of an iPhone, an iPad or a Mac: it {string.Join(", ", types.Select(t => Payloads[t].Does).Distinct(StringComparer.Ordinal))}.");
        }

        // An organisation sends such files to its own people
        var servers = values.Where(v => ServerSetting().IsMatch(v.Key)).Select(v => v.Value.Trim()).Where(v => v.Contains('.', StringComparison.Ordinal) || v.Contains(':', StringComparison.Ordinal)).Where(v => !v.StartsWith("com.apple.", StringComparison.Ordinal)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var isOwn = servers.Count > 0 && servers.TrueForAll(s => WellKnownDomains.IsWithin(ServerOf(s), budget.OwnDomains));
        foreach (var type in types.Where(t => Payloads[t].TakesOver && !isOwn))
        {
            listing.Append(Profile).Append(Shorten($"{type} {string.Join(' ', servers.Take(MaxListed))}")).Append('\n');
        }

        return $"The file changes settings of a device, and what these do {AnalysisGap.Marker}.";
    }

    /// <summary>The steps of Automator, which can be a service, a part of the calendar or a program of its own.</summary>
    private static string ReadWorkflow(List<(string Key, string Value)> values, StringBuilder script)
    {
        script.AppendJoin('\n', values.Where(v => v.Key is "COMMAND_STRING" or "source").Select(v => v.Value).Take(MaxListed * 10));
        return $"The file has steps in it that a Mac carries out, and what these do {AnalysisGap.Marker}.";
    }

    /// <summary>In a certain folder, such a list makes macOS start a program at every sign-in.</summary>
    private static string? ReadJob(List<(string Key, string Value)> values, List<string> notes, StringBuilder script)
    {
        // With both, the first one says what is started, and the arguments begin with a name for it
        var programs = ValuesOf(values, "Program").Concat(ValuesOf(values, "BundleProgram")).ToList();
        var arguments = ValuesOf(values, "ProgramArguments").ToList();
        if (programs.Count + arguments.Count == 0)
        {
            return null;
        }

        var command = string.Join(' ', programs.Count > 0 ? programs.Concat(arguments.Skip(1)) : arguments);
        script.Append(command).Append('\n');
        if (programs.Concat(arguments.Where((argument, i) => i == 0 ? programs.Count == 0 : PathInArgument().IsMatch(argument))).All(IsPartOfSystem))
        {
            return null;
        }

        notes.Add($"In the folder for it, the file makes macOS start '{Shorten(command)}'.");
        return $"The file starts a program that is not part of it, so what that does {AnalysisGap.Marker}.";

        static bool IsPartOfSystem(string path) => OwnProgram().IsMatch(path) && !path.Contains("/..", StringComparison.Ordinal) && !Interpreter().IsMatch(path);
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

        // KDE runs what is in brackets behind a dollar sign when it looks for the picture of a file with such a setting
        foreach (var command in ExpandedSetting().Matches(text).Select(m => m.Groups[1].Value).Take(MaxListed))
        {
            script.Append(command).Append('\n');
            listing.Append(WindowsFile.Command).Append(Shorten(command)).Append('\n');
        }

        var notes = new List<string>();
        var addresses = settings.Where(s => s.Key == "URL").Select(s => s.Value).ToList();
        var gap = addresses.Count == 0 ? null : ReadLocation(addresses, listing, notes, budget);
        return OfficeContents.None with
        {
            Listing = listing.ToString(),
            Notes = notes,
            Script = script.ToString(),
            Gap = script.Length > 0 ? $"The file starts a program that is not part of it, so what that does {AnalysisGap.Marker}." : gap
        };
    }

    private static IEnumerable<string> ValuesOf(List<(string Key, string Value)> values, string key) =>
        values.Where(v => v.Key == key && !string.IsNullOrWhiteSpace(v.Value)).Select(v => v.Value.Trim());

    private static string ServerOf(string address) => Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Host.Length > 0 ? uri.SafeHost() : address.Split(':')[0];

    private static bool ReadXml(byte[] file, ListContents contents)
    {
        var xml = XmlText.Read(file);
        var (key, isReadable) = (string.Empty, true);
        var text = new StringBuilder();
        var parents = new Stack<string>();
        var end = XmlText.ForEach(xml.Text, reader =>
        {
            switch (reader.NodeType)
            {
                case XmlNodeType.Element:
                    text.Clear();
                    if (reader.LocalName == "dict" && !reader.IsEmptyElement)
                    {
                        parents.Push(key);
                    }

                    break;
                case XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace or XmlNodeType.Whitespace:
                    text.Append(reader.Value);
                    break;
                case XmlNodeType.EndElement when reader.LocalName == "key":
                    key = text.ToString();
                    break;
                case XmlNodeType.EndElement when reader.LocalName == "string":
                    contents.Add(key, text.ToString());
                    break;
                case XmlNodeType.EndElement when reader.LocalName == "data":
                    var data = new byte[text.Length];
                    isReadable &= Convert.TryFromBase64String(text.ToString(), data, out var length);
                    contents.Add(parents.Count > 0 ? parents.Peek() : string.Empty, key, data.AsSpan(0, length));
                    break;
                case XmlNodeType.EndElement when reader.LocalName == "dict":
                    key = parents.Count > 0 ? parents.Pop() : string.Empty;
                    break;
            }

            return contents.IsFull;
        });
        return end == XmlEnd.Whole && xml.IsComplete && isReadable && !contents.IsFull;
    }

    /// <summary>The form from before XML, which macOS still reads: { CommandString = "ls"; }</summary>
    private static bool ReadOldList(string text, ListContents contents)
    {
        var (key, isValue, last) = (string.Empty, false, string.Empty);
        foreach (Match part in OldPart().Matches(text))
        {
            if (contents.IsFull)
            {
                return false;
            }

            if (part.Value == "=")
            {
                (key, isValue) = (last, true);
            }
            else if (part.Groups["sign"].Success)
            {
                isValue &= part.Value is "(" or ",";
            }
            else if (part.Groups["data"].Success)
            {
                var digits = string.Concat(part.Groups["data"].Value.Where(char.IsAsciiHexDigit));
                contents.Add(string.Empty, key, Convert.FromHexString(digits.AsSpan(0, digits.Length / 2 * 2)));
            }
            else if (part.Groups["text"].Success || part.Groups["word"].Success)
            {
                last = part.Groups["text"].Success ? OldEscape().Replace(part.Groups["text"].Value, ReadOldEscape) : part.Value;
                if (isValue)
                {
                    contents.Add(key, last);
                }
            }
        }

        return contents.Values.Count > 0;
    }

    /// <summary>Any letter can be written as a number, in one of two ways.</summary>
    private static string ReadOldEscape(Match escape) =>
        escape.Groups["octal"].Success ? ((char)(Convert.ToInt32(escape.Groups["octal"].Value, 8) & 0xFF)).ToString()
        : escape.Groups["hex"].Success ? ((char)Convert.ToInt32(escape.Groups["hex"].Value, 16)).ToString()
        : escape.Value[1] switch { 'n' or 'r' => "\n", 't' => "\t", var sign => sign.ToString() };

    /// <summary>The form that programs of Apple write. All objects are in one table and name each other by number.</summary>
    private static bool ReadBinary(ReadOnlySpan<byte> file, ListContents contents)
    {
        const int trailerLength = 32;
        if (file.Length < trailerLength + 8)
        {
            return false;
        }

        var trailer = file[^trailerLength..];
        var list = new BinaryList(file, trailer[6], trailer[7], BinaryPrimitives.ReadUInt64BigEndian(trailer[8..]), BinaryPrimitives.ReadUInt64BigEndian(trailer[24..]));
        var visited = 0;
        return BinaryPrimitives.ReadUInt64BigEndian(trailer[8..]) <= (ulong)file.Length && list.Read(BinaryPrimitives.ReadUInt64BigEndian(trailer[16..]), string.Empty, string.Empty, contents, 0, ref visited);
    }

    private readonly ref struct BinaryList(ReadOnlySpan<byte> file, int offsetSize, int referenceSize, ulong count, ulong table)
    {
        private const int MaxVisited = 500_000;
        private const int MaxKey = 1000;
        private readonly ReadOnlySpan<byte> _file = file;

        /// <returns>False when something could not be read.</returns>
        public bool Read(ulong number, string parent, string key, ListContents contents, int depth, ref int visited)
        {
            // An object can be named many times, and so can the one that names it
            if (depth > MaxDepth || ++visited > MaxVisited || contents.IsFull || !TryFind(number, out var kind, out var length, out var at))
            {
                return false;
            }

            switch (kind)
            {
                case 0x4 when length <= _file.Length - at:
                    contents.Add(parent, key, _file.Slice(at, (int)length));
                    return true;
                case 0x5 or 0x6 or 0x7 when ReadText(kind, length, at, int.MaxValue) is { } text:
                    contents.Add(key, text);
                    return true;
                case 0xA or 0xB or 0xC or 0xD:
                    var isWhole = true;
                    for (var i = 0L; i < length; i++)
                    {
                        var name = key;
                        var value = i;
                        if (kind == 0xD)
                        {
                            // No setting has a name that long
                            var isName = TryNumber(at + (i * referenceSize), referenceSize, out var nameAt) & TryFind(nameAt, out var kindOfName, out var lengthOfName, out var startOfName);
                            var known = isName && kindOfName is 0x5 or 0x6 or 0x7 ? ReadText(kindOfName, lengthOfName, startOfName, MaxKey) : null;
                            isWhole &= known is not null;
                            name = known ?? string.Empty;
                            value += length;
                        }

                        isWhole &= TryNumber(at + (value * referenceSize), referenceSize, out var reference) && Read(reference, kind == 0xD ? key : parent, name, contents, depth + 1, ref visited);
                        if (visited > MaxVisited || contents.IsFull)
                        {
                            return false;
                        }
                    }

                    return isWhole;
                default:
                    return kind is 0x0 or 0x1 or 0x2 or 0x3 or 0x8;
            }
        }

        private string? ReadText(int kind, long length, int at, int maxLength)
        {
            var size = kind == 0x6 ? length * 2 : length;
            return size > _file.Length - at || length > maxLength ? null : (kind == 0x6 ? Encoding.BigEndianUnicode : Encoding.UTF8).GetString(_file.Slice(at, (int)size));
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

    /// <summary>Programs of a Mac, and what is on a disk image or on another computer.</summary>
    [GeneratedRegex(@"\.(?:app|command|terminal|term|tool|desktop|directory|appimage|run|sh|zsh|bash|scpt|scptd|applescript|workflow|action|pkg|mpkg|dmg|jar|jnlp|py|pl|rb|inetloc|fileloc|mobileconfig|prefpane|saver|osax|kext|plugin)/?(?:[?#]|$)|^file:/{0,3}(?:Volumes|Network|net|tmp|private/tmp)/", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StartsSomething();

    [GeneratedRegex(@"^[a-z]{3,5}:/*(?:[^/@\s]{0,200}@)?([^/:\s]{1,255})(?::[0-9]{1,5})?/*(.{0,300})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex ShareAddress();

    /// <summary>Settings with the name of a server have many names, and a payload can bring its own.</summary>
    [GeneratedRegex(@"^(?!Payload).*(?:Server|Host|Address|URL|Proxy|Remote|Gateway|Endpoint)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ServerSetting();

    /// <summary>Folders with programs that do one thing. What is in the folders for commands can start others.</summary>
    [GeneratedRegex(@"^(?:/System/(?!Volumes/)|/usr/(?:libexec|sbin|lib)/|/sbin/)(?!(?:.*/)?(?:installer|networksetup|spctl|profiles|scutil|sysadminctl|systemsetup|softwareupdate|dscl|security|launchctl)$)", RegexOptions.CultureInvariant)]
    private static partial Regex OwnProgram();

    [GeneratedRegex(@"(?:^|[=,:\s])(?:~|\.\.?)?/(?!/)", RegexOptions.CultureInvariant)]
    private static partial Regex PathInArgument();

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

    /// <summary>A setting of KDE whose value can have a command in it.</summary>
    [GeneratedRegex(@"^[ \t]*[\w-]{1,100}(?:\[[^\]\n]{0,20}\]){0,3}\[\$[^\]\n]{0,10}e[^\]\n]{0,10}\][ \t]*=[^\n]{0,1000}?(\$\([^\n]{1,2000})", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex ExpandedSetting();

    [GeneratedRegex(@"\\(?:(?<octal>[0-7]{1,3})|[Uu](?<hex>[0-9A-Fa-f]{1,4})|.)", RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex OldEscape();

    /// <summary>A text, data, a comment, a sign or a word.</summary>
    [GeneratedRegex(@"""(?<text>(?>(?:[^""\\]|\\.)*))(?:""|\\?\z)|'(?<text>(?>(?:[^'\\]|\\.)*))(?:'|\\?\z)|<(?<data>(?>[0-9A-Fa-f\s]*))>|//[^\n]*|/\*(?>(?:[^*]|\*(?!/))*)(?:\*/|\z)|(?<sign>[={};(),])|(?<word>[^\s""'={};(),]+)", RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex OldPart();

    [GeneratedRegex(@"\\(.)", RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex Escape();
}
