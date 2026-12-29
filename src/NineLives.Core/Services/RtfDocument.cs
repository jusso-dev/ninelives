using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Reads a rich text document as Word reads it. Everything in it is text, so attackers can write the same thing in
/// countless ways: an embedded object is a long hexadecimal number that spaces, line breaks, commands and groups may
/// interrupt.
/// </summary>
internal static partial class RtfDocument
{
    private const int MaxText = 4 * 1024 * 1024;
    private const int MaxGroups = 10_000;
    private const int MaxObjects = 200;
    private const int MaxLinks = 2000;
    private const int MaxLinkText = 500;

    /// <summary>Data for Word itself, much of it in hexadecimal: themes, styles and pictures.</summary>
    private static readonly HashSet<string> Data = new(StringComparer.Ordinal)
        { "pict", "themedata", "colorschememapping", "datastore", "latentstyles", "datafield", "blipuid", "panose", "fontemb", "fontfile" };

    /// <summary>A reader does not see their text where it is in the file, such as the name of the author, or not at all.</summary>
    private static readonly HashSet<string> Aside = new(StringComparer.Ordinal)
    {
        "title", "subject", "author", "manager", "company", "operator", "category", "keywords", "comment", "doccomm", "hlinkbase", "propname", "staticval", "linkval",
        "atnid", "atnauthor", "bkmkstart", "bkmkend"
    };

    /// <summary>Their text is in another place on the page than the one around it.</summary>
    private static readonly HashSet<string> Apart = new(StringComparer.Ordinal)
        { "header", "headerl", "headerr", "headerf", "footer", "footerl", "footerr", "footerf", "footnote", "annotation", "shptxt" };

    private enum Target
    {
        Text,
        Nothing,
        Field,
        Template,
        ObjectClass,
        ObjectData,

        /// <summary>A part of an object that a reader may skip, because the document says that it is optional.</summary>
        OptionalData
    }

    private struct Group
    {
        public Target Target;
        public bool IsStart;

        /// <summary>Also for the groups in it.</summary>
        public bool IsAside;

        /// <summary>Written in the document, but not on the page.</summary>
        public bool IsUnseen;

        /// <summary>Where the text begins that is in another place, or 0.</summary>
        public int ApartStart;
        public int FallbackLength;

        /// <summary>The command of the field that this group belongs to, which can be inside the command of another one.</summary>
        public StringBuilder? Field;

        /// <summary>Where the field that was read last in this group leads to. Null when it is not a link.</summary>
        public string? LinkTarget;

        /// <summary>Where the text of a link begins, or -1.</summary>
        public int LinkStart;
    }

    /// <summary>Bytes that are written as hexadecimal digits, one by one.</summary>
    private sealed class HexBytes(IEnumerable<byte> bytes, int pending = -1)
    {
        private int _pending = pending;

        public List<byte> Bytes { get; } = [.. bytes];

        public HexBytes Copy() => new(Bytes, _pending);

        public void AddDigit(char digit)
        {
            var value = char.IsAsciiDigit(digit) ? digit - '0' : (digit | 0x20) - 'a' + 10;
            if (_pending >= 0)
            {
                Bytes.Add((byte)(_pending << 4 | value));
            }

            _pending = _pending >= 0 ? -1 : value;
        }

        public void AddRange(ReadOnlySpan<byte> bytes)
        {
            _pending = -1;
            Bytes.EnsureCapacity(Bytes.Count + bytes.Length);
            Bytes.AddRange(bytes);
        }

        public void DropPending() => _pending = -1;
    }

    private sealed class ObjectData
    {
        public HexBytes Certain { get; } = new([]);

        /// <summary>With what is in optional groups. Null while there is nothing in them.</summary>
        public HexBytes? All { get; private set; }

        /// <summary>There is something other than digits. Programs disagree about what it does to them, and Office never writes it.</summary>
        public bool IsInterrupted { get; set; }

        /// <summary>The buffers that something in an optional group, or outside one, belongs to.</summary>
        public IEnumerable<HexBytes> For(bool isOptional)
        {
            if (isOptional)
            {
                All ??= Certain.Copy();
                return [All];
            }

            return All is null ? [Certain] : [Certain, All];
        }
    }

    /// <summary>Word looks at nothing but these five characters.</summary>
    public static bool IsRtf(ReadOnlySpan<byte> content) => content.TrimStart(" \t\r\n"u8).StartsWith("{\\rt"u8);

    public static OfficeContents Read(ReadOnlySpan<byte> content, AnalysisBudget budget)
    {
        var text = new StringBuilder();
        var aside = new StringBuilder();

        // The text without what is hidden, from the first word on that is. Most documents hide nothing.
        StringBuilder? seen = null;
        var listing = new StringBuilder();

        // What the document does, apart from what it shows
        var commands = new StringBuilder();
        var pieces = new Dictionary<Target, StringBuilder> { [Target.Template] = new(), [Target.ObjectClass] = new() };
        var fieldLength = 0;
        var objects = new List<ObjectData>();
        var links = new List<HtmlLink>();
        var isUnclear = false;
        var groups = new Stack<Group>();
        var group = new Group { FallbackLength = 1, LinkStart = -1 };
        var toSkip = 0;
        var isCutOff = false;

        void Show(char value)
        {
            if (toSkip > 0)
            {
                toSkip--;
                return;
            }

            switch (group.Target)
            {
                case Target.Text when group.IsAside:
                    aside.Append(aside.Length < MaxText ? value : ' ');
                    isCutOff |= aside.Length >= MaxText;
                    aside.Length = Math.Min(aside.Length, MaxText);
                    break;
                case Target.Text when text.Length < MaxText:
                    text.Append(value);
                    if (!group.IsUnseen)
                    {
                        seen?.Append(value);
                    }

                    break;
                case Target.Field when fieldLength < MaxText:
                    fieldLength++;
                    group.Field!.Append(value);
                    break;
                case Target.Template or Target.ObjectClass when pieces[group.Target].Length < MaxText:
                    pieces[group.Target].Append(value);
                    break;
                case Target.ObjectData or Target.OptionalData when char.IsAsciiHexDigit(value):
                    foreach (var buffer in objects[^1].For(group.Target == Target.OptionalData))
                    {
                        buffer.AddDigit(value);
                    }

                    break;
                case Target.ObjectData or Target.OptionalData:
                    objects[^1].IsInterrupted |= value is not (' ' or '\t');
                    break;
                case Target.Nothing:
                    break;
                default:
                    isCutOff = true;
                    break;
            }
        }

        void Begin(Target target)
        {
            group.Target = target;
            group.IsStart = true;
        }

        void Interrupt()
        {
            if (group.Target is Target.ObjectData or Target.OptionalData)
            {
                objects[^1].IsInterrupted = true;
            }
        }

        for (var i = 0; i < content.Length; i++)
        {
            var current = (char)content[i];
            if (current == '{')
            {
                toSkip = 0;
                if (groups.Count >= MaxGroups)
                {
                    isCutOff = true;
                    break;
                }

                groups.Push(group);
                group.IsStart = false;
                group.ApartStart = 0;
                group.LinkStart = -1;
                Interrupt();
            }
            else if (current == '}')
            {
                toSkip = 0;
                var ended = group;
                group = groups.TryPop(out var outer) ? outer : group;
                if (ended.ApartStart > 0)
                {
                    // An empty one changes nothing, so it does not split an address either
                    text.Length -= text.Length == ended.ApartStart ? 1 : 0;
                    text.Append(text.Length >= ended.ApartStart ? "\n" : string.Empty);
                    seen?.Append('\n');
                }

                if (ended is { IsStart: true, Target: Target.Field })
                {
                    group.LinkTarget = Hyperlink().Match(ended.Field!.ToString()) is { Success: true } link ? link.Groups[1].Value : null;
                    AddPiece(Target.Field, ended.Field, commands, listing, budget);
                }
                else if (ended.IsStart && pieces.TryGetValue(ended.Target, out var piece))
                {
                    AddPiece(ended.Target, piece, commands, listing, budget);
                }

                if (ended.LinkTarget is null)
                {
                    // Another field has begun in the text of the link
                }
                else if (ended.LinkStart >= 0 && links.Count < MaxLinks)
                {
                    // An empty group behind it can have taken a sign away again
                    var from = Math.Min(ended.LinkStart, text.Length);
                    links.Add(new HtmlLink(ended.LinkTarget, text.ToString(from, Math.Min(MaxLinkText, text.Length - from)).Trim()));
                }
                else if (ended.LinkStart >= 0)
                {
                    isCutOff = true;
                }
            }
            else if (current != '\\' || i + 1 >= content.Length)
            {
                if (current is not ('\r' or '\n'))
                {
                    Show(current);
                }
            }
            else if (!char.IsAsciiLetter((char)content[++i]))
            {
                switch ((char)content[i])
                {
                    case '\'' when i + 2 < content.Length && byte.TryParse(content.Slice(i + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code):
                        i += 2;
                        Interrupt();
                        if (group.Target is Target.ObjectData)
                        {
                            // Word forgets the first half of a byte here
                            objects[^1].Certain.DropPending();
                        }

                        if (group.Target is not (Target.ObjectData or Target.OptionalData))
                        {
                            // The font decides about the character set. Whatever it is, a sign that is no letter ends an address.
                            Show(code < 0x80 || char.IsLetter((char)code) ? (char)code : ' ');
                        }

                        break;
                    case '*':
                        group.Target = group.Target == Target.ObjectData ? Target.OptionalData : group.Target;
                        break;
                    case '\r' or '\n':
                        Show('\n');
                        break;
                    case '~':
                        Show(' ');
                        break;
                    case '-' or '_' or ':' or '|':
                        break;
                    default:
                        Show((char)content[i]);
                        break;
                }
            }
            else
            {
                var start = i;
                while (i + 1 < content.Length && char.IsAsciiLetter((char)content[i + 1]))
                {
                    i++;
                }

                var word = Encoding.ASCII.GetString(content.Slice(start, Math.Min(i + 1 - start, 40)));
                var numberStart = i + 1;
                if (i + 1 < content.Length && content[i + 1] == '-')
                {
                    i++;
                }

                while (i + 1 < content.Length && char.IsAsciiDigit((char)content[i + 1]))
                {
                    i++;
                }

                if (word is not ("objdata" or "bin"))
                {
                    Interrupt();
                }

                var number = int.TryParse(content[numberStart..(i + 1)], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value) ? value : 0;
                if (i + 1 < content.Length && content[i + 1] == ' ')
                {
                    i++;
                }

                switch (word)
                {
                    case "objdata" when objects.Count < MaxObjects:
                        objects.Add(new ObjectData());
                        Begin(Target.ObjectData);
                        break;
                    case "objdata":
                        isCutOff = true;
                        break;
                    case "objclass":
                        Begin(Target.ObjectClass);
                        break;
                    case "field":
                        group.LinkTarget = null;
                        break;
                    case "fldinst":
                        Begin(Target.Field);
                        group.Field = new StringBuilder();
                        break;
                    case "template":
                        Begin(Target.Template);
                        break;
                    case "bin":
                        var length = Math.Min(Math.Max(0, number), content.Length - i - 1);
                        isUnclear |= number > length || (length > 0 && group.Target is not (Target.Nothing or Target.ObjectData or Target.OptionalData));
                        if (group.Target is Target.ObjectData or Target.OptionalData)
                        {
                            foreach (var buffer in objects[^1].For(group.Target == Target.OptionalData))
                            {
                                buffer.AddRange(content.Slice(i + 1, length));
                            }
                        }

                        i += length;
                        break;
                    case "fldrslt" when group.LinkTarget is not null:
                        group.LinkStart = text.Length;
                        break;
                    case "uc":
                        group.FallbackLength = Math.Clamp(number, 0, 100);
                        break;
                    case "u" when group.Target is not (Target.ObjectData or Target.OptionalData):
                        Show((char)(ushort)number);

                        // What readers show that do not know the character
                        toSkip = group.FallbackLength;
                        break;
                    case "v" or "deleted":
                        group.IsUnseen = number != 0 || numberStart >= content.Length || !char.IsAsciiDigit((char)content[numberStart]);
                        seen ??= group.IsUnseen ? new StringBuilder(text.ToString()) : null;
                        break;
                    case "plain":
                        group.IsUnseen = false;
                        break;
                    case "par" or "line" or "tab" or "cell" or "row" or "sect" or "page":
                        Show('\n');
                        break;
                    default:
                        if (group.Target == Target.Text && Aside.Contains(word))
                        {
                            group.IsAside = true;
                            Show('\n');
                        }
                        else if (group is { Target: Target.Text, IsAside: false, ApartStart: 0 } && Apart.Contains(word))
                        {
                            text.Append('\n');
                            seen?.Append('\n');
                            group.ApartStart = text.Length;
                        }

                        if (Data.Contains(word))
                        {
                            Begin(Target.Nothing);
                        }

                        break;
                }
            }
        }

        // What is still open at the end counts as well
        foreach (var open in groups.Prepend(group).Where(g => g is { IsStart: true, Target: Target.Field }))
        {
            AddPiece(Target.Field, open.Field!, commands, listing, budget);
        }

        foreach (var (target, piece) in pieces)
        {
            AddPiece(target, piece, commands, listing, budget);
        }

        var files = new List<(string, Func<Stream>?)>();
        var isUnreadable = false;
        foreach (var embedded in objects)
        {
            var found = ReadObjects(CollectionsMarshal.AsSpan(embedded.Certain.Bytes), listing, budget);
            if (embedded.All is not null)
            {
                found.AddRange(ReadObjects(CollectionsMarshal.AsSpan(embedded.All.Bytes), listing, budget));
            }

            isUnreadable |= found.Count == 0;
            foreach (var (name, data) in found.DistinctBy(f => (f.Name, Convert.ToHexString(SHA256.HashData(f.Content)))))
            {
                files.Add((name, ArchiveFiles.InMemory(data)));
            }
        }

        isCutOff |= text.Length >= MaxText;
        budget.Take(text.Length + aside.Length + commands.Length);
        return OfficeContents.None with
        {
            Text = text.Append('\n').Append(aside).Append('\n').Append(commands).ToString(),
            Shown = seen?.ToString(),
            Listing = listing.ToString(),
            Files = files,
            Links = links,
            Evasion = objects.Any(o => o.IsInterrupted) ? "The data of an embedded object is interrupted by commands or other text, which Word skips and Office never writes. That hides it from scanners." : null,
            Gap = isUnreadable || isUnclear || objects.Any(o => o.IsInterrupted) ? $"Parts of the document are written in an unusual way that not every program reads the same, so what they contain {AnalysisGap.Marker}."
                : isCutOff ? $"The document is too long to be read completely, so something in it {AnalysisGap.Marker}."
                : null
        };
    }

    private static void AddPiece(Target target, StringBuilder piece, StringBuilder commands, StringBuilder listing, AnalysisBudget budget)
    {
        var value = piece.ToString().Trim();
        if (value.Length > 0)
        {
            commands.Append(value).Append('\n');
        }

        if (target == Target.Field)
        {
            OfficeText.AddField(piece, listing, new StringBuilder());
        }
        else if (target == Target.ObjectClass && value.Length > 0)
        {
            listing.Append("object class: ").Append(ArchiveInspector.Printable(value)).Append('\n');
        }
        else if (target == Target.Template && value.Length > 0)
        {
            OfficeText.AddTarget("attachedTemplate", value, listing, budget);
        }

        piece.Clear();
    }

    /// <summary>True for an address on the web or on another computer.</summary>
    public static bool IsRemote(string address) =>
        (WebAddress().Match(address) is { Success: true } web && !web.Groups[1].Value.Equals("file", StringComparison.OrdinalIgnoreCase)) || NetworkShare.IsShare(address);

    /// <summary>
    /// Reads the containers for objects from before OLE 2: a version, whether it is a link, three names and the data.
    /// Attackers damage them, because Word hardly looks at them, so a compound file is found without one, too.
    /// </summary>
    private static List<(string Name, byte[] Content)> ReadObjects(ReadOnlySpan<byte> data, StringBuilder listing, AnalysisBudget budget)
    {
        const string unnamed = "embedded object";
        const int linked = 1;
        const int embedded = 2;
        const int maxObjects = 20;
        var found = new List<(string, byte[])>();
        var at = 0;
        while (found.Count < maxObjects && at + 8 <= data.Length && BinaryPrimitives.ReadUInt32LittleEndian(data[(at + 4)..]) is (linked or embedded) and var kind)
        {
            at += 8;
            if (ReadName(data, ref at) is not { } className || ReadName(data, ref at) is not { } topic || ReadName(data, ref at) is null)
            {
                break;
            }

            listing.Append("object class: ").Append(ArchiveInspector.Printable(className)).Append('\n');
            if (IsRemote(topic))
            {
                OfficeText.AddTarget("oleObject", topic, listing, budget);
            }

            var name = className.Length > 0 ? className : unnamed;
            if (kind == linked)
            {
                // The share that a letter for a drive stands for
                if (ReadName(data, ref at) is { } network && IsRemote(network))
                {
                    OfficeText.AddTarget("oleObject", network, listing, budget);
                }

                const int updateOptions = 8;
                at += updateOptions;
                found.Add((name, Encoding.Latin1.GetBytes(topic)));
                continue;
            }

            if (at + 4 > data.Length)
            {
                break;
            }

            var length = (int)Math.Min(data.Length - at - 4, BinaryPrimitives.ReadUInt32LittleEndian(data[at..]));
            var content = data.Slice(at + 4, length);
            at += 4 + length;
            if (className.Equals("Package", StringComparison.OrdinalIgnoreCase) && LegacyOffice.ReadPackedFile(content.ToArray(), 2, listing) is var (packedName, packed))
            {
                // Without a file in it, it is left out, which counts as unreadable
                if (packed is not null)
                {
                    found.Add((packedName.Length > 0 ? packedName : unnamed, packed));
                }
            }
            else if (content.Length > 0)
            {
                found.Add((name, content.ToArray()));
                if (FindCompoundFile(content) is var inner and > 0)
                {
                    found.Add((name, content[inner..].ToArray()));
                }
            }
        }

        if (FindCompoundFile(data) is var start and >= 0 && !found.Any(f => FindCompoundFile(f.Item2) == 0))
        {
            found.Add((unnamed, data[start..].ToArray()));
        }

        return found;
    }

    private static string? ReadName(ReadOnlySpan<byte> data, ref int at)
    {
        if (at + 4 > data.Length || BinaryPrimitives.ReadUInt32LittleEndian(data[at..]) is var length && length > data.Length - at - 4)
        {
            return null;
        }

        var name = Encoding.Latin1.GetString(data.Slice(at + 4, (int)length)).TrimEnd('\0');
        at += 4 + (int)length;
        return name;
    }

    private static int FindCompoundFile(ReadOnlySpan<byte> data) => data.IndexOf((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);

    /// <summary>The switches for a tip, a frame and a bookmark have a value of their own.</summary>
    [GeneratedRegex(@"^\s*HYPERLINK(?>\s+\\(?:[lot]\s+(?:""[^""]*""|[^""\s]+)|[a-km-np-su-z]))*\s+""?([^""\s\\][^""\s]*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Hyperlink();

    [GeneratedRegex(@"\b(\w{2,20}):[\\/]{2}", RegexOptions.CultureInvariant)]
    private static partial Regex WebAddress();
}
