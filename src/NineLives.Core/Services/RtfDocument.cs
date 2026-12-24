using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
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
    private const int MaxText = 8 * 1024 * 1024;
    private const int MaxGroups = 10_000;
    private const int MaxObjects = 200;

    /// <summary>Data for Word itself, much of it in hexadecimal: themes, styles and pictures.</summary>
    private static readonly HashSet<string> Data = new(StringComparer.Ordinal)
        { "pict", "themedata", "colorschememapping", "datastore", "latentstyles", "datafield", "blipuid", "panose", "fontemb", "fontfile" };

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
        public int FallbackLength;

        /// <summary>Where the text of a link begins, or 0.</summary>
        public int LinkStart;
    }

    /// <summary>A long hexadecimal number.</summary>
    private sealed class ObjectDigits
    {
        public List<byte> Certain { get; } = [];

        /// <summary>With the digits in optional groups. Null while there are none.</summary>
        public List<byte>? All { get; private set; }

        /// <summary>There is something other than digits. Programs disagree about what it does to them, and Office never writes it.</summary>
        public bool IsInterrupted { get; set; }

        public void Add(ReadOnlySpan<byte> digits, bool isOptional)
        {
            if (isOptional)
            {
                All ??= [.. Certain];
            }
            else
            {
                Certain.AddRange(digits);
            }

            All?.AddRange(digits);
        }
    }

    /// <summary>Word looks at nothing but these five characters.</summary>
    public static bool IsRtf(ReadOnlySpan<byte> content) => content.TrimStart(" \t\r\n"u8).StartsWith("{\\rt"u8);

    public static OfficeContents Read(ReadOnlySpan<byte> content, AnalysisBudget budget)
    {
        var text = new StringBuilder();
        var listing = new StringBuilder();
        var pieces = new Dictionary<Target, StringBuilder> { [Target.Field] = new(), [Target.Template] = new(), [Target.ObjectClass] = new() };
        var objects = new List<ObjectDigits>();
        var links = new List<HtmlLink>();
        var linkTarget = string.Empty;
        var isUnclear = false;
        var groups = new Stack<Group>();
        var group = new Group { FallbackLength = 1 };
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
                case Target.Text when text.Length < MaxText:
                    text.Append(value);
                    break;
                case Target.Field or Target.Template or Target.ObjectClass when pieces[group.Target].Length < MaxText:
                    pieces[group.Target].Append(value);
                    break;
                case Target.ObjectData or Target.OptionalData when char.IsAsciiHexDigit(value):
                    objects[^1].Add([(byte)value], group.Target == Target.OptionalData);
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
                group.LinkStart = 0;
                Interrupt();
            }
            else if (current == '}')
            {
                toSkip = 0;
                if (group.IsStart && pieces.TryGetValue(group.Target, out var piece))
                {
                    linkTarget = group.Target == Target.Field && Hyperlink().Match(piece.ToString()) is { Success: true } link ? link.Groups[1].Value : linkTarget;
                    AddPiece(group.Target, piece, text, listing);
                }

                if (group.LinkStart > 0)
                {
                    links.Add(new HtmlLink(linkTarget, text.ToString(group.LinkStart, Math.Max(0, text.Length - group.LinkStart)).Trim()));
                }

                group = groups.TryPop(out var outer) ? outer : group;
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
                        objects.Add(new ObjectDigits());
                        Begin(Target.ObjectData);
                        break;
                    case "objdata":
                        isCutOff = true;
                        break;
                    case "objclass":
                        Begin(Target.ObjectClass);
                        break;
                    case "fldinst":
                        Begin(Target.Field);
                        break;
                    case "template":
                        Begin(Target.Template);
                        break;
                    case "bin":
                        var length = Math.Min(Math.Max(0, number), content.Length - i - 1);
                        isUnclear |= number > length || (length > 0 && group.Target is not (Target.Nothing or Target.ObjectData or Target.OptionalData));
                        if (group.Target is Target.ObjectData or Target.OptionalData)
                        {
                            objects[^1].Add(Encoding.ASCII.GetBytes(Convert.ToHexString(content.Slice(i + 1, length))), group.Target == Target.OptionalData);
                        }

                        i += length;
                        break;
                    case "fldrslt" when linkTarget.Length > 0:
                        group.LinkStart = Math.Max(1, text.Length);
                        break;
                    case "uc":
                        group.FallbackLength = Math.Clamp(number, 0, 100);
                        break;
                    case "u" when group.Target is not (Target.ObjectData or Target.OptionalData):
                        Show((char)(ushort)number);

                        // What readers show that do not know the character
                        toSkip = group.FallbackLength;
                        break;
                    case "par" or "line" or "tab" or "cell" or "row" or "sect" or "page":
                        Show('\n');
                        break;
                    default:
                        if (Data.Contains(word))
                        {
                            Begin(Target.Nothing);
                        }

                        break;
                }
            }
        }

        foreach (var (target, piece) in pieces)
        {
            AddPiece(target, piece, text, listing);
        }

        var files = new List<(string, Func<Stream>?)>();
        var isUnreadable = false;
        foreach (var digits in objects)
        {
            var found = ReadObjects(ToBytes(digits.Certain), listing);
            if (digits.All is not null)
            {
                found.AddRange(ReadObjects(ToBytes(digits.All), listing));
            }

            isUnreadable |= found.Count == 0;
            foreach (var (name, data) in found.DistinctBy(f => (f.Name, f.Content.Length)))
            {
                files.Add((name, () => new MemoryStream(data, writable: false)));
            }
        }

        budget.Take(text.Length);
        return OfficeContents.None with
        {
            Text = text.ToString(),
            Listing = listing.ToString(),
            Files = files,
            Links = links,
            Evasion = objects.Any(o => o.IsInterrupted) ? "The data of an embedded object is interrupted by commands or other text, which Word skips and Office never writes. That hides it from scanners." : null,
            Gap = isUnreadable || isUnclear || objects.Any(o => o.IsInterrupted) ? $"Parts of the document are written in an unusual way that not every program reads the same, so what they contain {AnalysisGap.Marker}."
                : isCutOff ? $"The document is too long to be read completely, so something in it {AnalysisGap.Marker}."
                : null
        };
    }

    private static void AddPiece(Target target, StringBuilder piece, StringBuilder text, StringBuilder listing)
    {
        var value = piece.ToString().Trim();
        text.Append('\n').Append(value).Append('\n');
        if (target == Target.Field)
        {
            OfficeText.AddField(piece, listing, text);
        }
        else if (target == Target.ObjectClass && value.Length > 0)
        {
            listing.Append("object class: ").Append(ArchiveInspector.Printable(value)).Append('\n');
        }
        else if (target == Target.Template && IsRemote(value))
        {
            listing.Append("external attachedTemplate: ").Append(ArchiveInspector.Printable(value)).Append('\n');
        }

        piece.Clear();
    }

    private static bool IsRemote(string address) => address.Contains("://", StringComparison.Ordinal) || address.StartsWith(@"\\", StringComparison.Ordinal);

    /// <summary>
    /// Reads the containers for objects from before OLE 2: a version, whether it is a link, three names and the data.
    /// Attackers damage them, because Word hardly looks at them, so a compound file is found without one, too.
    /// </summary>
    private static List<(string Name, byte[] Content)> ReadObjects(byte[] data, StringBuilder listing)
    {
        const string unnamed = "embedded object";
        const int linked = 1;
        const int embedded = 2;
        const int maxObjects = 20;
        var found = new List<(string, byte[])>();
        var at = 0;
        while (found.Count < maxObjects && at + 8 <= data.Length && BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at + 4)) is (linked or embedded) and var kind)
        {
            at += 8;
            if (ReadName() is not { } className || ReadName() is not { } topic || ReadName() is null)
            {
                break;
            }

            listing.Append("object class: ").Append(ArchiveInspector.Printable(className)).Append('\n');
            if (IsRemote(topic))
            {
                listing.Append("external oleObject: ").Append(ArchiveInspector.Printable(topic)).Append('\n');
            }

            var name = className.Length > 0 ? className : unnamed;
            if (kind == linked)
            {
                found.Add((name, Encoding.Latin1.GetBytes(topic)));
                continue;
            }

            if (at + 4 > data.Length)
            {
                break;
            }

            var length = (int)Math.Min(data.Length - at - 4, BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at)));
            var content = data[(at + 4)..(at + 4 + length)];
            at += 4 + length;
            if (className.Equals("Package", StringComparison.OrdinalIgnoreCase) && LegacyOffice.ReadPackedFile(content, 2) is var (packedName, packed) && packed is not null)
            {
                found.Add((packedName.Length > 0 ? packedName : unnamed, packed));
            }
            else if (content.Length > 0)
            {
                found.Add((name, FindCompoundFile(content) is var inner and > 0 ? content[inner..] : content));
            }
        }

        if (FindCompoundFile(data) is var start and >= 0 && !found.Any(f => f.Item2.AsSpan().StartsWith(data.AsSpan(start, 8))))
        {
            found.Add((unnamed, data[start..]));
        }

        return found;

        string? ReadName()
        {
            if (at + 4 > data.Length || BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at)) is var length && length > data.Length - at - 4)
            {
                return null;
            }

            var name = Encoding.Latin1.GetString(data, at + 4, (int)length).TrimEnd('\0');
            at += 4 + (int)length;
            return name;
        }
    }

    private static int FindCompoundFile(ReadOnlySpan<byte> data) => data.IndexOf((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);

    private static byte[] ToBytes(List<byte> digits)
    {
        var bytes = new byte[digits.Count / 2];
        Convert.FromHexString(CollectionsMarshal.AsSpan(digits)[..(bytes.Length * 2)], bytes, out _, out _);
        return bytes;
    }

    [GeneratedRegex(@"^\s*HYPERLINK\s+(?:\\[a-z]\s+)*""?([^""\s]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Hyperlink();
}
