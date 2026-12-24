using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Reads a rich text document as Word reads it. Everything in it is text, so attackers can write the same thing in
/// countless ways: an embedded object is a long hexadecimal number that spaces, line breaks, commands and groups may
/// interrupt.
/// </summary>
internal static class RtfDocument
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
    }

    /// <summary>Word looks at nothing but these five characters.</summary>
    public static bool IsRtf(ReadOnlySpan<byte> content) => content.TrimStart(" \t\r\n"u8).StartsWith("{\\rt"u8);

    public static OfficeContents Read(ReadOnlySpan<byte> content, AnalysisBudget budget)
    {
        var text = new StringBuilder();
        var listing = new StringBuilder();
        var pieces = new Dictionary<Target, StringBuilder> { [Target.Field] = new(), [Target.Template] = new(), [Target.ObjectClass] = new() };
        var objects = new List<(List<byte> Certain, List<byte> All)>();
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
                    objects[^1].All.Add((byte)value);
                    if (group.Target == Target.ObjectData)
                    {
                        objects[^1].Certain.Add((byte)value);
                    }

                    break;
                case Target.Nothing or Target.ObjectData or Target.OptionalData:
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
            }
            else if (current == '}')
            {
                toSkip = 0;
                if (group.IsStart && pieces.TryGetValue(group.Target, out var piece))
                {
                    AddPiece(group.Target, piece, text, listing);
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
                        // In an object, this is neither a digit nor two of them
                        i += 2;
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

                var number = int.TryParse(content[numberStart..(i + 1)], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value) ? value : 0;
                if (i + 1 < content.Length && content[i + 1] == ' ')
                {
                    i++;
                }

                switch (word)
                {
                    case "objdata" when objects.Count < MaxObjects:
                        objects.Add(([], []));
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
                    case "bin" when group.Target is Target.Nothing or Target.ObjectData or Target.OptionalData:
                        var length = Math.Min(Math.Max(0, number), content.Length - i - 1);
                        isCutOff |= number > length;
                        if (group.Target is Target.ObjectData or Target.OptionalData)
                        {
                            var digits = Encoding.ASCII.GetBytes(Convert.ToHexString(content.Slice(i + 1, length)));
                            objects[^1].All.AddRange(digits);
                            objects[^1].Certain.AddRange(group.Target == Target.ObjectData ? digits : []);
                        }

                        i += length;
                        break;
                    case "uc":
                        group.FallbackLength = Math.Clamp(number, 0, 100);
                        break;
                    case "u":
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
        foreach (var (certain, all) in objects)
        {
            var file = ReadObject(ToBytes(certain), listing) ?? (all.Count > certain.Count ? ReadObject(ToBytes(all), listing) : null);
            isUnreadable |= file is null;
            if (file is var (name, data))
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
            Gap = isUnreadable ? $"An object in the document could not be read, so what it contains {AnalysisGap.Marker}."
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
    /// Reads the container for objects from before OLE 2: a version, whether it is a link, three names and the data.
    /// Attackers damage it, because Word hardly looks at it, so a compound file is found without it, too.
    /// </summary>
    private static (string Name, byte[] Content)? ReadObject(byte[] data, StringBuilder listing)
    {
        const string unnamed = "embedded object";
        const int linked = 1;
        const int embedded = 2;
        var at = 8;
        var kind = data.Length >= at ? BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(4)) : 0;
        if (kind is linked or embedded && ReadName() is { } className && ReadName() is { } topic && ReadName() is not null)
        {
            listing.Append("object class: ").Append(ArchiveInspector.Printable(className)).Append('\n');
            if (IsRemote(topic))
            {
                listing.Append("external oleObject: ").Append(ArchiveInspector.Printable(topic)).Append('\n');
            }

            var name = className.Length > 0 ? className : unnamed;
            if (kind == linked)
            {
                return (name, Encoding.Latin1.GetBytes(topic));
            }

            if (at + 4 <= data.Length)
            {
                var length = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at));
                var content = data[(at + 4)..(int)Math.Min(data.Length, at + 4L + length)];
                if (className.Equals("Package", StringComparison.OrdinalIgnoreCase) && LegacyOffice.ReadPackedFile(content, 2) is var (packedName, packed) && packed is not null)
                {
                    return (packedName, packed);
                }

                if (content.Length > 0 && (StaticArtifactAnalyzer.StartsLikeAFile(content) || FindCompoundFile(data) < 0))
                {
                    return (name, content);
                }
            }
        }

        return FindCompoundFile(data) is var start and >= 0 ? (unnamed, data[start..]) : null;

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
}
