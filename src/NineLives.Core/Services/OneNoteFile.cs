using System.Buffers.Binary;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Finds the files embedded in a OneNote section (.one, MS-ONESTORE 2.6.13). A double click on one starts it after a
/// single question, so attackers cover it with a picture of a button.
/// </summary>
internal static partial class OneNoteFile
{
    private const int FormatOffset = 48;
    private const int MaxNames = 200;

    /// <summary>In front of every embedded file, followed by its length and two unused numbers.</summary>
    private static readonly byte[] FileMark = new Guid("BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC").ToByteArray();

    /// <summary>The way in which OneNote keeps notebooks on this computer. The one for the cloud cuts files into pieces.</summary>
    private static readonly byte[] LocalFormat = new Guid("109ADD3F-911B-49F5-A5D0-1791EDC8AED8").ToByteArray();

    public static bool IsOneNote(ReadOnlySpan<byte> content) => content.StartsWith((ReadOnlySpan<byte>)[0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D]);

    /// <summary>True when every embedded file is there in one piece.</summary>
    public static bool IsLocalFormat(ReadOnlySpan<byte> content) => content.Length > FormatOffset + LocalFormat.Length && content[FormatOffset..].StartsWith(LocalFormat);

    public static IEnumerable<(string Name, Func<Stream>? Open)> Read(byte[] file)
    {
        const int headerLength = 36;
        const int lengthOffset = 16;

        const int maxFiles = 2000;
        var files = new List<(int Start, int Length)>();
        for (var at = 0; file.AsSpan(at).IndexOf(FileMark) is var next and >= 0;)
        {
            var start = at + next + headerLength;
            if (files.Count == maxFiles || start > file.Length || BinaryPrimitives.ReadUInt64LittleEndian(file.AsSpan(start - headerLength + lengthOffset)) is var length && length > (ulong)(file.Length - start))
            {
                throw new InvalidDataException("An embedded file is cut off.");
            }

            files.Add((start, (int)length));
            at = start + (int)length;
        }

        static bool IsPicture(ReadOnlySpan<byte> data) => StaticArtifactAnalyzer.IsPicture(data[..Math.Min(data.Length, 64)]);
        var others = files.Count(f => !IsPicture(file.AsSpan(f.Start, f.Length)));

        // The names are somewhere else. When there are as many as files that need one, they are in the same order.
        var names = FindNames(file, others);
        var index = 0;
        if (others > 0 && names.Count != others)
        {
            // One of the names can be that of a script, which nothing in the file itself says
            yield return ("file whose name is not clear", () => throw new InvalidDataException("The names of the files are not clear."));
        }

        foreach (var (start, length) in files)
        {
            var name = IsPicture(file.AsSpan(start, length)) ? "picture"
                : names.Count == others ? names[index++]
                : "embedded file";
            yield return (name, () => new MemoryStream(file, start, length, writable: false));
        }
    }

    /// <summary>The names and links in a form that the detection rules can match.</summary>
    public static string List(ReadOnlySpan<byte> file, AnalysisBudget budget)
    {
        // Without a file in it, a text that looks like a name is only that
        var listing = new StringBuilder();
        listing.AppendJoin(string.Empty, file.IndexOf(FileMark) >= 0 ? FindNames(file).Select(ArchiveInspector.Entry) : []);
        foreach (var text in Texts(file))
        {
            foreach (Match link in LinkTarget().Matches(text))
            {
                listing.Append(OfficeText.LinkedAddress).Append(ArchiveInspector.Printable(link.Groups[1].Value)).Append('\n');
            }
        }

        return listing.ToString();
    }

    /// <summary>
    /// Finds texts that are the name of a file. Windows allows nearly every character in one, so the address of a person or
    /// a site can be one as well. They only count when there are not enough names without them.
    /// </summary>
    private static List<string> FindNames(ReadOnlySpan<byte> file, int files = 0)
    {
        var all = new List<string>();
        foreach (var text in Texts(file))
        {
            if (all.Count < MaxNames && FileName().IsMatch(text) && !PictureName().IsMatch(text) && !all.Contains(text, StringComparer.OrdinalIgnoreCase))
            {
                all.Add(text);
            }
        }

        var names = all.Where(text => !Address().IsMatch(text) || (StaticArtifactAnalyzer.IsProgramName(text) && !text.EndsWith(".com", StringComparison.OrdinalIgnoreCase))).ToList();
        return names.Count != files && all.Count == files ? all : names;
    }

    /// <summary>Every text has two bytes for a letter and ends with a zero.</summary>
    private static List<string> Texts(ReadOnlySpan<byte> file)
    {
        const int minLength = 3;
        const int maxLength = 2000;
        const int maxTexts = 200_000;
        var texts = new List<string>();
        for (var offset = 0; offset < 2 && offset < file.Length; offset++)
        {
            var letters = System.Runtime.InteropServices.MemoryMarshal.Cast<byte, char>(file[offset..]);
            for (var at = 0; at < letters.Length && texts.Count < maxTexts;)
            {
                var length = letters[at..].IndexOf('\0');
                length = length < 0 ? letters.Length - at : length;
                var text = letters.Slice(at, length);
                if (length is >= minLength and <= maxLength && !text.ContainsAnyInRange('\u0001', '\u001F') && text.ContainsAnyInRange('!', '~'))
                {
                    texts.Add(text.ToString());
                }

                at += length + 1;
            }
        }

        return texts;
    }

    [GeneratedRegex(@"^[^\\/:*?""<>|]{1,200}\.[A-Za-z][\w\-]{0,19}$", RegexOptions.CultureInvariant)]
    private static partial Regex FileName();

    [GeneratedRegex(@"^(?:\S*@[\w.\-]+|[\w.\-]+\.com)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Address();

    [GeneratedRegex(@"HYPERLINK\s+""([^""]{3,500})""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LinkTarget();

    [GeneratedRegex(@"\.(?:png|jpe?g|gif|bmp|tiff?|emf|wmf|one|onetoc2)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PictureName();
}
