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

        // The names are somewhere else. When there are as many as files that need one, they are in the same order.
        var names = FindNames(file);
        var files = new List<(int Start, int Length)>();
        for (var at = 0; file.AsSpan(at).IndexOf(FileMark) is var next and >= 0;)
        {
            var start = at + next + headerLength;
            if (start > file.Length || BinaryPrimitives.ReadUInt64LittleEndian(file.AsSpan(start - headerLength + lengthOffset)) is var length && length > (ulong)(file.Length - start))
            {
                throw new InvalidDataException("An embedded file is cut off.");
            }

            files.Add((start, (int)length));
            at = start + (int)length;
        }

        static bool IsPicture(ReadOnlySpan<byte> data) => StaticArtifactAnalyzer.IsPicture(data[..Math.Min(data.Length, 64)]);
        var others = files.Count(f => !IsPicture(file.AsSpan(f.Start, f.Length)));
        var index = 0;
        foreach (var (start, length) in files)
        {
            var name = IsPicture(file.AsSpan(start, length)) ? "picture"
                : names.Count == others ? names[index++]
                : "embedded file";
            yield return (name, () => new MemoryStream(file, start, length, writable: false));
        }
    }

    /// <summary>Finds texts that are the name of a file, for the rules about names.</summary>
    public static IReadOnlyList<string> FindNames(ReadOnlySpan<byte> file)
    {
        var names = new List<string>();
        for (var offset = 0; offset < 2; offset++)
        {
            foreach (Match name in FileName().Matches(Encoding.Unicode.GetString(file[Math.Min(offset, file.Length)..(offset + ((file.Length - offset) / 2 * 2))])))
            {
                if (names.Count < MaxNames && !names.Contains(name.Groups[1].Value, StringComparer.OrdinalIgnoreCase) && !PictureName().IsMatch(name.Groups[1].Value))
                {
                    names.Add(name.Groups[1].Value);
                }
            }
        }

        return names;
    }

    [GeneratedRegex(@"(?<![ -~\u00A0-\u024F])([\w(\[][\w .,()\[\]&+\-]{0,120}\.[A-Za-z][A-Za-z0-9]{0,9})\0", RegexOptions.CultureInvariant)]
    private static partial Regex FileName();

    [GeneratedRegex(@"\.(?:png|jpe?g|gif|bmp|tiff?|emf|wmf|one|onetoc2)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PictureName();
}
