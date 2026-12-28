using System.Buffers;
using System.IO.Compression;
using System.Net;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Reads the diagrams of draw.io (diagrams.net), whose pages are compressed: in files of its own, and inside a picture (SVG or
/// PNG) that can be edited again. A shape in them can have a link.
/// </summary>
/// <remarks>
/// What is around a page can be written in many ways, and decoys can be next to it. But a page always unpacks to the beginning
/// of a diagram, so everything that can be one is tried.
/// </remarks>
internal static class DiagramText
{
    private const int MaxText = 4 * 1024 * 1024;

    /// <summary>The smallest diagram with a link in it is longer when it is compressed.</summary>
    private const int MinData = 48;

    private static readonly SearchValues<char> Digits = SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=");

    /// <returns>What is in the pages, and whether that is all of it. Null when there is no such diagram.</returns>
    public static (string Text, bool IsComplete)? Read(string text)
    {
        var result = new StringBuilder();
        var isComplete = true;
        var tried = new HashSet<string>(StringComparer.Ordinal);
        void Add(string found)
        {
            var left = Math.Max(0, MaxText - result.Length);
            isComplete &= found.Length <= left;
            result.Append(found, 0, Math.Min(found.Length, left)).Append('\n');
        }

        void ReadPages(string file)
        {
            if (!file.Contains("diagram", StringComparison.OrdinalIgnoreCase) && !file.Contains("mxlibrary", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            // The marks of a comment can also be a text, and then what is between them is none
            if (WithoutRemarks(file) is var plainer && plainer.Length != file.Length)
            {
                TryAll(plainer);
            }

            TryAll(file);
        }

        void TryAll(string file)
        {
            for (var at = 0; at < file.Length;)
            {
                var length = file.AsSpan(at).IndexOfAny("<>\"'") is var next and >= 0 ? next : file.Length - at;
                var piece = file.AsSpan(at, length);
                at += length + 1;
                if (piece.Length < MinData || WithoutBlanks(piece) is not { Length: >= MinData } data || !tried.Add(data))
                {
                    continue;
                }

                if (Unpack(data, MaxText - result.Length) is { } page)
                {
                    isComplete &= page.IsWhole;
                    // An address can have the numbers of its letters in it
                    Add(WebUtility.HtmlDecode(page.Text));
                }
            }
        }

        ReadPages(text);

        // In an SVG picture, the diagram is the value of an attribute, so its signs can be written as names or numbers. The
        // note in a PNG picture is written like a part of an address.
        var plain = text.Contains('&', StringComparison.Ordinal) ? WebUtility.HtmlDecode(text) : text;
        var decoded = plain.Contains("%3C", StringComparison.OrdinalIgnoreCase)
            ? string.Join('\n', plain.Split('\n').Where(line => line.Contains("%3C", StringComparison.OrdinalIgnoreCase)).Select(Uri.UnescapeDataString)) : string.Empty;
        foreach (var other in new[] { plain, decoded }.Where(other => other.Length > 0 && !ReferenceEquals(other, text)))
        {
            ReadPages(other);
            if (other.Contains("<mxGraphModel", StringComparison.OrdinalIgnoreCase))
            {
                // Was not compressed
                Add(other);
            }
        }

        return result.Length == 0 && isComplete ? null : (result.ToString(), isComplete);
    }

    /// <summary>Null for anything that does not begin like a diagram when it is unpacked.</summary>
    private static (string Text, bool IsWhole)? Unpack(string data, int limit)
    {
        const int probe = 1024;
        var bytes = new byte[data.Length];
        if (!Convert.TryFromBase64String(data, bytes, out var length) && !Convert.TryFromBase64String(data.TrimEnd('=')[..(data.TrimEnd('=').Length / 4 * 4)], bytes, out length))
        {
            return null;
        }

        (byte[] Content, bool IsWhole) Read(int most) => PngText.Unpack(new DeflateStream(new MemoryStream(bytes, 0, length, writable: false), CompressionMode.Decompress), most);
        if (!IsBeginning(Encoding.UTF8.GetString(Read(probe).Content)))
        {
            return null;
        }

        var (content, isWhole) = Read(limit);
        var model = Uri.UnescapeDataString(Encoding.UTF8.GetString(content));

        // One that was cut off ends without an error
        return (model, isWhole && model.AsSpan().TrimEnd().EndsWith(">"));
    }

    /// <summary>One or two signs are not enough, because ordinary words unpack to those now and then.</summary>
    private static bool IsBeginning(string text)
    {
        const string blanks = "\uFEFF \t\r\n";
        var start = Uri.UnescapeDataString(text).AsSpan().TrimStart(blanks);
        while (start.Length > 2 && start[0] == '<' && start[1] is '?' or '!')
        {
            var end = start.StartsWith("<!--") ? start.IndexOf("-->") + 2 : start.IndexOf('>');
            if (end < 2)
            {
                // Goes on behind what was unpacked for this
                return text.Length >= 1000 && (start.StartsWith("<?xml", StringComparison.OrdinalIgnoreCase) || start.StartsWith("<!--") || start.StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase));
            }

            start = start[(end + 1)..].TrimStart(blanks);
        }

        return start.StartsWith("<mx", StringComparison.OrdinalIgnoreCase) || (start.Length < 3 && text.Length >= 1000);
    }

    /// <summary>Null when there is something else in it than the digits of Base64 and blanks, which a browser passes over.</summary>
    private static string? WithoutBlanks(ReadOnlySpan<char> piece)
    {
        var trimmed = piece.Trim();
        if (!trimmed.ContainsAnyExcept(Digits))
        {
            return trimmed.ToString();
        }

        var data = new StringBuilder(trimmed.Length);
        foreach (var sign in trimmed)
        {
            if (Digits.Contains(sign))
            {
                data.Append(sign);
            }
            else if (!char.IsWhiteSpace(sign))
            {
                return null;
            }
        }

        return data.ToString();
    }

    /// <summary>Without comments, instructions, and the marks around a text that is taken as it is.</summary>
    private static string WithoutRemarks(string file)
    {
        if (!file.Contains("<!", StringComparison.Ordinal) && !file.Contains("<?", StringComparison.Ordinal))
        {
            return file;
        }

        var result = new StringBuilder(file.Length);
        var (canBeComment, canBeInstruction) = (true, true);
        var kept = 0;
        for (var at = 0; at < file.Length && file.IndexOf('<', at) is var found and >= 0;)
        {
            var rest = file.AsSpan(found);
            var (end, close) = canBeComment && rest.StartsWith("<!--") ? (file.IndexOf("-->", found + 4, StringComparison.Ordinal), 3)
                : canBeInstruction && rest.StartsWith("<?") ? (file.IndexOf("?>", found + 2, StringComparison.Ordinal), 2) : (-2, 0);

            // When one is not closed, no later one is
            canBeComment &= end != -1 || close != 3;
            canBeInstruction &= end != -1 || close != 2;
            if (end < 0)
            {
                at = found + 1;
                continue;
            }

            result.Append(file, kept, found - kept);
            (at, kept) = (end + close, end + close);
        }

        return result.Append(file, kept, file.Length - kept).Replace("<![CDATA[", string.Empty).Replace("]]>", string.Empty).ToString();
    }
}
