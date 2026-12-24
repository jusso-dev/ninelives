using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <param name="Text">Names and strings as a PDF reader understands them, one string per line.</param>
/// <param name="Script">Program code that is kept in streams of its own.</param>
/// <param name="Gap">Why something may have been missed, or null when everything could be read.</param>
internal sealed record PdfContents(string Text, string Script, string? Gap)
{
    public static readonly PdfContents None = new(string.Empty, string.Empty, null);
}

/// <summary>
/// Makes the objects of a PDF searchable. Most generators pack links into compressed object streams, and an attacker can
/// write <c>/JavaScript</c> as <c>/J#61vaScript</c> or an address with octal escapes, so the raw bytes show neither.
/// </summary>
internal static partial class PdfText
{
    private const int MaxStreams = 5000;
    private const int MaxStreamBytes = 4 * 1024 * 1024;
    private const int MaxTotalBytes = 16 * 1024 * 1024;
    private const int MaxTotalInputBytes = 64 * 1024 * 1024;
    private const int MaxDictionaryLength = 4096;
    private const int MaxStringLength = 64 * 1024;

    // Each string that does not end costs a search for its end, so a file full of them must not get many
    private const int MaxUnfinishedStrings = 100;

    private static readonly string[] ScriptHints = ["app.", "getURL", "launchURL", "submitForm", "eval(", "function", "exportDataObject"];

    public static PdfContents Read(ReadOnlySpan<byte> content)
    {
        var file = content.ToArray();
        var text = new StringBuilder();
        var scripts = new StringBuilder();
        var budget = MaxTotalBytes;
        var inputBudget = MaxTotalInputBytes;
        var streams = 0;
        var unfinished = 0;
        var unreadable = false;
        var position = 0;

        while (position < file.Length)
        {
            var (start, dictionary) = NextStream(file, position);
            AppendObjects(text, file.AsSpan(position, (start < 0 ? file.Length : start) - position), ref unfinished);
            if (start < 0)
            {
                break;
            }

            var isObjectStream = dictionary.Contains("/ObjStm", StringComparison.Ordinal);
            if (isObjectStream || !IsMedia(dictionary))
            {
                var complete = false;
                byte[] decoded = ++streams <= MaxStreams && budget > 0 && inputBudget > 0
                    ? Decode(file, start, dictionary, Math.Min(budget, MaxStreamBytes), ref inputBudget, out complete)
                    : [];
                budget -= decoded.Length;
                unreadable |= isObjectStream && !complete;
                if (isObjectStream)
                {
                    AppendObjects(text, decoded, ref unfinished);
                }
                else if (Encoding.Latin1.GetString(decoded) is var script && ScriptHints.Any(hint => script.Contains(hint, StringComparison.Ordinal)))
                {
                    scripts.Append(script).Append('\n');
                }
            }

            var end = file.AsSpan(start).IndexOf("endstream"u8);
            position = end < 0 ? file.Length : start + end;
        }

        var result = text.ToString();
        return new PdfContents(result, scripts.ToString(), Encryption().IsMatch(result)
            ? "The PDF is encrypted, so links and scripts in it may have been missed."
            : unreadable || unfinished >= MaxUnfinishedStrings || text.Length >= MaxTotalBytes ? "Parts of the PDF could not be read, so links and scripts in it may have been missed." : null);
    }

    /// <summary>Finds the data of the next stream, and the dictionary in front of it with its names decoded.</summary>
    private static (int Start, string Dictionary) NextStream(byte[] file, int position)
    {
        for (var from = position; ;)
        {
            var found = file.AsSpan(from).IndexOf("stream"u8);
            if (found < 0)
            {
                return (-1, string.Empty);
            }

            var keyword = from + found;
            var start = keyword + "stream"u8.Length;
            from = start;
            var before = file.AsSpan(position, keyword - position).TrimEnd(" \t\r\n\0\f"u8);
            if (start >= file.Length || file[start] is not ((byte)'\r' or (byte)'\n') || !before.EndsWith(">>"u8))
            {
                continue;
            }

            start += file[start] == '\r' && start + 1 < file.Length && file[start + 1] == '\n' ? 2 : 1;
            before = before[Math.Max(0, before.Length - MaxDictionaryLength)..];
            var objectStart = before.LastIndexOf("obj"u8);
            return (start, DecodeNames(Encoding.Latin1.GetString(before[Math.Max(0, objectStart)..])));
        }
    }

    private static bool IsMedia(string dictionary) =>
        dictionary.Contains("/Image", StringComparison.Ordinal) ||
        dictionary.Contains("/FontFile", StringComparison.Ordinal) ||
        dictionary.Contains("/Length1", StringComparison.Ordinal) ||
        dictionary.Contains("/XRef", StringComparison.Ordinal);

    /// <summary>
    /// Undoes the filters. The data runs to wherever the compression ends, not to the word "endstream", which an attacker
    /// can place inside it.
    /// </summary>
    private static byte[] Decode(byte[] file, int start, string dictionary, int limit, ref int inputBudget, out bool complete)
    {
        complete = false;
        var data = new ArraySegment<byte>(file, start, Math.Min(file.Length - start, inputBudget));
        var declared = dictionary.IndexOf("/Filter", StringComparison.Ordinal);
        var filters = declared < 0 ? [] : FilterName().Matches(dictionary, declared).Select(m => m.Groups[1].Value).ToList();
        if (filters.Count == 0)
        {
            complete = true;
            var plain = UpToEnd(data);
            return plain[..Math.Min(plain.Count, limit)].ToArray();
        }

        foreach (var filter in filters)
        {
            switch (filter)
            {
                case "FlateDecode" or "Fl" when !Predictor().IsMatch(dictionary):
                    data = Inflate(data, limit, ref inputBudget, out complete);
                    break;
                case "ASCIIHexDecode" or "AHx":
                    data = DecodeHex(UpToEnd(data));
                    complete = true;
                    break;
                case "ASCII85Decode" or "A85":
                    data = DecodeAscii85(UpToEnd(data));
                    complete = true;
                    break;
                default:
                    complete = false;
                    return [];
            }
        }

        return data[..Math.Min(data.Count, limit)].ToArray();
    }

    private static ArraySegment<byte> UpToEnd(ArraySegment<byte> data)
    {
        var end = data.AsSpan().IndexOf("endstream"u8);
        return end < 0 ? data : data[..end];
    }

    private static byte[] Inflate(ArraySegment<byte> data, int limit, ref int inputBudget, out bool complete)
    {
        var output = new MemoryStream();
        using var source = new MemoryStream(data.Array!, data.Offset, data.Count, writable: false);
        complete = false;
        try
        {
            using var inflater = new ZLibStream(source, CompressionMode.Decompress, leaveOpen: true);
            var buffer = new byte[16 * 1024];
            int read;
            while ((read = inflater.Read(buffer, 0, (int)Math.Min(buffer.Length, limit - output.Length))) > 0)
            {
                output.Write(buffer, 0, read);
            }

            complete = output.Length < limit;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            // Damaged or encrypted. A reader shows what came before, so that still counts.
        }

        // Compressed data can go on for megabytes without producing any output
        inputBudget -= (int)source.Position;
        return output.ToArray();
    }

    private static byte[] DecodeHex(ReadOnlySpan<byte> data)
    {
        var output = new List<byte>();
        var high = -1;
        foreach (var value in data)
        {
            if (value == '>')
            {
                break;
            }

            if (!char.IsAsciiHexDigit((char)value))
            {
                continue;
            }

            var digit = Convert.ToInt32(((char)value).ToString(), 16);
            if (high < 0)
            {
                high = digit;
            }
            else
            {
                output.Add((byte)(high << 4 | digit));
                high = -1;
            }
        }

        if (high >= 0)
        {
            output.Add((byte)(high << 4));
        }

        return [.. output];
    }

    private static byte[] DecodeAscii85(ReadOnlySpan<byte> data)
    {
        var output = new List<byte>();
        uint group = 0;
        var count = 0;
        foreach (var value in data)
        {
            if (value == '~')
            {
                break;
            }

            if (value == 'z' && count == 0)
            {
                output.AddRange([0, 0, 0, 0]);
            }
            else if (value is >= (byte)'!' and <= (byte)'u')
            {
                group = unchecked(group * 85 + (uint)(value - '!'));
                if (++count == 5)
                {
                    output.AddRange([(byte)(group >> 24), (byte)(group >> 16), (byte)(group >> 8), (byte)group]);
                    (group, count) = (0, 0);
                }
            }
        }

        if (count > 1)
        {
            for (var i = count; i < 5; i++)
            {
                group = unchecked(group * 85 + 84);
            }

            for (var i = 0; i < count - 1; i++)
            {
                output.Add((byte)(group >> (24 - 8 * i)));
            }
        }

        return [.. output];
    }

    /// <summary>Copies PDF syntax with names and strings decoded. Everything else stays as it is.</summary>
    private static void AppendObjects(StringBuilder text, ReadOnlySpan<byte> source, ref int unfinished)
    {
        for (var i = 0; i < source.Length && text.Length < MaxTotalBytes;)
        {
            var current = (char)source[i];
            if (current == '(' && unfinished < MaxUnfinishedStrings)
            {
                var end = AppendString(text, source, i + 1);
                unfinished += end == i + 1 ? 1 : 0;
                i = end;
            }
            else if (current == '<' && i + 1 < source.Length && source[i + 1] != '<' && unfinished < MaxUnfinishedStrings)
            {
                var end = source.Slice(i, Math.Min(MaxStringLength, source.Length - i)).IndexOf((byte)'>');
                if (end < 0)
                {
                    unfinished++;
                    i++;
                    continue;
                }

                AppendLine(text, DecodeHex(source.Slice(i + 1, end)));
                i += end + 1;
            }
            else if (current == '<')
            {
                text.Append("<<");
                i += i + 1 < source.Length && source[i + 1] == '<' ? 2 : 1;
            }
            else if (current == '/')
            {
                var end = i + 1;
                while (end < source.Length && !" \t\r\n\0\f()<>[]{}/%"u8.Contains(source[end]))
                {
                    end++;
                }

                text.Append(DecodeNames(Encoding.Latin1.GetString(source[i..end])));
                i = end;
            }
            else
            {
                text.Append(current);
                i++;
            }
        }

        text.Append('\n');
    }

    private static int AppendString(StringBuilder text, ReadOnlySpan<byte> source, int start)
    {
        var bytes = new List<byte>();
        var depth = 1;
        var i = start;
        for (; i < source.Length && bytes.Count < MaxStringLength; i++)
        {
            var value = source[i];
            if (value == ')' && --depth == 0)
            {
                AppendLine(text, [.. bytes]);
                return i + 1;
            }

            if (value == '(')
            {
                depth++;
            }

            if (value != '\\')
            {
                bytes.Add(value);
                continue;
            }

            if (++i >= source.Length)
            {
                break;
            }

            switch (source[i])
            {
                case (byte)'n' or (byte)'r' or (byte)'t' or (byte)'b' or (byte)'f':
                    bytes.Add((byte)' ');
                    break;
                case (byte)'\r':
                    // A backslash at the end of a line joins it with the next one
                    i += i + 1 < source.Length && source[i + 1] == '\n' ? 1 : 0;
                    break;
                case (byte)'\n':
                    break;
                case >= (byte)'0' and <= (byte)'7':
                    var code = 0;
                    var digits = 0;
                    for (; digits < 3 && i + digits < source.Length && source[i + digits] is >= (byte)'0' and <= (byte)'7'; digits++)
                    {
                        code = code * 8 + source[i + digits] - '0';
                    }

                    bytes.Add((byte)code);
                    i += digits - 1;
                    break;
                default:
                    bytes.Add(source[i]);
                    break;
            }
        }

        // Not a string after all, or one that never ends: go on right behind the parenthesis, so it cannot hide the rest
        text.Append('(');
        return start;
    }

    private static void AppendLine(StringBuilder text, ReadOnlySpan<byte> value)
    {
        var decoded = value is [0xFE, 0xFF, ..] ? Encoding.BigEndianUnicode.GetString(value[2..])
            : value is [0xEF, 0xBB, 0xBF, ..] ? Encoding.UTF8.GetString(value[3..])
            : Encoding.Latin1.GetString(value);
        text.Append("(\n").Append(string.Concat(decoded.Select(ch => char.IsControl(ch) ? ' ' : ch))).Append("\n)");
    }

    private static string DecodeNames(string value) => !value.Contains('#')
        ? value
        : EscapedNameCharacter().Replace(value, m => ((char)int.Parse(m.Groups[1].ValueSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture)).ToString());

    [GeneratedRegex("#([0-9A-Fa-f]{2})", RegexOptions.CultureInvariant)]
    private static partial Regex EscapedNameCharacter();

    [GeneratedRegex(@"/(FlateDecode|Fl|ASCIIHexDecode|AHx|ASCII85Decode|A85|LZWDecode|LZW|RunLengthDecode|RL|Crypt|DCTDecode|DCT|CCITTFaxDecode|CCF|JBIG2Decode|JPXDecode)\b", RegexOptions.CultureInvariant)]
    private static partial Regex FilterName();

    [GeneratedRegex(@"/Encrypt\s*(?:\d+\s+\d+\s+R|<<)", RegexOptions.CultureInvariant)]
    private static partial Regex Encryption();

    [GeneratedRegex(@"/Predictor\s+(?:[2-9]|1\d)", RegexOptions.CultureInvariant)]
    private static partial Regex Predictor();
}
