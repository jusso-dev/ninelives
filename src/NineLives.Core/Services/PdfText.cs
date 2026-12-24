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

    // For what the filters read and write along the way. One can produce megabytes that the next one drops.
    private const int MaxWork = 64 * 1024 * 1024;
    private const int MaxDictionaryLength = 64 * 1024;
    private const int MaxStringLength = 64 * 1024;

    // Each string that does not end costs a search for its end, so a file full of them must not get many
    private const int MaxUnfinishedStrings = 100;

    private static readonly string[] ScriptHints = ["app.", "getURL", "launchURL", "submitForm", "eval(", "function", "exportDataObject", "://"];

    public static PdfContents Read(byte[] content, AnalysisBudget budget)
    {
        var reader = new Reader(content, budget);
        reader.Run();
        return reader.Result();
    }

    private sealed class Reader(byte[] file, AnalysisBudget budget)
    {
        private readonly StringBuilder _text = new();
        private readonly StringBuilder _scripts = new();
        private readonly List<(int Start, string Dictionary)> _media = [];
        private int _outputLeft = Math.Min(MaxTotalBytes, Math.Max(0, budget.BytesLeft));
        private int _workLeft = MaxWork;
        private int _unfinishedStrings;
        private int _rejectedStreams;
        private bool _hasFont;
        private bool _isUnreadable;

        public void Run()
        {
            var position = 0;
            var streams = 0;
            while (position < file.Length)
            {
                var (start, dictionary) = NextStream(position);
                var objects = file.AsSpan(position, (start < 0 ? file.Length : start) - position);
                AppendObjects(objects);

                // Behind the end of the stream before, there is no other end without a stream that was not recognised
                _isUnreadable |= objects[Math.Min(position, 1)..].IndexOf("endstream"u8) >= 0;
                if (start < 0)
                {
                    break;
                }

                if (IsMedia(dictionary))
                {
                    _media.Add((start, dictionary));
                }
                else if (++streams > MaxStreams)
                {
                    _isUnreadable = true;
                }
                else
                {
                    ReadStream(start, dictionary);
                }

                var end = file.AsSpan(start).IndexOf("endstream"u8);
                position = end < 0 ? file.Length : start + end;
            }

            // A picture has no text, but nothing keeps a script from using a stream that calls itself a picture. What is
            // left of the budget goes to them, without a note when it is not enough: ordinary files are full of pictures.
            var wasUnreadable = _isUnreadable;
            foreach (var (start, dictionary) in _media)
            {
                ReadStream(start, dictionary);
            }

            _isUnreadable = wasUnreadable;
        }

        public PdfContents Result()
        {
            var text = _text.ToString();
            budget.Take(text.Length + _scripts.Length);
            return new PdfContents(text, _scripts.ToString(),
                Encryption().IsMatch(text) ? $"The PDF is encrypted, so links and scripts in it {AnalysisGap.Marker}."
                : _media.Any(m => m.Dictionary.Contains("/Image", StringComparison.Ordinal)) && !_hasFont ? $"The PDF consists of pictures, which are not read, so text or the address in a QR code {AnalysisGap.Marker}."
                : _isUnreadable || _unfinishedStrings >= MaxUnfinishedStrings || _outputLeft <= 0 || budget.IsOutOfTime ? $"Parts of the PDF could not be read, so links and scripts in it {AnalysisGap.Marker}."
                : null);
        }

        /// <summary>Finds the data of the next stream, and the dictionary in front of it with its names decoded.</summary>
        private (int Start, string Dictionary) NextStream(int position)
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
                while (start < file.Length && file[start] is (byte)' ' or (byte)'\t')
                {
                    start++;
                }

                if (start >= file.Length || file[start] is not ((byte)'\r' or (byte)'\n') || file.AsSpan(0, keyword).EndsWith("end"u8))
                {
                    continue;
                }

                // Everything since the object began. Comments and unknown keys are allowed almost anywhere in it.
                var before = file.AsSpan(position, keyword - position);
                var nearby = Encoding.Latin1.GetString(before[Math.Max(0, before.Length - MaxDictionaryLength)..]);
                var dictionary = DecodeNames(nearby[FindObjectStart(nearby)..]);
                if (!dictionary.Contains("<<", StringComparison.Ordinal))
                {
                    if (++_rejectedStreams > MaxStreams)
                    {
                        _isUnreadable = true;
                        return (-1, string.Empty);
                    }

                    continue;
                }

                start += file[start] == '\r' && start + 1 < file.Length && file[start + 1] == '\n' ? 2 : 1;
                return (start, dictionary);
            }
        }

        /// <summary>Finds the last "1 0 obj". A key in a dictionary can also be called obj.</summary>
        private static int FindObjectStart(string text)
        {
            for (var at = text.LastIndexOf("obj", StringComparison.Ordinal); at > 0; at = text.LastIndexOf("obj", at - 1, StringComparison.Ordinal))
            {
                var number = at - 1;
                while (number > 0 && char.IsWhiteSpace(text[number]))
                {
                    number--;
                }

                if (number < at - 1 && char.IsAsciiDigit(text[number]))
                {
                    return at;
                }
            }

            return 0;
        }

        private static bool IsMedia(string dictionary) => MediaStream().IsMatch(dictionary);

        private void ReadStream(int start, string dictionary)
        {
            var isObjectStream = dictionary.Contains("/ObjStm", StringComparison.Ordinal);
            var isComplete = false;
            byte[] decoded = _outputLeft > 0 && _workLeft > 0 && !budget.IsOutOfTime
                ? Decode(start, dictionary, Math.Min(_outputLeft, MaxStreamBytes), out isComplete)
                : [];
            _isUnreadable |= !isComplete;
            if (isObjectStream)
            {
                AppendObjects(decoded);
            }
            else if (Encoding.Latin1.GetString(decoded) is var script && !script.Contains("begincmap", StringComparison.Ordinal) && LooksLikeText(decoded) &&
                     ScriptHints.Any(hint => script.Contains(hint, StringComparison.Ordinal)))
            {
                _outputLeft -= decoded.Length;
                _scripts.Append(script).Append('\n');
            }
        }

        private static bool LooksLikeText(byte[] data)
        {
            var strange = data.Count(b => b < 0x20 && b is not ((byte)'\r' or (byte)'\n' or (byte)'\t'));
            return strange <= data.Length / 50;
        }

        /// <summary>
        /// Undoes the filters. Compressed data runs to wherever the compression ends, not to the word "endstream", which
        /// an attacker can place inside it.
        /// </summary>
        private byte[] Decode(int start, string dictionary, int limit, out bool isComplete)
        {
            var data = new ArraySegment<byte>(file, start, file.Length - start);
            var declared = FilterEntry().Match(dictionary);
            var filters = declared.Success ? FilterName().Matches(declared.Value).Select(m => m.Groups[1].Value).ToList() : [];
            if (filters.Count == 0)
            {
                var plain = UpToEnd(data);

                // The filter can be named somewhere else in the file
                if (dictionary.Contains("/Filter", StringComparison.Ordinal) || (plain.Count > 1 && plain[0] == 0x78 && (plain[0] << 8 | plain[1]) % 31 == 0))
                {
                    return Inflate(data, limit, out isComplete);
                }

                isComplete = plain.Count <= limit;
                return plain[..Math.Min(plain.Count, limit)].ToArray();
            }

            isComplete = true;
            foreach (var filter in filters)
            {
                switch (filter)
                {
                    case "FlateDecode" or "Fl" when !Predictor().IsMatch(dictionary):
                        data = Inflate(data, limit, out isComplete);
                        break;
                    case "ASCIIHexDecode" or "AHx":
                        data = DecodeHex(UpToEnd(data));
                        break;
                    case "ASCII85Decode" or "A85":
                        data = DecodeAscii85(UpToEnd(data));
                        break;
                    default:
                        isComplete = false;
                        return [];
                }

                _workLeft -= data.Count;
                if (_workLeft < 0 || !isComplete)
                {
                    isComplete = false;
                    break;
                }
            }

            return data[..Math.Min(data.Count, limit)].ToArray();
        }

        private byte[] Inflate(ArraySegment<byte> data, int limit, out bool isComplete)
        {
            var output = new MemoryStream();
            using var source = new MemoryStream(data.Array!, data.Offset, Math.Min(data.Count, Math.Max(0, _workLeft)), writable: false);
            isComplete = false;
            try
            {
                using var inflater = new ZLibStream(source, CompressionMode.Decompress, leaveOpen: true);
                var buffer = new byte[16 * 1024];
                int read;
                while ((read = inflater.Read(buffer, 0, (int)Math.Min(buffer.Length, limit - output.Length))) > 0)
                {
                    output.Write(buffer, 0, read);
                }

                isComplete = output.Length < limit;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException)
            {
                // Damaged or encrypted. A reader shows what came before, so that still counts.
            }

            // Compressed data can go on for megabytes without producing any output
            _workLeft -= (int)source.Position;
            return output.ToArray();
        }

        /// <summary>Copies PDF syntax with names and strings decoded. Everything else stays as it is.</summary>
        private void AppendObjects(ReadOnlySpan<byte> source)
        {
            source = source[..Math.Min(source.Length, Math.Max(0, _outputLeft))];
            _outputLeft -= source.Length;
            for (var i = 0; i < source.Length;)
            {
                var current = (char)source[i];
                if (current == '%')
                {
                    // A comment. A parenthesis in it does not begin a string.
                    var end = source[i..].IndexOfAny((byte)'\r', (byte)'\n');
                    var comment = end < 0 ? source[i..] : source.Slice(i, end);
                    _text.Append(Encoding.Latin1.GetString(comment)).Append('\n');
                    i += Math.Max(1, comment.Length);
                    continue;
                }

                if (current == '(' && _unfinishedStrings < MaxUnfinishedStrings)
                {
                    var end = AppendString(source, i + 1);
                    _unfinishedStrings += end == i + 1 ? 1 : 0;
                    i = end;
                }
                else if (current == '<' && i + 1 < source.Length && source[i + 1] != '<' && _unfinishedStrings < MaxUnfinishedStrings)
                {
                    var end = source.Slice(i, Math.Min(MaxStringLength, source.Length - i)).IndexOf((byte)'>');
                    if (end < 0)
                    {
                        _unfinishedStrings++;
                        i++;
                        continue;
                    }

                    AppendLine(_text, DecodeHex(source.Slice(i + 1, end)));
                    i += end + 1;
                }
                else if (current == '<')
                {
                    _text.Append("<<");
                    i += i + 1 < source.Length && source[i + 1] == '<' ? 2 : 1;
                }
                else if (current == '/')
                {
                    var end = i + 1;
                    while (end < source.Length && !" \t\r\n\0\f()<>[]{}/%"u8.Contains(source[end]))
                    {
                        end++;
                    }

                    var name = DecodeNames(Encoding.Latin1.GetString(source[i..end]));
                    _hasFont |= name == "/Font";
                    _text.Append(name);
                    i = end;
                }
                else
                {
                    _text.Append(current);
                    i++;
                }
            }

            _text.Append('\n');
        }

        private int AppendString(ReadOnlySpan<byte> source, int start)
        {
            var bytes = new List<byte>();
            var depth = 1;
            var i = start;
            for (; i < source.Length && bytes.Count < MaxStringLength; i++)
            {
                var value = source[i];
                if (value == ')' && --depth == 0)
                {
                    AppendLine(_text, [.. bytes]);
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
            _text.Append('(');
            return start;
        }
    }

    private static ArraySegment<byte> UpToEnd(ArraySegment<byte> data)
    {
        var end = data.AsSpan().IndexOf("endstream"u8);
        return end < 0 ? data : data[..end];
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

    /// <summary>One name or a list of them. Anything else, such as a reference, does not say what the filter is.</summary>
    [GeneratedRegex(@"/Filter\s*(?:/\w+|\[[^\]]{0,500}\])", RegexOptions.CultureInvariant)]
    private static partial Regex FilterEntry();

    [GeneratedRegex(@"/Subtype\s*/Image\b|/Image\b|/Length1\b|/Type\s*/XRef\b|/Subtype\s*/(?:Type1C|CIDFontType0C|OpenType)\b", RegexOptions.CultureInvariant)]
    private static partial Regex MediaStream();

    [GeneratedRegex(@"/Encrypt\s*(?:\d+\s+\d+\s+R|<<)", RegexOptions.CultureInvariant)]
    private static partial Regex Encryption();

    [GeneratedRegex(@"/Predictor\s+(?:[2-9]|1\d)", RegexOptions.CultureInvariant)]
    private static partial Regex Predictor();
}
