using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Puts together what a reader of a PDF sees. The file has it in pieces of a few letters, and most programs number the letters
/// of each font anew, with a table that says which letter a number stands for.
/// </summary>
internal sealed partial class PdfShownText
{
    private const int MaxText = 1024 * 1024;
    private const int MaxContent = 16 * 1024 * 1024;
    private const int MaxTables = 500;
    private const int MaxLetters = 200_000;

    private readonly List<byte[]> _pages = [];
    private readonly Dictionary<int, Table> _tables = [];
    private readonly StringBuilder _packedObjects = new();
    private int _contentLeft = MaxContent;
    private int _lettersLeft = MaxLetters;

    /// <param name="number">The number of the object that the stream belongs to, or null.</param>
    public void Add(byte[] stream, int? number)
    {
        if (stream.AsSpan().IndexOf("begincmap"u8) >= 0)
        {
            if (number is { } table && _tables.Count < MaxTables)
            {
                _tables[table] = ReadTable(Encoding.Latin1.GetString(stream));
            }
        }
        else if (_contentLeft >= stream.Length && ShowsText(stream))
        {
            _contentLeft -= stream.Length;
            _pages.Add(stream);
        }
    }

    /// <summary>Objects that are packed into a stream have their numbers at its beginning.</summary>
    public void AddObjects(byte[] stream, string dictionary)
    {
        if (!int.TryParse(FirstObject().Match(dictionary).Groups["value"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var first) || first > stream.Length || _packedObjects.Length + stream.Length > MaxContent)
        {
            return;
        }

        var numbers = Encoding.Latin1.GetString(stream, 0, first).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var places = new List<(int Number, int Start)>();
        for (var i = 0; i + 1 < numbers.Length; i += 2)
        {
            if (int.TryParse(numbers[i], NumberStyles.None, CultureInfo.InvariantCulture, out var number) && int.TryParse(numbers[i + 1], NumberStyles.None, CultureInfo.InvariantCulture, out var start) && start <= stream.Length - first)
            {
                places.Add((number, first + start));
            }
        }

        places.Sort((one, other) => one.Start.CompareTo(other.Start));
        for (var i = 0; i < places.Count; i++)
        {
            var end = i + 1 < places.Count ? places[i + 1].Start : stream.Length;
            _packedObjects.Append(CultureInfo.InvariantCulture, $"\n{places[i].Number} 0 obj ").Append(Encoding.Latin1.GetString(stream, places[i].Start, end - places[i].Start)).Append(" endobj");
        }
    }

    /// <param name="objects">The objects of the file with their names decoded.</param>
    public string Read(string objects)
    {
        if (_pages.Count == 0)
        {
            return string.Empty;
        }

        // Which table belongs to which font, and which fonts a name stands for
        var tableOfFont = new Dictionary<int, int>();
        var fontsOfName = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        if (_tables.Count > 0)
        {
            foreach (var text in new[] { objects, PdfText.DecodeNames(_packedObjects.ToString()) })
            {
                var current = 0;
                foreach (var part in Reference().EnumerateMatches(text))
                {
                    var words = Reference().Match(text, part.Index, part.Length);
                    if (words.Groups["object"].Success)
                    {
                        current = Number(words.Groups["object"].Value);
                    }
                    else if (words.Groups["name"].Value == "/ToUnicode")
                    {
                        tableOfFont[current] = Number(words.Groups["to"].Value);
                    }
                    else if (fontsOfName.TryGetValue(words.Groups["name"].Value, out var fonts))
                    {
                        if (fonts.Count < 20)
                        {
                            fonts.Add(Number(words.Groups["to"].Value));
                        }
                    }
                    else if (fontsOfName.Count < 5_000)
                    {
                        fontsOfName[words.Groups["name"].Value] = [Number(words.Groups["to"].Value)];
                    }
                }
            }
        }

        List<Table> TablesOf(string name) => !fontsOfName.TryGetValue(name, out var fonts) ? []
            : [.. fonts.Distinct().Select(font => tableOfFont.TryGetValue(font, out var table) && _tables.TryGetValue(table, out var found) ? found : null).OfType<Table>()];

        var result = new StringBuilder();
        foreach (var page in _pages.TakeWhile(_ => result.Length < MaxText))
        {
            ReadPage(page, TablesOf, result);
            result.Append('\n');
        }

        return result.ToString();
    }

    private static int Number(string digits) => int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : -1;

    private static bool ShowsText(ReadOnlySpan<byte> stream) =>
        stream.IndexOf("Tj"u8) >= 0 || stream.IndexOf("TJ"u8) >= 0 || (stream.IndexOf("BT"u8) >= 0 && stream.IndexOf("Tf"u8) >= 0);

    private static void ReadPage(byte[] page, Func<string, List<Table>> tablesOf, StringBuilder result)
    {
        const int maxNumbers = 6;
        const double wordGap = -180;
        const int maxUnfinished = 100;
        var unfinished = 0;
        List<Table> tables = [];
        var known = new Dictionary<string, List<Table>>(StringComparer.Ordinal);
        var shown = new List<byte[]?>();
        var numbers = new List<double>();
        var name = string.Empty;
        var line = double.NaN;
        var isInArray = false;

        // Null stands for a gap that is as wide as a blank
        void Show()
        {
            foreach (var piece in shown)
            {
                result.Append(piece is null ? " " : Decode(piece, tables));
            }

            shown.Clear();
        }

        void MoveTo(double height)
        {
            // Some programs set each word on its own, and others each line
            if (result.Length > 0 && result[^1] is not ('\n' or ' '))
            {
                result.Append(Math.Abs(height - line) < 0.5 ? ' ' : '\n');
            }

            line = height;
        }

        for (var at = 0; at < page.Length && result.Length < MaxText;)
        {
            var sign = page[at];
            if (sign == '(')
            {
                var value = new List<byte>();
                var end = PdfText.ReadString(page, at + 1, value);
                if (end < 0)
                {
                    // Each of them costs a search for its end
                    if (++unfinished > maxUnfinished)
                    {
                        return;
                    }

                    at++;
                    continue;
                }

                shown.Add([.. value]);
                at = end;
            }
            else if (sign == '<' && at + 1 < page.Length && page[at + 1] != '<')
            {
                var end = page.AsSpan(at).IndexOf((byte)'>');
                if (end < 0)
                {
                    return;
                }

                shown.Add(PdfText.DecodeHex(page.AsSpan(at + 1, end)));
                at += end + 1;
            }
            else if (sign is (byte)'[' or (byte)']')
            {
                isInArray = sign == '[';
                at++;
            }
            else if (sign == '%')
            {
                at = page.AsSpan(at).IndexOfAny((byte)'\r', (byte)'\n') is var end and >= 0 ? at + end : page.Length;
            }
            else if (sign == '/' || Signs.Contains(sign))
            {
                var end = at + 1;
                while (end < page.Length && Signs.Contains(page[end]))
                {
                    end++;
                }

                var word = Encoding.Latin1.GetString(page, at, end - at);
                at = end;
                if (sign == '/')
                {
                    name = PdfText.DecodeNames(word);
                }
                else if (double.TryParse(word, NumberStyles.Float, CultureInfo.InvariantCulture, out var number))
                {
                    if (!isInArray)
                    {
                        numbers.Add(number);
                        if (numbers.Count > maxNumbers)
                        {
                            numbers.RemoveAt(0);
                        }
                    }
                    else if (number < wordGap)
                    {
                        shown.Add(null);
                    }
                }
                else
                {
                    switch (word)
                    {
                        case "Tf":
                            tables = known.TryGetValue(name, out var found) ? found : known[name] = tablesOf(name);
                            break;
                        case "Tj" or "TJ":
                            Show();
                            break;
                        case "'" or "\"" or "T*":
                            result.Append('\n');
                            Show();
                            break;
                        case "Td" or "TD" when numbers.Count >= 2:
                            MoveTo(double.IsNaN(line) ? numbers[^1] : line + numbers[^1]);
                            break;
                        case "Tm" when numbers.Count == maxNumbers:
                            MoveTo(numbers[^1]);
                            break;
                        case "BT":
                            // Moves count from the origin again
                            MoveTo(double.NaN);
                            break;
                    }

                    numbers.Clear();
                    shown.Clear();
                }
            }
            else
            {
                at++;
            }
        }
    }

    /// <summary>With the first table that knows all of the numbers. Without a table, they are those of the letters.</summary>
    private static string Decode(byte[] piece, List<Table> tables)
    {
        foreach (var table in tables)
        {
            var text = new StringBuilder();
            var isKnown = true;
            for (var at = 0; at + table.Width <= piece.Length && isKnown; at += table.Width)
            {
                var code = 0;
                for (var i = 0; i < table.Width; i++)
                {
                    code = (code << 8) | piece[at + i];
                }

                isKnown = table.Letters.TryGetValue(code, out var letters);
                text.Append(letters);
            }

            if (isKnown || ReferenceEquals(table, tables[^1]))
            {
                return text.ToString();
            }
        }

        return string.Concat(Encoding.Latin1.GetString(piece).Where(ch => !char.IsControl(ch)));
    }

    private sealed record Table(int Width, Dictionary<int, string> Letters);

    private Table ReadTable(string source)
    {
        const int maxRange = 0x10000;
        var letters = new Dictionary<int, string>();
        var width = CodeSpace().Match(source) is { Success: true } space ? Math.Clamp(space.Groups["code"].Length / 2, 1, 4) : 1;
        foreach (Match section in Section().Matches(source))
        {
            var isRange = section.Groups["kind"].Value == "range";
            var values = Value().Matches(section.Groups["values"].Value);
            for (var i = 0; i + (isRange ? 2 : 1) < values.Count && _lettersLeft > 0;)
            {
                var from = Code(values[i].Value);
                if (!isRange)
                {
                    letters[from] = Letters(values[i + 1].Value, 0);
                    _lettersLeft--;
                    i += 2;
                    continue;
                }

                var count = Math.Clamp(Code(values[i + 1].Value) - (long)from + 1, 0, Math.Min(maxRange, _lettersLeft));
                i += 2;
                if (values[i].Value == "[")
                {
                    for (i++; i < values.Count && values[i].Value != "]"; i++)
                    {
                        letters[from++] = Letters(values[i].Value, 0);
                        _lettersLeft--;
                    }

                    i++;
                    continue;
                }

                for (var n = 0; n < count; n++)
                {
                    letters[from + n] = Letters(values[i].Value, n);
                }

                _lettersLeft -= (int)count;
                i++;
            }
        }

        return new Table(width, letters);
    }

    private static int Code(string value) => int.TryParse(value.AsSpan().Trim("<> \r\n\t"), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var code) ? code : -1;

    /// <param name="offset">How far the letter is behind the first one of its range.</param>
    private static string Letters(string value, int offset)
    {
        var bytes = PdfText.DecodeHex(Encoding.Latin1.GetBytes(value.Trim('<', '>')));
        if (bytes.Length is 0 or > 64)
        {
            return string.Empty;
        }

        if (bytes.Length == 1)
        {
            return ((char)(bytes[0] + offset)).ToString();
        }

        var letters = Encoding.BigEndianUnicode.GetString(bytes).ToCharArray();
        letters[^1] = (char)(letters[^1] + offset);
        return new string(letters);
    }

    private static readonly SearchValues<byte> Signs = SearchValues.Create([.. Enumerable.Range('!', '~' - '!' + 1).Select(sign => (byte)sign).Except("()<>[]{}/%"u8.ToArray())]);

    /// <summary>The beginning of an object, or a name that stands for another object, such as "/F1 17 0 R".</summary>
    [GeneratedRegex(@"(?<object>\b\d{1,9}) \d{1,5} obj\b|(?<name>/[^\s()<>\[\]{}/%]{1,100})\s{1,10}(?<to>\d{1,9})\s{1,10}\d{1,5}\s{1,10}R\b", RegexOptions.CultureInvariant)]
    private static partial Regex Reference();

    [GeneratedRegex(@"/First\s{0,10}(?<value>\d{1,9})", RegexOptions.CultureInvariant)]
    private static partial Regex FirstObject();

    [GeneratedRegex(@"begincodespacerange\s{0,20}<(?<code>[0-9A-Fa-f]{2,8})>", RegexOptions.CultureInvariant)]
    private static partial Regex CodeSpace();

    [GeneratedRegex(@"beginbf(?<kind>char|range)(?<values>[^a-z]*(?:[a-f][^a-z]*)*?)endbf", RegexOptions.CultureInvariant)]
    private static partial Regex Section();

    [GeneratedRegex(@"<[0-9A-Fa-f\s]{0,200}>|[\[\]]", RegexOptions.CultureInvariant)]
    private static partial Regex Value();
}
