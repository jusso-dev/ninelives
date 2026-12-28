using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Puts together what a reader of a PDF sees. The file has it in pieces of a few letters with a place for each, and most
/// programs number the letters of each font anew, with a table that says which letter a number stands for.
/// </summary>
internal sealed partial class PdfShownText(Func<bool>? isOutOfTime = null)
{
    /// <summary>For a letter that nobody can tell from the file.</summary>
    public const char Unknown = '\uFFFD';

    private const int MaxText = 2 * 1024 * 1024;
    private const int MaxContent = 16 * 1024 * 1024;
    private const int MaxStreams = 10_000;
    private const int MaxLetters = 1_000_000;
    private const int MaxFonts = 5_000;
    private const int MaxReferences = 200_000;
    private const int MaxWidths = 500_000;

    // For the lists of all fonts, which can share one, and for looking for names in the objects of the file
    private const long MaxLists = 16L * 1024 * 1024;
    private const long MaxSearch = 512L * 1024 * 1024;

    private readonly List<(int? Number, string Dictionary, byte[] Content)> _streams = [];
    private readonly StringBuilder _packedObjects = new();
    private readonly Dictionary<int, string> _objects = [];
    private readonly Dictionary<int, Font> _fonts = [];
    private readonly Dictionary<int, (int Width, Dictionary<int, string> Letters)> _tables = [];
    private Dictionary<int, byte[]> _contents = [];
    private int _contentLeft = MaxContent;
    private int _lettersLeft = MaxLetters;
    private int _referencesLeft = MaxReferences;
    private int _widthsLeft = MaxWidths;
    private long _searchLeft = MaxSearch;
    private long _listsLeft = MaxLists;
    private long _letters;
    private long _unknownLetters;

    /// <summary>False when there is more text than is read.</summary>
    public bool IsComplete { get; private set; } = true;

    /// <summary>True when the file does not say which letters most of it has, which a reader sees all the same.</summary>
    public bool IsMostlyUnknown => _unknownLetters > 100 && _unknownLetters > _letters / 2;

    /// <summary>False when it is time to stop, or when names were searched for too often.</summary>
    private bool CanGoOn()
    {
        if (_searchLeft > 0 && isOutOfTime?.Invoke() != true)
        {
            return true;
        }

        IsComplete = false;
        return false;
    }

    /// <param name="number">The number of the object that the stream belongs to, or null.</param>
    public void Add(byte[] stream, int? number, string dictionary)
    {
        if (stream.Length == 0 || !(ShowsText(stream) || stream.AsSpan().IndexOf("begincmap"u8) >= 0))
        {
            return;
        }

        if (stream.Length > _contentLeft || _streams.Count >= MaxStreams)
        {
            IsComplete = false;
            return;
        }

        _contentLeft -= stream.Length;
        _streams.Add((number, dictionary, stream));
    }

    /// <summary>Objects that are packed into a stream have their numbers at its beginning.</summary>
    public void AddObjects(byte[] stream, string dictionary)
    {
        if (!int.TryParse(FirstObject().Match(dictionary).Groups["value"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var first) || first > stream.Length)
        {
            // No program can read it without that
            return;
        }

        if (_packedObjects.Length + stream.Length > MaxContent)
        {
            IsComplete = false;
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

    /// <param name="objects">The objects of the file with their names decoded, without those from streams.</param>
    /// <param name="notes">All objects, also those from streams.</param>
    public string Read(string objects, string notes)
    {
        if (_streams.Count == 0)
        {
            return string.Empty;
        }

        ReadObjects(objects);
        ReadObjects(PdfText.DecodeNames(_packedObjects.ToString()));
        _contents = _streams.Where(s => s.Number is not null).GroupBy(s => s.Number!.Value).ToDictionary(g => g.Key, g => g.Last().Content);
        var result = new StringBuilder();
        var isRead = new HashSet<byte[]>(ReferenceEqualityComparer.Instance);

        // The text of a page can be cut into several streams anywhere
        foreach (var (_, page) in _objects.Where(o => IsPage().IsMatch(o.Value)).TakeWhile(_ => result.Length < MaxText && CanGoOn()))
        {
            var parts = Numbers(ValueOf(page, "/Contents")).Take(MaxStreams).Select(n => _contents.GetValueOrDefault(n)).OfType<byte[]>().Where(isRead.Add).ToList();
            if (parts.Count > 0)
            {
                ReadPage([.. parts.SelectMany(p => p.Append((byte)'\n'))], FontsOf(page), result);
            }
        }

        // Forms, the looks of fields and notes, and whatever belongs to no page
        foreach (var (_, dictionary, content) in _streams.Where(s => ShowsText(s.Content) && isRead.Add(s.Content)).TakeWhile(_ => result.Length < MaxText && CanGoOn()))
        {
            ReadPage(content, FontsOf(dictionary), result);
        }

        foreach (Match note in Note().Matches(notes).Take(MaxStreams))
        {
            Append(result, $"{note.Groups["text"].Value}\n");
        }

        IsComplete &= result.Length < MaxText;
        return result.ToString();
    }

    private void Append(StringBuilder result, string text) => result.Append(text, 0, Math.Min(text.Length, Math.Max(0, MaxText - result.Length)));

    private void ReadObjects(string text)
    {
        const int maxObjects = 200_000;
        var (number, start) = (-1, 0);
        foreach (var found in ObjectStart().EnumerateMatches(text))
        {
            Keep(found.Index);
            number = int.TryParse(text.AsSpan(found.Index, text.AsSpan(found.Index).IndexOf(' ')), NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : -1;
            start = found.Index + found.Length;
        }

        Keep(text.Length);

        void Keep(int end)
        {
            // Those of a page or a font are short, except for the widths of its letters
            const int maxLength = 256 * 1024;
            if (number >= 0 && _objects.Count < maxObjects && end - start < maxLength)
            {
                _objects[number] = text[start..end];
            }
        }
    }

    /// <summary>What is behind a name in a dictionary: another dictionary, a list, or one word. A reference is followed.</summary>
    private string ValueOf(string dictionary, string name)
    {
        _searchLeft -= dictionary.Length;
        if (_searchLeft < 0)
        {
            return string.Empty;
        }

        for (var at = dictionary.IndexOf(name, StringComparison.Ordinal); at >= 0; at = dictionary.IndexOf(name, at + 1, StringComparison.Ordinal))
        {
            var start = at + name.Length;
            if (start < dictionary.Length && (char.IsLetterOrDigit(dictionary[start]) || dictionary[start] is '-' or '_' or '.'))
            {
                // The beginning of a longer name
                continue;
            }

            while (start < dictionary.Length && char.IsWhiteSpace(dictionary[start]))
            {
                start++;
            }

            var value = dictionary[start..EndOfValue(dictionary, start)];
            return OnlyReference().Match(value) is { Success: true } reference && int.TryParse(reference.Groups["to"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var number) &&
                _objects.TryGetValue(number, out var target) && !_contents.ContainsKey(number) ? target : value;
        }

        return string.Empty;
    }

    private static int EndOfValue(string text, int start)
    {
        var depth = 0;
        var at = start;
        for (; at < text.Length; at++)
        {
            if (text[at] is '[' or '<')
            {
                depth++;
            }
            else if (text[at] is ']' or '>')
            {
                if (--depth <= 0)
                {
                    return depth < 0 ? at : at + 1;
                }
            }
            else if (depth == 0 && at > start && text[at] == '/')
            {
                break;
            }
        }

        return at;
    }

    private IEnumerable<int> Numbers(string references)
    {
        for (var found = OneReference().Match(references); found.Success; found = found.NextMatch())
        {
            if (--_referencesLeft < 0)
            {
                IsComplete = false;
                yield break;
            }

            if (int.TryParse(found.Groups["to"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var number))
            {
                yield return number;
            }
        }
    }

    /// <summary>The fonts that a page or a form has names for. A page can have them from the group that it is in.</summary>
    private Func<string, Font?> FontsOf(string owner)
    {
        const int maxParents = 20;
        var known = new Dictionary<string, Font?>(StringComparer.Ordinal);
        var lists = new List<string>();
        for (var i = 0; i < maxParents && owner.Length > 0; i++)
        {
            if (ValueOf(ValueOf(owner, "/Resources"), "/Font") is { Length: > 0 } list)
            {
                lists.Add(list);
            }

            owner = ValueOf(owner, "/Parent");
        }

        return name =>
        {
            if (!known.TryGetValue(name, out var font))
            {
                font = lists.Select(list => FontNamed(list, name)).FirstOrDefault(f => f is not null);
                known[name] = font;
            }

            return font;
        };
    }

    private Font? FontNamed(string list, string name)
    {
        _searchLeft -= list.Length;
        if (name.Length < 2 || !CanGoOn())
        {
            return null;
        }

        for (var at = list.IndexOf(name, StringComparison.Ordinal); at >= 0; at = list.IndexOf(name, at + 1, StringComparison.Ordinal))
        {
            var start = at + name.Length;
            if (start < list.Length && (char.IsWhiteSpace(list[start]) || list[start] == '<'))
            {
                var value = list[start..EndOfValue(list, start)].Trim();
                return OnlyReference().Match(value) is { Success: true } reference && int.TryParse(reference.Groups["to"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
                    ? _fonts.TryGetValue(number, out var known) ? known
                        : IsWithin(_fonts.Count < MaxFonts) && _objects.TryGetValue(number, out var body) ? _fonts[number] = ReadFont(body) : null
                    : value.StartsWith("<<", StringComparison.Ordinal) ? ReadFont(value) : null;
            }
        }

        return null;
    }

    private bool IsWithin(bool isWithin)
    {
        IsComplete &= isWithin;
        return isWithin;
    }

    private Font ReadFont(string body)
    {
        var widths = new Dictionary<int, double>();
        var usual = -1.0;
        var inner = ValueOf(body, "/DescendantFonts");
        if (Numbers(inner).Cast<int?>().FirstOrDefault() is { } descendant && _objects.TryGetValue(descendant, out var found))
        {
            inner = found;
        }

        var isWide = body.Contains("/Type0", StringComparison.Ordinal);
        if (isWide)
        {
            usual = NumberOf(ValueOf(inner, "/DW"), 1000);
            ReadWidths(Beginning(ValueOf(inner, "/W"), 1024 * 1024), widths);
        }
        else
        {
            var code = (int)NumberOf(ValueOf(body, "/FirstChar"), 0);
            const int maxWidths = 256;
            foreach (var width in Words(Beginning(ValueOf(body, "/Widths"), maxWidths * 16)).Take(maxWidths))
            {
                widths[code++] = NumberOf(width, 0);
            }
        }

        var table = OnlyReference().Match(RawValueOf(body, "/ToUnicode")) is { Success: true } reference && int.TryParse(reference.Groups["to"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var number) &&
            _contents.TryGetValue(number, out var source) ? _tables.TryGetValue(number, out var known) ? known : _tables[number] = ReadTable(Encoding.Latin1.GetString(source)) : default;
        // The table of an ordinary font can be written for two bytes, although its numbers have one
        return new Font(!isWide ? 1 : table.Letters is null ? 2 : table.Width, table.Letters, widths, usual, isWide, isWide ? null : ReadNames(Beginning(ValueOf(ValueOf(body, "/Encoding"), "/Differences"), 16 * 1024)), CharacterSetOf(body, isWide));
    }

    /// <summary>As much of a list as a font can need. Thousands of fonts can share one that is long.</summary>
    private string Beginning(string list, int most)
    {
        list = list.Length <= most ? list : list[..most];
        _listsLeft -= list.Length;
        return IsWithin(_listsLeft >= 0) ? list : string.Empty;
    }

    private enum CharacterSet
    {
        /// <summary>The font says what its numbers are.</summary>
        OfTheFont,

        /// <summary>The numbers are those of Unicode.</summary>
        Unicode,

        /// <summary>One of the older ones for Chinese, Japanese or Korean, which are not read here.</summary>
        EastAsian
    }

    private CharacterSet CharacterSetOf(string body, bool isWide)
    {
        var encoding = isWide ? ValueOf(body, "/Encoding") : string.Empty;
        return encoding.Contains("-UCS2-", StringComparison.Ordinal) || encoding.Contains("-UTF16-", StringComparison.Ordinal) ? CharacterSet.Unicode
            : encoding.StartsWith('/') && !encoding.StartsWith("/Identity", StringComparison.Ordinal) ? CharacterSet.EastAsian : CharacterSet.OfTheFont;
    }

    /// <summary>A font can say with their names which letters its numbers stand for: a first number, and the names from there on.</summary>
    private static Dictionary<int, string>? ReadNames(string list)
    {
        if (list.Length == 0)
        {
            return null;
        }

        const int maxNames = 1_000;
        var names = new Dictionary<int, string>();
        var code = 0;
        foreach (var word in NameOrNumber().Matches(list).Take(maxNames).Select(m => m.Value))
        {
            if (word[0] != '/')
            {
                code = (int)NumberOf(word, 0);
                continue;
            }

            names[code++] = LetterNamed(word[1..]);
        }

        return names;
    }

    private static string LetterNamed(string name)
    {
        name = name.Split('.')[0];
        return name.Length == 1 ? name
            : OtherNames.TryGetValue(name, out var letter) ? letter
            : UnicodeName().Match(name) is { Success: true } unicode && int.TryParse(unicode.Groups["code"].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var code) && Rune.IsValid(code) ? new Rune(code).ToString()
            : name.Length == 9 && name.StartsWith("afii10", StringComparison.Ordinal) && int.TryParse(name.AsSpan(6), NumberStyles.None, CultureInfo.InvariantCulture, out var cyrillic) ? Cyrillic(cyrillic)
            : name.Length > 1 && char.IsAsciiLetter(name[0]) && Accents.Any(accent => name.EndsWith(accent, StringComparison.Ordinal)) ? name[..1]
            : Unknown.ToString();
    }

    /// <summary>Numbered from 017 for the capitals and from 065 for the others, each with one more letter in the middle.</summary>
    private static string Cyrillic(int number)
    {
        const int extra = 6;
        var (first, alphabet, other) = number is >= 17 and <= 49 ? (17, '\u0410', '\u0401') : number is >= 65 and <= 97 ? (65, '\u0430', '\u0451') : (0, Unknown, Unknown);
        var place = number - first;
        return (first == 0 ? Unknown : place == extra ? other : (char)(alphabet + place - (place > extra ? 1 : 0))).ToString();
    }

    private static readonly string[] Accents = ["acute", "grave", "circumflex", "dieresis", "tilde", "cedilla", "caron", "ring", "slash", "macron", "ogonek", "breve", "dotaccent", "commaaccent"];

    private static readonly Dictionary<string, string> OtherNames = new(StringComparer.Ordinal)
    {
        ["space"] = " ",
        ["nbspace"] = " ",
        ["exclam"] = "!",
        ["quotedbl"] = "\"",
        ["numbersign"] = "#",
        ["dollar"] = "$",
        ["percent"] = "%",
        ["ampersand"] = "&",
        ["quotesingle"] = "'",
        ["quoteright"] = "\u2019",
        ["quoteleft"] = "\u2018",
        ["quotedblleft"] = "\u201C",
        ["quotedblright"] = "\u201D",
        ["parenleft"] = "(",
        ["parenright"] = ")",
        ["asterisk"] = "*",
        ["plus"] = "+",
        ["comma"] = ",",
        ["hyphen"] = "-",
        ["minus"] = "-",
        ["sfthyphen"] = "-",
        ["period"] = ".",
        ["slash"] = "/",
        ["zero"] = "0",
        ["one"] = "1",
        ["two"] = "2",
        ["three"] = "3",
        ["four"] = "4",
        ["five"] = "5",
        ["six"] = "6",
        ["seven"] = "7",
        ["eight"] = "8",
        ["nine"] = "9",
        ["colon"] = ":",
        ["semicolon"] = ";",
        ["less"] = "<",
        ["equal"] = "=",
        ["greater"] = ">",
        ["question"] = "?",
        ["at"] = "@",
        ["bracketleft"] = "[",
        ["backslash"] = "\\",
        ["bracketright"] = "]",
        ["asciicircum"] = "^",
        ["underscore"] = "_",
        ["grave"] = "`",
        ["braceleft"] = "{",
        ["bar"] = "|",
        ["braceright"] = "}",
        ["asciitilde"] = "~",
        ["ff"] = "ff",
        ["fi"] = "fi",
        ["fl"] = "fl",
        ["ffi"] = "ffi",
        ["ffl"] = "ffl",
        ["endash"] = "\u2013",
        ["emdash"] = "\u2014",
        ["bullet"] = "\u2022",
        ["ellipsis"] = "\u2026",
        ["Euro"] = "\u20AC",
        ["sterling"] = "\u00A3",
        ["germandbls"] = "\u00DF",
        ["copyright"] = "\u00A9",
        ["registered"] = "\u00AE",
        ["trademark"] = "\u2122",
        ["section"] = "\u00A7",
        ["dotlessi"] = "i"
    };

    /// <summary>What Windows has where the other character sets have nothing that shows.</summary>
    private const string WindowsLetters = "\u20AC\uFFFD\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u0160\u2039\u0152\uFFFD\u017D\uFFFD\uFFFD\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u0161\u203A\u0153\uFFFD\u017E\u0178";

    [GeneratedRegex(@"/[^\s/\[\]<>()]{1,60}|\d{1,5}", RegexOptions.CultureInvariant)]
    private static partial Regex NameOrNumber();

    [GeneratedRegex(@"^u(?:ni)?(?<code>[0-9A-F]{4,6})$", RegexOptions.CultureInvariant)]
    private static partial Regex UnicodeName();

    private static string RawValueOf(string dictionary, string name) =>
        dictionary.IndexOf(name, StringComparison.Ordinal) is var at and >= 0 ? dictionary[(at + name.Length)..EndOfValue(dictionary, at + name.Length)].Trim() : string.Empty;

    private static double NumberOf(string text, double otherwise) =>
        double.TryParse(text.AsSpan().Trim(" \r\n\t[]"), NumberStyles.Float, CultureInfo.InvariantCulture, out var number) && double.IsFinite(number) ? number : otherwise;

    private static IEnumerable<string> Words(string list) => list.Replace("[", " [ ", StringComparison.Ordinal).Replace("]", " ] ", StringComparison.Ordinal)
        .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Where(word => word is not ("[" or "]"));

    /// <summary>Either a first number with a list of widths, or a first and a last number with one width for all.</summary>
    private void ReadWidths(string list, Dictionary<int, double> widths)
    {
        const int maxCode = 0xFFFF;
        var words = list.Replace("[", " [ ", StringComparison.Ordinal).Replace("]", " ] ", StringComparison.Ordinal).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        for (var i = 1; i + 1 < words.Length && _widthsLeft > 0;)
        {
            var from = (int)Math.Clamp(NumberOf(words[i], 0), 0, maxCode);
            if (words[i + 1] == "[")
            {
                for (i += 2; i < words.Length && words[i] != "]" && --_widthsLeft > 0; i++)
                {
                    widths[Math.Min(maxCode, from++)] = NumberOf(words[i], 0);
                }

                i++;
            }
            else
            {
                var to = (int)Math.Clamp(NumberOf(words[i + 1], 0), 0, maxCode);
                var width = i + 2 < words.Length ? NumberOf(words[i + 2], 0) : 0;
                for (; from <= to && --_widthsLeft > 0; from++)
                {
                    widths[from] = width;
                }

                i += 3;
            }
        }
    }

    public static bool ShowsText(ReadOnlySpan<byte> stream) =>
        stream.IndexOf("Tj"u8) >= 0 || stream.IndexOf("TJ"u8) >= 0 || (stream.IndexOf("BT"u8) >= 0 && stream.IndexOf("Tf"u8) >= 0);

    /// <param name="Width">How many bytes a number has.</param>
    /// <param name="Letters">What the numbers stand for, or null when the font has no table.</param>
    /// <param name="Names">What the font itself says about its numbers.</param>
    /// <param name="Usual">The width of a letter without one of its own, or -1.</param>
    private sealed record Font(int Width, Dictionary<int, string>? Letters, Dictionary<int, double> Widths, double Usual, bool IsWide, Dictionary<int, string>? Names, CharacterSet Set);

    private void ReadPage(byte[] page, Func<string, Font?> fontOf, StringBuilder result)
    {
        const int maxNumbers = 6;
        const int maxUnfinished = 100;

        // As a part of the size of the letters
        const double blank = 0.16;
        const double lineHeight = 0.4;
        var unfinished = 0;
        Font? font = null;
        var shown = new List<(byte[]? Piece, double Gap)>();
        var numbers = new List<double>();
        var name = string.Empty;
        var isInArray = false;
        var isInPicture = false;

        // What turns the units of the text into those of the page, and where the last letter has ended there
        var (size, spacing, wordSpacing, leading) = (1.0, 0.0, 0.0, 0.0);
        var (text, view) = (Matrix.One, Matrix.One);
        var views = new Stack<Matrix>();
        var (x, y, lineX, lineY) = (0.0, 0.0, 0.0, 0.0);
        (double X, double Y)? last = null;

        void Show()
        {
            foreach (var (piece, gap) in shown)
            {
                if (piece is null)
                {
                    x -= gap / 1000 * size;
                    continue;
                }

                var all = text.Then(view);
                if (last is { } end && result.Length > 0 && result[^1] is not ('\n' or ' '))
                {
                    var (along, across) = all.Between(end, all.Of(x, y));
                    Append(result, Math.Abs(across) >= lineHeight * Math.Abs(size) ? "\n" : IsApart(along * Math.Sign(size) / Math.Abs(size)) ? " " : string.Empty);
                }

                // Blanks can be wider than the font has them, so that the lines end in one place
                var blanks = (font?.Width ?? 1) == 1 ? piece.AsSpan().Count((byte)' ') : 0;
                x += (Decode(piece, font, result) * size) + (piece.Length / (font?.Width ?? 1) * spacing) + (blanks * wordSpacing);
                last = all.Of(x, y);
            }

            shown.Clear();
        }

        // The widths of some letters are only estimated, so one can seem to begin inside of the one before
        static bool IsApart(double gap) => gap is > blank or < -1;

        void MoveTo(double newX, double newY) => (lineX, lineY, x, y) = (newX, newY, newX, newY);

        for (var at = 0; at < page.Length && result.Length < MaxText;)
        {
            var sign = page[at];
            if (sign == '(')
            {
                var value = new List<byte>();
                var behind = PdfText.ReadString(page, at + 1, value);
                if (behind < 0)
                {
                    // Each of them costs a search for its end
                    if (++unfinished > maxUnfinished)
                    {
                        IsComplete = false;
                        return;
                    }

                    at++;
                    continue;
                }

                shown.Add(([.. value], 0));
                at = behind;
            }
            else if (sign == '<' && at + 1 < page.Length && page[at + 1] != '<')
            {
                var length = page.AsSpan(at).IndexOf((byte)'>');
                if (length < 0)
                {
                    return;
                }

                shown.Add((PdfText.DecodeHex(page.AsSpan(at + 1, length)), 0));
                at += length + 1;
            }
            else if (sign is (byte)'[' or (byte)']')
            {
                isInArray = sign == '[';
                at++;
            }
            else if (sign == '%')
            {
                at = page.AsSpan(at).IndexOfAny((byte)'\r', (byte)'\n') is var next and >= 0 ? at + next : page.Length;
            }
            else if (sign == '/' || Signs.Contains(sign))
            {
                var next = page.AsSpan(at + 1).IndexOfAnyExcept(Signs) is var length and >= 0 ? at + 1 + length : page.Length;
                const int maxWord = 200;
                var word = Encoding.Latin1.GetString(page, at, Math.Min(maxWord, next - at));
                at = next;
                if (sign == '/')
                {
                    name = PdfText.DecodeNames(word);
                    continue;
                }

                if (char.IsAsciiDigit(word[0]) || word[0] is '-' or '+' or '.')
                {
                    var number = NumberOf(word, 0);
                    if (isInArray)
                    {
                        shown.Add((null, number));
                    }
                    else
                    {
                        numbers.Add(number);
                        if (numbers.Count > maxNumbers)
                        {
                            numbers.RemoveAt(0);
                        }
                    }

                    continue;
                }

                switch (word)
                {
                    case "Tf" when numbers.Count > 0:
                        (font, size) = (fontOf(name), numbers[^1] == 0 ? 1 : numbers[^1]);
                        break;
                    case "Tc" when numbers.Count > 0:
                        spacing = numbers[^1];
                        break;
                    case "Tw" when numbers.Count > 0:
                        wordSpacing = numbers[^1];
                        break;
                    case "TL" when numbers.Count > 0:
                        leading = numbers[^1];
                        break;
                    case "Tj" or "TJ":
                        Show();
                        break;
                    case "'" or "\"":
                        MoveTo(lineX, lineY - (leading == 0 ? size : leading));
                        Show();
                        break;
                    case "T*":
                        MoveTo(lineX, lineY - (leading == 0 ? size : leading));
                        break;
                    case "Td" or "TD" when numbers.Count >= 2:
                        leading = word == "TD" ? -numbers[^1] : leading;
                        MoveTo(lineX + numbers[^2], lineY + numbers[^1]);
                        break;
                    case "q" when views.Count < 100:
                        views.Push(view);
                        break;
                    case "Q" when views.Count > 0:
                        view = views.Pop();
                        break;
                    case "cm" when numbers.Count == maxNumbers:
                        view = new Matrix(numbers).Then(view);
                        break;
                    case "BI":
                        isInPicture = true;
                        break;
                    case "ID" when isInPicture:
                        // The data of a small picture, up to a word of its own
                        isInPicture = false;
                        at = EndOfPicture(page, at);
                        break;
                    case "Tm" when numbers.Count == maxNumbers:
                        text = new Matrix(numbers);
                        MoveTo(0, 0);
                        break;
                    case "BT":
                        text = Matrix.One;
                        MoveTo(0, 0);
                        break;
                }

                numbers.Clear();
                shown.Clear();
            }
            else
            {
                at++;
            }
        }

        Append(result, "\n");
    }

    private static int EndOfPicture(byte[] page, int at)
    {
        static bool IsBlank(byte value) => value is (byte)' ' or (byte)'\n' or (byte)'\r' or (byte)'\t';
        for (var next = page.AsSpan(at).IndexOf("EI"u8); next >= 0; next = page.AsSpan(at).IndexOf("EI"u8))
        {
            at += next + 2;
            if (at - 3 >= 0 && IsBlank(page[at - 3]) && (at >= page.Length || IsBlank(page[at])))
            {
                return at;
            }
        }

        return page.Length;
    }

    /// <summary>How the page turns, moves and stretches what is on it.</summary>
    private readonly record struct Matrix(double A, double B, double C, double D, double E, double F)
    {
        public static readonly Matrix One = new(1, 0, 0, 1, 0, 0);

        public Matrix(List<double> numbers)
            : this(numbers[0], numbers[1], numbers[2], numbers[3], numbers[4], numbers[5])
        {
        }

        public Matrix Then(Matrix next) => new(
            (A * next.A) + (B * next.C), (A * next.B) + (B * next.D), (C * next.A) + (D * next.C), (C * next.B) + (D * next.D),
            (E * next.A) + (F * next.C) + next.E, (E * next.B) + (F * next.D) + next.F);

        public (double X, double Y) Of(double x, double y) => ((x * A) + (y * C) + E, (x * B) + (y * D) + F);

        /// <summary>How far one place is from another along the line and across it, in units of the text.</summary>
        public (double Along, double Across) Between((double X, double Y) from, (double X, double Y) to)
        {
            var (x, y) = (to.X - from.X, to.Y - from.Y);
            var length = (A * A) + (B * B);
            return length is > 0 and < double.PositiveInfinity ? (((x * A) + (y * B)) / length, ((y * A) - (x * B)) / length) : (0, double.PositiveInfinity);
        }
    }

    /// <summary>Writes down the letters, and returns how wide they are as a part of their size.</summary>
    private double Decode(byte[] piece, Font? font, StringBuilder result)
    {
        var bytes = font?.Width ?? 1;
        var sum = 0.0;
        for (var at = 0; at + bytes <= piece.Length && result.Length < MaxText; at += bytes)
        {
            var code = 0;
            for (var i = 0; i < bytes; i++)
            {
                code = (code << 8) | piece[at + i];
            }

            // Without a table, the numbers of a font are those of the letters, unless there are thousands of them
            var letters = font?.Letters?.GetValueOrDefault(code) ?? font?.Names?.GetValueOrDefault(code) ?? (font?.Set == CharacterSet.Unicode ? ((char)code).ToString() : null)
                ?? (font?.IsWide == true || font?.Letters is not null || code is < ' ' or 0x7F ? Unknown.ToString() : code is >= 0x80 and < 0xA0 ? WindowsLetters[code - 0x80].ToString() : ((char)code).ToString());
            _letters++;
            _unknownLetters += letters is [Unknown] && font?.Set != CharacterSet.EastAsian ? 1 : 0;
            Append(result, letters);
            sum += font?.Widths.TryGetValue(code, out var width) == true ? width : font?.Usual >= 0 ? font.Usual : UsualWidth(letters);
        }

        return sum / 1000;
    }

    /// <summary>Roughly that of Helvetica, for the fonts that every program has.</summary>
    private static double UsualWidth(string letters) => letters.Length == 0 ? 0 : letters[0] switch
    {
        'i' or 'j' or 'l' or '\'' or '|' => 222,
        ' ' or 'f' or 't' or 'I' or '.' or ',' or ':' or ';' or '/' or '\\' or '!' or '[' or ']' => 278,
        'r' or '(' or ')' or '-' => 333,
        'c' or 'k' or 's' or 'v' or 'x' or 'y' or 'z' or 'J' => 500,
        'm' or 'M' => 833,
        'w' or 'C' or 'D' or 'H' or 'N' or 'R' or 'U' => 722,
        'W' => 944,
        'G' or 'O' or 'Q' => 778,
        'A' or 'B' or 'E' or 'K' or 'P' or 'S' or 'V' or 'X' or 'Y' or '&' => 667,
        '@' => 1015,
        _ => 556
    };

    private (int Width, Dictionary<int, string> Letters) ReadTable(string source)
    {
        const int maxRange = 0x10000;
        var letters = new Dictionary<int, string>();
        var width = CodeSpace().Match(source) is { Success: true } space ? Math.Clamp(space.Groups["code"].Length / 2, 1, 4) : 1;
        foreach (var part in Section().EnumerateMatches(source))
        {
            var section = source.AsSpan(part.Index, part.Length);
            var isRange = section.StartsWith("beginbfrange");
            var values = new List<string>();
            var list = -1;
            foreach (var found in Value().EnumerateMatches(section))
            {
                if (_lettersLeft <= 0)
                {
                    IsComplete = false;
                    return (width, letters);
                }

                var value = section.Slice(found.Index, found.Length).ToString();
                if (value == "[")
                {
                    list = values.Count == 2 ? 0 : -1;
                    continue;
                }

                if (value == "]")
                {
                    values.Clear();
                    list = -1;
                    continue;
                }

                if (list >= 0)
                {
                    letters[Code(values[0]) + list++] = Letters(value, 0);
                    _lettersLeft--;
                    continue;
                }

                values.Add(value);
                if (!isRange && values.Count == 2)
                {
                    letters[Code(values[0])] = Letters(value, 0);
                    _lettersLeft--;
                    values.Clear();
                }
                else if (isRange && values.Count == 3)
                {
                    var from = Code(values[0]);
                    var count = (int)Math.Clamp(Code(values[1]) - (long)from + 1, 0, Math.Min(maxRange, _lettersLeft));
                    for (var n = 0; n < count; n++)
                    {
                        letters[from + n] = Letters(value, n);
                    }

                    _lettersLeft -= Math.Max(1, count);
                    values.Clear();
                }
            }
        }

        return (width, letters);
    }

    private static int Code(string value) => int.TryParse(value.AsSpan().Trim("<> \r\n\t"), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var code) && code is >= 0 and <= 0xFFFFFF ? code : 0;

    /// <param name="offset">How far the letter is behind the first one of its range.</param>
    private static string Letters(string value, int offset)
    {
        const int maxBytes = 16;
        var bytes = PdfText.DecodeHex(Encoding.Latin1.GetBytes(value.Trim('<', '>')));
        if (bytes.Length is 0 or > maxBytes)
        {
            return string.Empty;
        }

        var letters = bytes.Length == 1 ? [(char)bytes[0]] : Encoding.BigEndianUnicode.GetString(bytes).ToCharArray();
        letters[^1] = (char)((letters[^1] + offset) & 0xFFFF);
        return new string(letters);
    }

    private static readonly SearchValues<byte> Signs = SearchValues.Create([.. Enumerable.Range('!', '~' - '!' + 1).Select(sign => (byte)sign).Except("()<>[]{}/%"u8.ToArray())]);

    [GeneratedRegex(@"/Type\s{0,20}/Page(?![A-Za-z])", RegexOptions.CultureInvariant)]
    private static partial Regex IsPage();

    [GeneratedRegex(@"\b\d{1,9} \d{1,5} obj\b", RegexOptions.CultureInvariant)]
    private static partial Regex ObjectStart();

    [GeneratedRegex(@"^\s*(?<to>\d{1,9})\s+\d{1,5}\s+R\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex OnlyReference();

    [GeneratedRegex(@"\b(?<to>\d{1,9})\s{1,10}\d{1,5}\s{1,10}R\b", RegexOptions.CultureInvariant)]
    private static partial Regex OneReference();

    /// <summary>The text of a note or a field, which a reader shows on the page or when somebody points at it.</summary>
    [GeneratedRegex(@"/(?:Contents|V)\s{0,20}\(\n(?<text>[^\n]+)\n\)", RegexOptions.CultureInvariant)]
    private static partial Regex Note();

    [GeneratedRegex(@"/First\s{0,10}(?<value>\d{1,9})", RegexOptions.CultureInvariant)]
    private static partial Regex FirstObject();

    [GeneratedRegex(@"begincodespacerange\s{0,20}<(?<code>[0-9A-Fa-f]{2,8})>", RegexOptions.CultureInvariant)]
    private static partial Regex CodeSpace();

    [GeneratedRegex(@"beginbf(?:char|range)[^a-z]*(?:[a-f][^a-z]*)*?endbf", RegexOptions.CultureInvariant)]
    private static partial Regex Section();

    [GeneratedRegex(@"<[0-9A-Fa-f\s]{0,200}>|[\[\]]", RegexOptions.CultureInvariant)]
    private static partial Regex Value();
}
