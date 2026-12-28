using System.Buffers.Binary;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Reads the texts of a workbook from before 2007. In the file, the sign behind a text belongs to something else, such as the
/// next step of a formula, and can be a letter. Who only looks for readable text finds "https://sign-in.example/aB".
/// </summary>
internal sealed class WorkbookText
{
    private const int Formula = 0x06;
    private const int SharedFormula = 0x4BC;
    private const int ArrayFormula = 0x221;
    private const int SharedStrings = 0xFC;
    private const int Continue = 0x3C;
    private const int BeginOfFile = 0x809;
    private const int Result = 0x207;
    private const int Label = 0x204;
    private const int FormattedLabel = 0xD6;
    private const int Name = 0x18;
    private const int Condition = 0x1B1;
    private const int Validation = 0x1BE;
    private const int MaxText = 32 * 1024 * 1024;

    private readonly StringBuilder _text = new();
    private readonly StringBuilder _formulas = new();
    private readonly byte[] _workbook;
    private readonly byte[] _rest;
    private readonly AnalysisBudget _budget;
    private Layout _layout = Layout.Current;

    private WorkbookText(byte[] workbook, byte[] rest, AnalysisBudget budget)
    {
        _budget = budget;
        _workbook = workbook;
        _rest = rest;
    }

    /// <summary>How the places of cells and the lengths of texts are written.</summary>
    private enum Layout
    {
        /// <summary>Excel 5 and 95.</summary>
        Older,

        /// <summary>Excel 97 to 2003.</summary>
        Current,

        /// <summary>The binary parts of an .xlsb file.</summary>
        Packed
    }

    /// <summary>The texts, each on a line of its own.</summary>
    public string Text => _text.ToString();

    /// <summary>The workbook with nothing in the places of these texts, for whoever looks for others.</summary>
    public byte[] Rest => _rest;

    /// <summary>A formula opens an address, and the name of the site is in another cell.</summary>
    public bool HidesSite { get; private set; }

    /// <summary>The texts of formulas only.</summary>
    public string Formulas => _formulas.ToString();

    /// <summary>The records do not end where the file ends, or one of them is longer than it can be.</summary>
    public bool IsDamaged { get; private set; }

    /// <summary>There are records of a sheet, a list of texts or a link to other data in it, so it is no part for something else.</summary>
    public bool HoldsCells { get; private set; }

    /// <summary>False when the formulas are more work than those of any real workbook.</summary>
    public bool IsComplete => _budget.FormulaWorkLeft > 0;

    public static WorkbookText Read(byte[] workbook, IEnumerable<(int Type, int Start, int Length)> records, AnalysisBudget budget)
    {
        // The place of the formula in each kind of record, with its length in front of it
        const int behindCell = 20;
        const int behindRange = 8;
        const int behindArray = 12;
        const int behindPlace = 6;
        const int newestVersion = 0x600;
        const int header = 4;
        var reader = new WorkbookText(workbook, [.. workbook], budget);
        var parts = new List<(int Start, int End)>();
        var skipped = 0;
        void ReadParts()
        {
            // A text can go on in the next record
            reader.ReadTexts(parts, skipped);
            parts.Clear();
        }

        foreach (var (type, start, length) in records)
        {
            // Otherwise, the number of a record would belong to the text in front of it
            reader.Remove(start - header, start);
            var end = start + length;
            if (type == SharedStrings || (type == Result && reader._layout == Layout.Current))
            {
                const int counts = 8;
                ReadParts();
                parts.Add((start, end));
                skipped = type == SharedStrings ? counts : 0;
                continue;
            }

            if (type == Continue)
            {
                if (parts.Count > 0)
                {
                    parts.Add((start, end));
                }

                continue;
            }

            ReadParts();
            switch (type)
            {
                case BeginOfFile when length >= 2:
                    reader._layout = BinaryPrimitives.ReadUInt16LittleEndian(workbook.AsSpan(start)) >= newestVersion ? Layout.Current : Layout.Older;
                    break;
                case Formula or SharedFormula or ArrayFormula:
                    var at = start + (type switch { Formula => behindCell, SharedFormula => behindRange, _ => behindArray });
                    if (at + 2 < end && reader.IsComplete)
                    {
                        reader.ReadFormula(at + 2, Math.Min(end, at + 2 + BinaryPrimitives.ReadUInt16LittleEndian(workbook.AsSpan(at))));
                    }

                    break;
                case Name when length > 14:
                    // Its own length and that of its formula come first
                    var formula = start + 14 + (workbook[start + 3] * (reader._layout == Layout.Current && (workbook[start + 14] & 1) != 0 ? 2 : 1)) + (reader._layout == Layout.Current ? 1 : 0);
                    reader.ReadFormula(formula, Math.Min(end, formula + BinaryPrimitives.ReadUInt16LittleEndian(workbook.AsSpan(start + 4))));
                    break;
                case Condition when length > 6:
                    // Both formulas are at the end
                    var second = end - BinaryPrimitives.ReadUInt16LittleEndian(workbook.AsSpan(start + 4));
                    var first = second - BinaryPrimitives.ReadUInt16LittleEndian(workbook.AsSpan(start + 2));
                    if (first >= start + 6)
                    {
                        reader.ReadFormula(first, second);
                        reader.ReadFormula(second, end);
                    }

                    break;
                case Validation when length > 4:
                    reader.ReadValidation(start + 4, end);
                    break;
                case Result or Label or FormattedLabel:
                    var place = type == Result ? start : start + behindPlace;
                    if (reader.ReadText(ref place, end, sizeOfLength: 2) is { } text)
                    {
                        reader._text.Append(text).Append('\n');
                    }

                    break;
            }
        }

        ReadParts();
        return reader;
    }

    private string? ReadWideText(ref int at, int end, int sizeOfLength)
    {
        if (at + sizeOfLength > end || _text.Length > MaxText)
        {
            return null;
        }

        var length = (sizeOfLength == 2 ? BinaryPrimitives.ReadUInt16LittleEndian(_workbook.AsSpan(at)) : BinaryPrimitives.ReadUInt32LittleEndian(_workbook.AsSpan(at))) * 2L;
        if (at + sizeOfLength + length > end)
        {
            return null;
        }

        var text = Encoding.Unicode.GetString(_workbook, at + sizeOfLength, (int)length);
        at += sizeOfLength + (int)length;
        return text;
    }

    /// <summary>True for a sheet, a list of sheets, of texts or of comments, or a link to another workbook. The name can be any.</summary>
    /// <param name="start">The first bytes of the part.</param>
    public static bool IsPacked(ReadOnlySpan<byte> start) => start is [0x81, 0x01, ..] or [0x83, 0x01, ..] or [0x9F, 0x01, ..] or [0xF4, 0x04, ..] or [0xE8, 0x02, ..];

    /// <summary>Reads one binary part of an .xlsb file. For something else, such as the settings of a printer, it says that it is damaged.</summary>
    /// <param name="listing">Receives programs that the workbook gets data from.</param>
    public static WorkbookText ReadPacked(byte[] part, StringBuilder listing, AnalysisBudget budget)
    {
        const int cell = 8;
        const int range = 16;
        const int valueOfNumber = 8;
        const int options = 2;
        const int sizeOfLength = 4;
        var reader = new WorkbookText(part, [], budget) { _layout = Layout.Packed };
        for (var at = 0; at < part.Length;)
        {
            if (ReadNumber(part, ref at, maxBytes: 2) is not { } type || ReadNumber(part, ref at, maxBytes: 4) is not { } length || at + length > part.Length)
            {
                reader.IsDamaged = true;
                break;
            }

            var (start, end) = (at, at + length);
            at = end;
            reader.HoldsCells |= type is 129 or 131 or 159 or 360 or 429 or 628;
            switch (type)
            {
                case 8 or 9 or 10 or 11 when length > cell:
                    // The result of a formula is a text, a number, or one byte
                    start += cell;
                    if (type == 8)
                    {
                        reader.ReadShown(ref start, end);
                    }
                    else
                    {
                        start += type == 9 ? valueOfNumber : 1;
                    }

                    reader.ReadPackedFormula(start + options, end);
                    break;
                case 426 or 427:
                    // For several cells at once
                    reader.ReadPackedFormula(start + range + (type == 426 ? 1 : 0), end);
                    break;
                case 6 or 19 or 62 or 637:
                    // A text in a cell, in the list of texts, or in a comment. How it looks and how it is spoken come behind it.
                    start += type switch { 6 => cell, 62 => cell + 1, _ => 1 };
                    reader.ReadShown(ref start, end);
                    reader.FindTexts(start, end);
                    break;
                case 39 when length > 9:
                    // A name, and the formula that it stands for
                    start += 9;
                    if (reader.ReadWideText(ref start, end, sizeOfLength) is not null)
                    {
                        reader.ReadPackedFormula(start, end);
                    }

                    break;
                case 360 when length > options:
                    // Another workbook, or a program (DDE) with what it is told to do
                    var kind = part[start];
                    start += options;
                    if (kind == 1 && reader.ReadWideText(ref start, end, sizeOfLength) is { } program && reader.ReadWideText(ref start, end, sizeOfLength) is { } topic)
                    {
                        OfficeText.AddField(new StringBuilder("DDE ").Append(program).Append(' ').Append(topic), listing, new StringBuilder());
                    }

                    break;
                case 64 when reader.TryReadRule(start, end):
                    break;
                default:
                    reader.FindTexts(start, end);
                    break;
            }
        }

        return reader;
    }

    /// <summary>What the values of cells are compared with: places, two titles and two messages, and two formulas.</summary>
    /// <returns>False when the record is another one than it says.</returns>
    private bool TryReadRule(int at, int end)
    {
        const int options = 4;
        const int place = 16;
        if (at + options + 4 > end || BinaryPrimitives.ReadUInt32LittleEndian(_workbook.AsSpan(at + options)) is var places && places > (end - at) / place)
        {
            return false;
        }

        at += options + 4 + ((int)places * place);
        for (var i = 0; i < 4; i++)
        {
            if (at + 4 > end)
            {
                return false;
            }

            if (BinaryPrimitives.ReadUInt32LittleEndian(_workbook.AsSpan(at)) == uint.MaxValue)
            {
                at += 4;
            }
            else if (ReadWideText(ref at, end, sizeOfLength: 4) is { } message)
            {
                _text.Append(message).Append('\n');
            }
            else
            {
                return false;
            }
        }

        for (var i = 0; i < 2 && at + 4 <= end; i++)
        {
            var size = BinaryPrimitives.ReadUInt32LittleEndian(_workbook.AsSpan(at));
            if (size > end - at - 4)
            {
                return false;
            }

            at += 4;
            ReadFormula(at, at + (int)size);
            at += (int)size;

            // The lists of values in it
            var lists = at + 4 <= end ? BinaryPrimitives.ReadUInt32LittleEndian(_workbook.AsSpan(at)) : 0;
            if (lists > end - at - 4)
            {
                return false;
            }

            FindTexts(at, Math.Min(end, at + 4 + (int)lists), isList: true);
            at += 4 + (int)lists;
        }

        return true;
    }

    private void ReadShown(ref int at, int end)
    {
        if (ReadWideText(ref at, end, sizeOfLength: 4) is { } text)
        {
            _text.Append(text).Append('\n');
        }
    }

    private void ReadPackedFormula(int at, int end)
    {
        const int sizeOfLength = 4;
        const int maxLength = 16_384;
        if (at + sizeOfLength > end)
        {
            return;
        }

        var length = BinaryPrimitives.ReadUInt32LittleEndian(_workbook.AsSpan(at));
        at += sizeOfLength;
        if (length > maxLength || length > end - at)
        {
            // Excel writes no longer ones
            IsDamaged = true;
            return;
        }

        var behind = at + (int)length;
        ReadFormula(at, behind);

        // Lists of values that the formula has in it, such as {"a","b"}
        FindTexts(behind, end, isList: true);
    }

    /// <summary>
    /// Other records have texts in different places. An address is easy to find, and in front of the text that it belongs to is
    /// the length of that, so the search goes back to there.
    /// </summary>
    /// <param name="isList">True for the values of a formula, whose texts only have the short length.</param>
    private void FindTexts(int at, int end, bool isList = false)
    {
        const int step = 0x17;
        const int listed = 0x01;
        const int maxFormula = 16_384;
        var floor = at;
        while (FindAddress(at, end) is var found and >= 0 && _text.Length <= MaxText)
        {
            // A formula and a list of values have a mark and a short length in front of a text. Letters can look like that as
            // well, so the long length of all other texts counts for more, when there is one.
            var next = -1;
            var marked = -1;
            for (var start = found; start >= floor; start -= 2)
            {
                if (!isList && start - 4 >= floor && BinaryPrimitives.ReadUInt32LittleEndian(_workbook.AsSpan(start - 4)) is var length && length <= (end - start) / 2 && start + (length * 2) > found)
                {
                    next = start + ((int)length * 2);
                    _text.Append(Encoding.Unicode.GetString(_workbook, start, next - start)).Append('\n');
                    break;
                }

                if (marked < 0 && start - 3 >= floor && _workbook[start - 3] is step or listed && BinaryPrimitives.ReadUInt16LittleEndian(_workbook.AsSpan(start - 2)) is var count && count <= (end - start) / 2 && start + (count * 2) > found)
                {
                    marked = start;
                }

                if (start - 2 < floor || (BinaryPrimitives.ReadUInt16LittleEndian(_workbook.AsSpan(start - 2)) is < ' ' and not ('\t' or '\r' or '\n')))
                {
                    // No text has such a sign in it
                    break;
                }
            }

            if (next < 0 && marked >= 0)
            {
                next = marked + (BinaryPrimitives.ReadUInt16LittleEndian(_workbook.AsSpan(marked - 2)) * 2);
                if (_workbook[marked - 3] == step)
                {
                    next = Math.Max(next, ReadFormula(marked - 3, Math.Min(end, marked + maxFormula)));
                }
                else
                {
                    Write([Encoding.Unicode.GetString(_workbook, marked, next - marked)]);
                }
            }

            if (next < 0)
            {
                // Without a length, it goes on as long as it can be read
                for (next = found; next + 1 < end && _workbook[next + 1] == 0 && _workbook[next] is > (byte)' ' and < 0x7F; next += 2)
                {
                }

                _text.Append(Encoding.Unicode.GetString(_workbook, found, next - found)).Append('\n');
            }

            (at, floor) = (next, next);
        }
    }

    /// <summary>The next "http" or "www." in wide characters, or -1.</summary>
    private int FindAddress(int at, int end)
    {
        for (; at + 8 <= end; at++)
        {
            var isAddress = _workbook[at] switch
            {
                (byte)'h' or (byte)'H' => Has('h', 't', 't', 'p'),
                (byte)'w' or (byte)'W' => Has('w', 'w', 'w', '.'),
                _ => false
            };
            if (isAddress)
            {
                return at;
            }
        }

        return -1;

        bool Has(char first, char second, char third, char fourth) =>
            Is(0, first) && Is(2, second) && Is(4, third) && Is(6, fourth);
        bool Is(int offset, char sign) => _workbook[at + offset + 1] == 0 && char.ToLowerInvariant((char)_workbook[at + offset]) == sign;
    }

    /// <summary>Seven bits in each byte. The highest one says that there is another.</summary>
    private static int? ReadNumber(byte[] part, ref int at, int maxBytes)
    {
        var value = 0;
        for (var i = 0; i < maxBytes; i++)
        {
            if (at >= part.Length)
            {
                return null;
            }

            var next = part[at++];
            value |= (next & 0x7F) << (7 * i);
            if ((next & 0x80) == 0)
            {
                return value;
            }
        }

        // The number of a record can be as long as its bytes allow
        return maxBytes == 2 ? value : null;
    }

    /// <summary>Two titles and two messages, and what the values of a cell are compared with.</summary>
    private void ReadValidation(int at, int end)
    {
        for (var i = 0; i < 4; i++)
        {
            if (ReadText(ref at, end, sizeOfLength: 2) is not { } message)
            {
                return;
            }

            _text.Append(message).Append('\n');
        }

        for (var i = 0; i < 2 && at + 4 <= end; i++)
        {
            var length = BinaryPrimitives.ReadUInt16LittleEndian(_workbook.AsSpan(at));
            ReadFormula(at + 4, Math.Min(end, at + 4 + length));
            at += 4 + length;
        }
    }

    private void Remove(int start, int end) => _rest.AsSpan(Math.Max(0, start), end - Math.Max(0, start)).Clear();

    /// <summary>A formula is stored as steps: values are put on a pile, and functions replace those on its top.</summary>
    /// <returns>Where it ends, or the step that is not known.</returns>
    private int ReadFormula(int at, int end)
    {
        const int concatenate = 336;
        const int textOf = 130;
        const int newer = 255;
        const int join = 0x08;
        var pile = new Stack<List<string?>>();
        List<string?> Pop() => pile.Count > 0 ? pile.Pop() : [null];
        void Replace(int count, bool isJoined, bool isNamed = false)
        {
            var values = Enumerable.Range(0, Math.Min(count, pile.Count)).Select(_ => pile.Pop()).Reverse().ToList();
            if (!isJoined)
            {
                for (var i = 0; i < values.Count; i++)
                {
                    // What is behind it can go on with it, when the function is one that puts texts together
                    var goesOn = isNamed && i + 1 < values.Count && !(values[i + 1] is [{ } behind, ..] && behind.Contains("://", StringComparison.Ordinal));
                    if (goesOn && values[i] is [{ } site] && EndsAsSite(site))
                    {
                        // Most of these functions do not put anything together, so this can be all of it
                        Write([site]);
                    }

                    Write(goesOn ? [.. values[i], null] : values[i]);
                }
            }

            pile.Push(isJoined ? values.Aggregate(new List<string?>(), Join) : [null]);
        }

        List<string?> Join(List<string?> first, List<string?> second)
        {
            _budget.FormulaWorkLeft -= second.Count;
            first.AddRange(second);
            return first;
        }

        var isKnown = true;
        while (at < end && _budget.FormulaWorkLeft > 0 && isKnown)
        {
            _budget.FormulaWorkLeft--;
            var step = _workbook[at++];

            // Three classes of the same steps
            var kind = step >= 0x20 ? (step & 0x1F) | 0x20 : step;
            if (kind == 0x17)
            {
                if (ReadText(ref at, end, sizeOfLength: 1) is not { } text)
                {
                    isKnown = false;
                    break;
                }

                pile.Push(text.Length > 0 ? [text] : []);
            }
            else if (kind == join)
            {
                var second = Pop();
                pile.Push(Join(Pop(), second));
            }
            else if (kind is >= 0x03 and <= 0x11)
            {
                Replace(2, isJoined: false);
            }
            else if (kind is >= 0x12 and <= 0x14)
            {
                Replace(1, isJoined: false);
            }
            else if (kind == 0x15)
            {
                // Brackets change nothing
            }
            else if (kind == 0x19 && at + 3 <= end)
            {
                // Jumps, blanks and a sum. One of them has a list of places behind it.
                const int choose = 0x04;
                const int sum = 0x10;
                var count = BinaryPrimitives.ReadUInt16LittleEndian(_workbook.AsSpan(at + 1));
                if ((_workbook[at] & sum) != 0)
                {
                    Replace(1, isJoined: false);
                }

                at += 3 + ((_workbook[at] & choose) != 0 ? (count + 1) * 2 : 0);
            }
            else if (kind == 0x21 && at + 2 <= end)
            {
                var function = BinaryPrimitives.ReadUInt16LittleEndian(_workbook.AsSpan(at));
                at += 2;
                if (function != textOf)
                {
                    Replace(ArgumentsOf(function), isJoined: false);
                }
            }
            else if (kind == 0x22 && at + 3 <= end)
            {
                var function = BinaryPrimitives.ReadUInt16LittleEndian(_workbook.AsSpan(at + 1)) & 0x7FFF;

                // The name of a newer function is somewhere else, and it can be one that puts texts together
                Replace(_workbook[at] & 0x7F, function == concatenate, isNamed: function == newer);
                at += 3;
            }
            else if (LengthOf(kind) is { } length)
            {
                at += length;

                // These only say how a part is calculated that comes behind them
                if (kind is not (0x26 or 0x27 or 0x28 or 0x29 or 0x2E or 0x2F))
                {
                    pile.Push([null]);
                }
            }
            else if (kind == 0x18 && _layout == Layout.Packed && at < end && _workbook[at] is 0x19 or 0x1D)
            {
                // A column of a table, or a field of a pivot table
                at += _workbook[at] == 0x19 ? 13 : 5;
                pile.Push([null]);
            }
            else
            {
                isKnown = false;
            }
        }

        // One value is left of a formula that was understood. Otherwise, nobody knows what belongs behind the others.
        var isUnderstood = pile.Count == 1 && isKnown;
        foreach (var value in pile)
        {
            Write(isUnderstood ? value : [.. value, null]);
        }

        return Math.Min(at, end);
    }

    private void Write(List<string?> pieces)
    {
        var start = _text.Length;
        // This sign means something there
        HidesSite |= SpreadsheetFormula.Write(pieces.ConvertAll(piece => piece?.Replace(SpreadsheetFormula.Perhaps.ToString(), string.Empty, StringComparison.Ordinal)), _text);
        _formulas.Append(_text, start, _text.Length - start);
    }

    private static bool EndsAsSite(string text) =>
        text.Length > 0 && char.IsLetterOrDigit(text[^1]) && text.AsSpan(text.LastIndexOf('/') + 1).Contains('.');

    /// <summary>For functions whose number of arguments is not in the file, because it is always the same.</summary>
    private static int ArgumentsOf(int function) => function switch
    {
        // NA, PI, TRUE, FALSE, RAND, NOW and TODAY
        10 or 19 or 34 or 35 or 63 or 74 or 221 => 0,

        // Such as ROUND, REPT, MOD, TEXT, EXACT, POWER and COUNTIF
        27 or 30 or 39 or 48 or 97 or 117 or 165 or 212 or 213 or 252 or 274 or 275 or 276 or 285 or 288 or 299 or (>= 303 and <= 308) or
            (>= 310 and <= 315) or (>= 325 and <= 328) or 331 or 332 or 337 or 346 => 2,

        // Such as MID, DATE, TIME, the functions for databases and some of statistics
        31 or (>= 40 and <= 45) or 47 or 61 or 65 or 66 or 142 or 189 or 195 or 196 or 199 or 210 or 235 or 277 or 278 or (>= 280 and <= 282) or
            287 or (>= 290 and <= 292) or 295 or 297 or 300 or 301 or 309 or 351 => 3,

        // Such as REPLACE, SYD and NORMDIST
        119 or 143 or 207 or 273 or 286 or 289 or 293 or 302 or 316 or 350 => 4,
        _ => 1
    };

    /// <summary>How much belongs to a step, or null for one that is not known.</summary>
    private int? LengthOf(int kind) => kind switch
    {
        0x16 => 0,
        0x1C or 0x1D => 1,
        0x1E or 0x29 or 0x2E or 0x2F => 2,
        0x1F => 8,
        0x01 or 0x02 => 4,
        0x26 or 0x27 or 0x28 => 6,
        0x20 => Of(7, 7, 14),
        0x23 => Of(14, 4, 4),
        0x24 or 0x2A or 0x2C => Of(3, 4, 6),
        0x25 or 0x2B or 0x2D => Of(6, 8, 12),
        0x39 => Of(24, 6, 6),
        0x3A or 0x3C => Of(17, 6, 8),
        0x3B or 0x3D => Of(20, 10, 14),
        _ => null
    };

    private int Of(int older, int current, int packed) => _layout switch { Layout.Older => older, Layout.Current => current, _ => packed };

    private string? ReadText(ref int at, int end, int sizeOfLength)
    {
        if (_layout == Layout.Packed)
        {
            return ReadWideText(ref at, end, sizeOfLength: 2);
        }

        var start = at;
        var header = sizeOfLength + (_layout == Layout.Current ? 1 : 0);
        if (at + header > end || _text.Length > MaxText)
        {
            return null;
        }

        var isWide = _layout == Layout.Current && (_workbook[at + sizeOfLength] & 1) != 0;
        var length = (sizeOfLength == 1 ? _workbook[at] : BinaryPrimitives.ReadUInt16LittleEndian(_workbook.AsSpan(at))) * (isWide ? 2 : 1);
        if (at + header + length > end)
        {
            return null;
        }

        at += header + length;
        Remove(start, at);
        return (isWide ? Encoding.Unicode : Encoding.Latin1).GetString(_workbook, start + header, length);
    }

    /// <summary>The texts of all cells are in one list, which can go on in further records.</summary>
    private void ReadTexts(List<(int Start, int End)> parts, int header)
    {
        var part = 0;
        var at = parts.Count > 0 ? parts[0].Start + header : 0;
        bool Has(int count)
        {
            // Only the characters of a text go on in the next record
            while (part < parts.Count && at >= parts[part].End)
            {
                at = ++part < parts.Count ? parts[part].Start : at;
            }

            return part < parts.Count && at + count <= parts[part].End;
        }

        while (Has(3) && _text.Length <= MaxText)
        {
            Remove(at, at + 3);
            var left = (int)BinaryPrimitives.ReadUInt16LittleEndian(_workbook.AsSpan(at));
            var flags = _workbook[at + 2];
            at += 3;
            var behind = 0L;
            if ((flags & 8) != 0)
            {
                if (!Has(2))
                {
                    return;
                }

                behind += BinaryPrimitives.ReadUInt16LittleEndian(_workbook.AsSpan(at)) * 4L;
                at += 2;
            }

            if ((flags & 4) != 0)
            {
                if (!Has(4))
                {
                    return;
                }

                behind += BinaryPrimitives.ReadUInt32LittleEndian(_workbook.AsSpan(at));
                at += 4;
            }

            var text = new StringBuilder();
            var isWide = (flags & 1) != 0;
            while (left > 0)
            {
                if (at >= parts[part].End)
                {
                    if (!Has(1))
                    {
                        _text.Append(text).Append('\n');
                        return;
                    }

                    Remove(at, at + 1);
                    isWide = (_workbook[at++] & 1) != 0;
                }

                var size = isWide ? 2 : 1;
                var count = Math.Min(left, (parts[part].End - at) / size);
                if (count == 0)
                {
                    _text.Append(text).Append('\n');
                    return;
                }

                text.Append((isWide ? Encoding.Unicode : Encoding.Latin1).GetString(_workbook, at, count * size));
                Remove(at, at + (count * size));
                (at, left) = (at + (count * size), left - count);
            }

            _text.Append(text).Append('\n');
            while (behind > 0)
            {
                if (!Has(1))
                {
                    return;
                }

                var count = Math.Min(behind, parts[part].End - at);
                (at, behind) = (at + (int)count, behind - count);
            }
        }
    }
}
