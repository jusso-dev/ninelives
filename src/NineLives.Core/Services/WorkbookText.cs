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
    private readonly byte[] _workbook;
    private readonly byte[] _rest;
    private int _workLeft = 20_000_000;
    private bool _hasCharacterSize = true;

    private WorkbookText(byte[] workbook)
    {
        _workbook = workbook;
        _rest = [.. workbook];
    }

    /// <summary>The texts, each on a line of its own.</summary>
    public string Text => _text.ToString();

    /// <summary>The workbook with nothing in the places of these texts, for whoever looks for others.</summary>
    public byte[] Rest => _rest;

    /// <summary>A formula opens an address, and the name of the site is in another cell.</summary>
    public bool HidesSite { get; private set; }

    /// <summary>False when the formulas are more work than those of any real workbook.</summary>
    public bool IsComplete => _workLeft > 0;

    public static WorkbookText Read(byte[] workbook, IEnumerable<(int Type, int Start, int Length)> records)
    {
        // The place of the formula in each kind of record, with its length in front of it
        const int behindCell = 20;
        const int behindRange = 8;
        const int behindArray = 12;
        const int behindPlace = 6;
        const int newestVersion = 0x600;
        const int header = 4;
        var reader = new WorkbookText(workbook);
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
            if (type == SharedStrings || (type == Result && reader._hasCharacterSize))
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
                    reader._hasCharacterSize = BinaryPrimitives.ReadUInt16LittleEndian(workbook.AsSpan(start)) >= newestVersion;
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
                    var formula = start + 14 + (workbook[start + 3] * (reader._hasCharacterSize && (workbook[start + 14] & 1) != 0 ? 2 : 1)) + (reader._hasCharacterSize ? 1 : 0);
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
    private void ReadFormula(int at, int end)
    {
        const int concatenate = 336;
        const int textOf = 130;
        const int join = 0x08;
        var pile = new Stack<List<string?>>();
        List<string?> Pop() => pile.Count > 0 ? pile.Pop() : [null];
        void Replace(int count, bool isJoined)
        {
            var values = Enumerable.Range(0, Math.Min(count, pile.Count)).Select(_ => pile.Pop()).Reverse().ToList();
            if (!isJoined)
            {
                values.ForEach(Write);
            }

            pile.Push(isJoined ? values.Aggregate(new List<string?>(), Join) : [null]);
        }

        List<string?> Join(List<string?> first, List<string?> second)
        {
            _workLeft -= second.Count;
            first.AddRange(second);
            return first;
        }

        while (at < end && _workLeft > 0)
        {
            _workLeft--;
            var step = _workbook[at++];

            // Three classes of the same steps
            var kind = step >= 0x20 ? (step & 0x1F) | 0x20 : step;
            if (kind == 0x17)
            {
                if (ReadText(ref at, end, sizeOfLength: 1) is not { } text)
                {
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
                Replace(_workbook[at] & 0x7F, function == concatenate);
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
            else
            {
                break;
            }
        }

        // One value is left of a formula that was understood. Otherwise, nobody knows what belongs behind the others.
        var isUnderstood = pile.Count == 1;
        foreach (var value in pile)
        {
            Write(isUnderstood ? value : [.. value, null]);
        }
    }

    private void Write(List<string?> pieces) => HidesSite |= SpreadsheetFormula.Write(pieces, _text);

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
        0x1E => 2,
        0x1F => 8,
        0x01 or 0x02 => 4,
        0x20 => 7,
        0x29 or 0x2E or 0x2F => 2,
        0x26 or 0x27 or 0x28 => 6,
        // The older format has shorter places, and names with more behind them
        0x23 => _hasCharacterSize ? 4 : 14,
        0x24 or 0x2A or 0x2C => _hasCharacterSize ? 4 : 3,
        0x25 or 0x2B or 0x2D => _hasCharacterSize ? 8 : 6,
        0x39 => _hasCharacterSize ? 6 : 24,
        0x3A or 0x3C => _hasCharacterSize ? 6 : 17,
        0x3B or 0x3D => _hasCharacterSize ? 10 : 20,
        _ => null
    };

    private string? ReadText(ref int at, int end, int sizeOfLength)
    {
        var start = at;
        var header = sizeOfLength + (_hasCharacterSize ? 1 : 0);
        if (at + header > end || _text.Length > MaxText)
        {
            return null;
        }

        var isWide = _hasCharacterSize && (_workbook[at + sizeOfLength] & 1) != 0;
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
