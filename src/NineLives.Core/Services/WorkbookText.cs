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
    private const int MaxLines = 100_000;
    private const int MaxText = 4 * 1024 * 1024;

    private readonly StringBuilder _text = new();
    private readonly HashSet<string> _misread = new(StringComparer.Ordinal);
    private readonly byte[] _workbook;
    private bool _hasCharacterSize = true;

    private WorkbookText(byte[] workbook) => _workbook = workbook;

    /// <summary>The texts, each on a line of its own.</summary>
    public string Text => _text.ToString();

    /// <summary>What the same texts look like to somebody who only looks for readable characters in the file.</summary>
    public IReadOnlySet<string> Misread => _misread;

    /// <summary>A formula opens an address, and the name of the site is in another cell.</summary>
    public bool HidesSite { get; private set; }

    /// <summary>False when there is more than is read.</summary>
    public bool IsComplete { get; private set; } = true;

    public static WorkbookText Read(byte[] workbook, IEnumerable<(int Type, int Start, int Length)> records)
    {
        // The place of the formula in each kind of record, with its length in front of it
        const int behindCell = 20;
        const int behindRange = 8;
        const int behindArray = 12;
        const int newestVersion = 0x600;
        var reader = new WorkbookText(workbook);
        var shared = new List<(int Start, int End)>();
        var isInShared = false;
        foreach (var (type, start, length) in records)
        {
            if (reader._text.Length > MaxText || reader._misread.Count > MaxLines)
            {
                reader.IsComplete = false;
                break;
            }

            isInShared = type == SharedStrings || (isInShared && type == Continue);
            if (isInShared)
            {
                shared.Add((start, start + length));
            }

            if (type == BeginOfFile && length >= 2)
            {
                reader._hasCharacterSize = BinaryPrimitives.ReadUInt16LittleEndian(workbook.AsSpan(start)) >= newestVersion;
            }

            var formula = type switch { Formula => behindCell, SharedFormula => behindRange, ArrayFormula => behindArray, _ => 0 };
            if (formula > 0 && length > formula + 2)
            {
                var size = BinaryPrimitives.ReadUInt16LittleEndian(workbook.AsSpan(start + formula));
                reader.ReadFormula(start + formula + 2, Math.Min(start + length, start + formula + 2 + size));
            }
        }

        reader.ReadSharedStrings(shared);
        return reader;
    }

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

            pile.Push(isJoined ? [.. values.SelectMany(v => v)] : [null]);
        }

        while (at < end)
        {
            var step = _workbook[at++];

            // Three classes of the same steps
            var kind = step >= 0x20 ? (step & 0x1F) | 0x20 : step;
            if (kind == 0x17)
            {
                if (ReadText(ref at, end) is not { } text)
                {
                    break;
                }

                pile.Push([text]);
            }
            else if (kind == join)
            {
                var second = Pop();
                pile.Push([.. Pop(), .. second]);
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

        foreach (var value in pile)
        {
            Write(value);
        }
    }

    private void Write(List<string?> pieces) => HidesSite |= SpreadsheetFormula.Write(pieces, _text);

    /// <summary>For functions whose number of arguments is not in the file, because it is always the same.</summary>
    private static int ArgumentsOf(int function) => function switch { 119 => 4, 31 => 3, 30 or 48 or 117 => 2, _ => 1 };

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

    private string? ReadText(ref int at, int end)
    {
        var header = _hasCharacterSize ? 2 : 1;
        if (at + header > end)
        {
            return null;
        }

        var isWide = _hasCharacterSize && (_workbook[at + 1] & 1) != 0;
        var length = _workbook[at] * (isWide ? 2 : 1);
        at += header;
        if (at + length > end)
        {
            return null;
        }

        var text = (isWide ? Encoding.Unicode : Encoding.Latin1).GetString(_workbook, at, length);
        at += length;
        AddMisread(text, at, isWide);
        return text;
    }

    /// <summary>The texts of all cells are in one list, which can go on in further records.</summary>
    private void ReadSharedStrings(List<(int Start, int End)> parts)
    {
        const int header = 8;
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

        while (Has(3))
        {
            if (_text.Length > MaxText || _misread.Count > MaxLines)
            {
                IsComplete = false;
                return;
            }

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
                        return;
                    }

                    isWide = (_workbook[at++] & 1) != 0;
                }

                var size = isWide ? 2 : 1;
                var count = Math.Min(left, (parts[part].End - at) / size);
                if (count == 0)
                {
                    return;
                }

                text.Append((isWide ? Encoding.Unicode : Encoding.Latin1).GetString(_workbook, at, count * size));
                (at, left) = (at + (count * size), left - count);
            }

            // Others are found in the file as they are
            var written = text.ToString();
            if (written.Contains('.', StringComparison.Ordinal))
            {
                AddMisread(written, at, isWide);
                _text.Append(written).Append('\n');
            }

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

    /// <param name="end">Where the text ends in the file.</param>
    private void AddMisread(string text, int end, bool isWide)
    {
        const int maxBehind = 300;
        static bool IsReadable(char ch) => ch is >= ' ' and <= '~' or '\t' or '\r' or '\n';
        var behind = end;
        while (!isWide && behind < Math.Min(_workbook.Length, end + maxBehind) && IsReadable((char)_workbook[behind]))
        {
            behind++;
        }

        var found = text + Encoding.Latin1.GetString(_workbook, end, behind - end);
        for (var i = 0; i < found.Length;)
        {
            var start = i;
            while (i < found.Length && IsReadable(found[i]))
            {
                i++;
            }

            foreach (var line in found[start..i].Split('\n').Where(line => line.Contains('.', StringComparison.Ordinal) || line.Contains("://", StringComparison.Ordinal)))
            {
                _misread.Add(line);
            }

            i = Math.Max(i, start + 1);
        }
    }
}
