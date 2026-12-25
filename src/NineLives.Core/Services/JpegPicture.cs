using System.Buffers.Binary;

namespace NineLives.Core.Services;

/// <summary>
/// Reads how light a JPEG picture is, in the two usual forms: from top to bottom, and one that gets sharper step by step.
/// Its colors are passed over.
/// </summary>
internal sealed class JpegPicture
{
    private const int BlockSize = 64;
    private const int MaxScans = 100;

    // A block keeps its values in a zigzag from the upper left corner, where the coarse ones are
    private static readonly byte[] Zigzag =
    [
        0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
        35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63
    ];

    private static readonly float[] Waves = CreateWaves();
    private static readonly HuffmanTable NoCodes = new(new byte[16], []);

    private sealed class Component
    {
        public byte Id { get; init; }
        public int Across { get; init; }
        public int Down { get; init; }
        public byte Table { get; init; }
        public int Columns { get; init; }
        public int Rows { get; init; }

        /// <summary>With those that only fill up the last row and column.</summary>
        public int AllColumns { get; init; }
        public int Last { get; set; }
        public HuffmanTable Coarse { get; set; } = NoCodes;
        public HuffmanTable Fine { get; set; } = NoCodes;
    }

    private readonly byte[] _file;
    private readonly ushort[][] _tables = new ushort[4][];
    private readonly HuffmanTable?[] _coarse = new HuffmanTable?[4];
    private readonly HuffmanTable?[] _fine = new HuffmanTable?[4];
    private Component[] _components = [];
    private short[] _values = [];
    private Component? _light;
    private int _width;
    private int _height;
    private bool _isStepwise;
    private bool _hasPlainColors;
    private int _restartInterval;
    private int _at;
    private int _bits;
    private int _bitCount;
    private int _emptyBlocks;
    private int _missingBits;
    private long _blocksRead;

    private readonly int _ink;

    private JpegPicture(byte[] file, int ink) => (_file, _ink) = (file, ink);

    /// <returns>
    /// One picture, or several when none of its parts says how light it is: one for print can have black as an ink of its own
    /// or as a mixture of the others, and one can keep red, green and blue as they are.
    /// </returns>
    public static List<Picture> Read(byte[] file, Func<long, bool> take)
    {
        var reader = new JpegPicture(file, ink: 0);
        var pictures = new List<Picture?> { reader.Read(take) };
        if (reader._components.Length == 4 || reader._hasPlainColors || reader._components is [{ Id: (byte)'R' }, ..])
        {
            pictures.AddRange(Enumerable.Range(1, reader._components.Length - 1).Select(ink => new JpegPicture(file, ink).Read(take)));
        }

        return [.. pictures.OfType<Picture>()];
    }

    private Picture? Read(Func<long, bool> take)
    {
        _at = 2;
        while (_at + 4 <= _file.Length)
        {
            if (_file[_at] != 0xFF)
            {
                _at++;
                continue;
            }

            var marker = _file[_at + 1];
            if (marker is 0xFF or 0x00 or 0x01 or (>= 0xD0 and <= 0xD8))
            {
                _at += marker == 0xFF ? 1 : 2;
                continue;
            }

            if (marker == 0xD9)
            {
                break;
            }

            var length = BinaryPrimitives.ReadUInt16BigEndian(_file.AsSpan(_at + 2));
            var end = Math.Min(_file.Length, _at + 2 + length);
            var content = _file.AsSpan(Math.Min(_at + 4, end)..end);
            _at = end;
            switch (marker)
            {
                case 0xDB:
                    ReadTables(content);
                    break;
                case 0xC4:
                    ReadCodes(content);
                    break;
                case 0xEE when content.StartsWith("Adobe"u8) && content.Length > 11:
                    _hasPlainColors = content[11] == 0;
                    break;
                case 0xDD:
                    _restartInterval = BinaryPrimitives.ReadUInt16BigEndian(content);
                    break;
                case 0xC0 or 0xC1 or 0xC2:
                    if (_light is not null || !ReadFrame(content, marker == 0xC2, take))
                    {
                        return null;
                    }

                    break;
                case >= 0xC3 and <= 0xCF:
                    // Without losses, or packed in a way that few programs read
                    take(Picture.NotRead);
                    return null;
                case 0xDA when _light is not null:
                    // A picture that gets sharper step by step has about ten. Those without data cost nothing.
                    if (_blocksRead > MaxScans * (_values.LongLength / BlockSize))
                    {
                        var drawn = Draw(take);
                        take(Picture.TooMuch);
                        return drawn;
                    }

                    try
                    {
                        ReadScan(content);
                    }
                    catch (Exception ex) when (ex is InvalidDataException or IndexOutOfRangeException)
                    {
                        // What came before the damage is shown
                        return Draw(take);
                    }

                    break;
            }
        }

        return _light is null ? null : Draw(take);
    }

    private void ReadTables(ReadOnlySpan<byte> content)
    {
        while (content.Length > 0)
        {
            var (isWide, number) = (content[0] >> 4 != 0, content[0] & 3);
            content = content[1..];
            var table = _tables[number] = new ushort[BlockSize];
            for (var i = 0; i < BlockSize; i++)
            {
                table[Zigzag[i]] = isWide ? BinaryPrimitives.ReadUInt16BigEndian(content[(2 * i)..]) : content[i];
            }

            content = content[(isWide ? 2 * BlockSize : BlockSize)..];
        }
    }

    private void ReadCodes(ReadOnlySpan<byte> content)
    {
        const int lengths = 16;
        while (content.Length > lengths)
        {
            var count = 0;
            foreach (var number in content.Slice(1, lengths))
            {
                count += number;
            }

            (content[0] >> 4 == 0 ? _coarse : _fine)[content[0] & 3] = new HuffmanTable(content.Slice(1, lengths), content.Slice(1 + lengths, count));
            content = content[(1 + lengths + count)..];
        }
    }

    private bool ReadFrame(ReadOnlySpan<byte> content, bool isStepwise, Func<long, bool> take)
    {
        _isStepwise = isStepwise;
        (_height, _width) = (BinaryPrimitives.ReadUInt16BigEndian(content[1..]), BinaryPrimitives.ReadUInt16BigEndian(content[3..]));
        var count = content[5];
        if (content[0] != 8 || _width == 0 || _height == 0 || (long)_width * _height > Picture.MaxPixels || count is not (1 or 3 or 4) || content.Length < 6 + (3 * count))
        {
            return false;
        }

        var (mostAcross, mostDown) = (1, 1);
        for (var i = 0; i < count; i++)
        {
            var sampling = content[7 + (3 * i)];
            if (sampling >> 4 is 0 or > 4 || (sampling & 15) is 0 or > 4)
            {
                return false;
            }

            (mostAcross, mostDown) = (Math.Max(mostAcross, sampling >> 4), Math.Max(mostDown, sampling & 15));
        }

        _components = new Component[count];
        var (unitsAcross, unitsDown) = (Divide(_width, 8 * mostAcross), Divide(_height, 8 * mostDown));
        for (var i = 0; i < count; i++)
        {
            var (across, down) = (content[7 + (3 * i)] >> 4, content[7 + (3 * i)] & 15);
            _components[i] = new Component
            {
                Id = content[6 + (3 * i)],
                Across = across,
                Down = down,
                Table = (byte)(content[8 + (3 * i)] & 3),
                Columns = Divide(Divide(_width * across, mostAcross), 8),
                Rows = Divide(Divide(_height * down, mostDown), 8),
                AllColumns = unitsAcross * across
            };
        }

        _light = _components[_ink];
        var blocks = (long)_light.AllColumns * unitsDown * _light.Down;
        if (!take(blocks * BlockSize * sizeof(short)))
        {
            return false;
        }

        _values = new short[blocks * BlockSize];
        return true;
    }

    private static int Divide(int value, int by) => (value + by - 1) / by;

    private void ReadScan(ReadOnlySpan<byte> content)
    {
        var count = content[0];
        var parts = new List<Component>();
        for (var i = 0; i < count; i++)
        {
            var (id, tables) = (content[1 + (2 * i)], content[2 + (2 * i)]);
            var part = Array.Find(_components, c => c.Id == id) ?? throw new InvalidDataException("A part of the picture is not known.");
            (part.Coarse, part.Fine) = (_coarse[(tables >> 4) & 3] ?? NoCodes, _fine[tables & 3] ?? NoCodes);
            parts.Add(part);
        }

        var (first, last, before, shift) = (0, 63, 0, 0);
        if (_isStepwise)
        {
            (first, last, before, shift) = (content[1 + (2 * count)], Math.Min((int)content[2 + (2 * count)], 63), content[3 + (2 * count)] >> 4, content[3 + (2 * count)] & 15);
        }

        if (!parts.Contains(_light!))
        {
            return;
        }

        (_bits, _bitCount, _emptyBlocks, _missingBits) = (0, 0, 0, 0);
        parts.ForEach(p => p.Last = 0);

        // One part alone has only the blocks that are needed, and several take turns with all of theirs
        var isAlone = parts.Count == 1;
        var (unitsAcross, unitsDown) = isAlone ? (parts[0].Columns, parts[0].Rows)
            : (parts[0].AllColumns / parts[0].Across, _values.Length / BlockSize / _light!.AllColumns / _light.Down);
        var blocksInUnit = isAlone ? 1 : parts.Sum(part => part.Across * part.Down);
        var ignored = new short[BlockSize];
        var untilRestart = _restartInterval;
        for (var unit = 0; unit < unitsAcross * unitsDown; unit++)
        {
            _blocksRead += blocksInUnit;
            if (_restartInterval > 0 && untilRestart-- == 0)
            {
                Restart();
                parts.ForEach(p => p.Last = 0);
                untilRestart = _restartInterval - 1;
            }

            // What the data does not reach stays as it is
            if (_missingBits > 0 && _bitCount <= _missingBits && _emptyBlocks == 0)
            {
                if (_restartInterval == 0)
                {
                    return;
                }

                continue;
            }

            foreach (var part in parts)
            {
                for (var block = 0; block < (isAlone ? 1 : part.Across * part.Down); block++)
                {
                    var column = isAlone ? unit % unitsAcross : (unit % unitsAcross * part.Across) + (block % part.Across);
                    var row = isAlone ? unit / unitsAcross : (unit / unitsAcross * part.Down) + (block / part.Across);
                    var values = part == _light ? _values.AsSpan(((row * part.AllColumns) + column) * BlockSize, BlockSize) : ignored;
                    if (!_isStepwise)
                    {
                        ReadBlock(part, values);
                    }
                    else if (first == 0)
                    {
                        ReadCoarse(part, values, before, shift);
                    }
                    else if (before == 0)
                    {
                        ReadFine(part, values, first, last, shift);
                    }
                    else
                    {
                        Sharpen(part, values, first, last, shift);
                    }
                }
            }
        }
    }

    private void Restart()
    {
        (_bits, _bitCount, _emptyBlocks, _missingBits) = (0, 0, 0, 0);
        while (_at + 1 < _file.Length && !(_file[_at] == 0xFF && _file[_at + 1] is >= 0xD0 and <= 0xD7))
        {
            if (_file[_at] == 0xFF && _file[_at + 1] is not (0 or 0xFF))
            {
                throw new InvalidDataException("The picture ends early.");
            }

            _at++;
        }

        _at += 2;
    }

    private void ReadBlock(Component part, Span<short> values)
    {
        values.Clear();
        part.Last += Value(part.Coarse.Read(this));
        values[0] = (short)part.Last;
        for (var i = 1; i < BlockSize; i++)
        {
            var code = part.Fine.Read(this);
            var size = code & 15;
            if (size == 0 && code != 0xF0)
            {
                break;
            }

            i += code >> 4;
            if (size > 0 && i < BlockSize)
            {
                values[Zigzag[i]] = (short)Value(size);
            }
        }
    }

    private void ReadCoarse(Component part, Span<short> values, int before, int shift)
    {
        if (before == 0)
        {
            part.Last += Value(part.Coarse.Read(this));
            values[0] = (short)(part.Last << shift);
        }
        else if (Bits(1) == 1)
        {
            values[0] |= (short)(1 << shift);
        }
    }

    private void ReadFine(Component part, Span<short> values, int first, int last, int shift)
    {
        if (_emptyBlocks > 0)
        {
            _emptyBlocks--;
            return;
        }

        for (var i = first; i <= last; i++)
        {
            var code = part.Fine.Read(this);
            var (skip, size) = (code >> 4, code & 15);
            if (size == 0 && skip < 15)
            {
                _emptyBlocks = (1 << skip) - 1 + Bits(skip);
                return;
            }

            i += skip;
            if (size > 0 && i < BlockSize)
            {
                values[Zigzag[i]] = (short)(Value(size) << shift);
            }
        }
    }

    /// <summary>One more bit for each value that is known, and new values between them.</summary>
    private void Sharpen(Component part, Span<short> values, int first, int last, int shift)
    {
        var (plus, minus) = (1 << shift, -1 << shift);
        var i = first;
        if (_emptyBlocks == 0)
        {
            for (; i <= last; i++)
            {
                var code = part.Fine.Read(this);
                var (skip, size, added) = (code >> 4, code & 15, 0);
                if (size == 0 && skip < 15)
                {
                    _emptyBlocks = (1 << skip) + Bits(skip);
                    break;
                }

                if (size > 0)
                {
                    added = Bits(1) == 1 ? plus : minus;
                }

                for (; i <= last; i++)
                {
                    ref var value = ref values[Zigzag[i]];
                    if (value != 0)
                    {
                        Refine(ref value);
                    }
                    else if (skip-- == 0)
                    {
                        value = (short)added;
                        break;
                    }
                }
            }
        }

        if (_emptyBlocks > 0)
        {
            for (; i <= last; i++)
            {
                ref var value = ref values[Zigzag[i]];
                if (value != 0)
                {
                    Refine(ref value);
                }
            }

            _emptyBlocks--;
        }

        void Refine(ref short value)
        {
            if (Bits(1) == 1 && (value & plus) == 0)
            {
                value += (short)(value > 0 ? plus : minus);
            }
        }
    }

    /// <summary>A number of so many bits, where the smaller half stands for negative ones.</summary>
    private int Value(int size)
    {
        var value = Bits(size);
        return size == 0 || value >= 1 << (size - 1) ? value : value - (1 << size) + 1;
    }

    private int Bits(int count)
    {
        if (count == 0)
        {
            return 0;
        }

        Fill(count);
        _bitCount -= count;
        return (_bits >> _bitCount) & ((1 << count) - 1);
    }

    private void Fill(int count)
    {
        while (_bitCount < count)
        {
            if (_at >= _file.Length)
            {
                throw new InvalidDataException("The picture ends early.");
            }

            int next = _file[_at];
            if (next != 0xFF)
            {
                _at++;
            }
            else if (_at + 1 < _file.Length && _file[_at + 1] == 0)
            {
                _at += 2;
            }
            else
            {
                // A marker: what is missing in front of it counts as zeros
                next = 0;
                _missingBits += 8;
            }

            _bits = (_bits << 8) | next;
            _bitCount += 8;
        }
    }

    private sealed class HuffmanTable
    {
        private const int Fast = 9;
        private readonly ushort[] _short = new ushort[1 << Fast];
        private readonly int[] _ends = new int[18];
        private readonly int[] _offsets = new int[17];
        private readonly byte[] _symbols;

        public HuffmanTable(ReadOnlySpan<byte> counts, ReadOnlySpan<byte> symbols)
        {
            _symbols = symbols.ToArray();
            var (code, index) = (0, 0);
            for (var length = 1; length <= 16; length++)
            {
                _offsets[length] = index - code;
                for (var i = 0; i < counts[length - 1]; i++, code++, index++)
                {
                    for (var rest = 0; length <= Fast && rest < 1 << (Fast - length); rest++)
                    {
                        _short[((code << (Fast - length)) | rest) & ((1 << Fast) - 1)] = (ushort)((length << 8) | _symbols[index]);
                    }
                }

                _ends[length] = code << (16 - length);
                code <<= 1;
            }
        }

        public int Read(JpegPicture picture)
        {
            picture.Fill(16);
            var next = (picture._bits >> (picture._bitCount - 16)) & 0xFFFF;
            if (_short[next >> (16 - Fast)] is var known and not 0)
            {
                picture._bitCount -= known >> 8;
                return known & 0xFF;
            }

            for (var length = Fast + 1; length <= 16; length++)
            {
                if (next < _ends[length])
                {
                    picture._bitCount -= length;
                    return _symbols[(next >> (16 - length)) + _offsets[length]];
                }
            }

            throw new InvalidDataException("The picture is damaged.");
        }
    }

    private Picture? Draw(Func<long, bool> take)
    {
        var light = _light!;
        var (mostAcross, mostDown) = (_components.Max(c => c.Across), _components.Max(c => c.Down));
        if (Picture.Blank(Divide(_width * light.Across, mostAcross), Divide(_height * light.Down, mostDown), take) is not { } picture || _tables[light.Table] is not { } table)
        {
            return null;
        }

        Span<float> block = stackalloc float[BlockSize];
        Span<float> half = stackalloc float[BlockSize];
        for (var row = 0; row < light.Rows; row++)
        {
            for (var column = 0; column < light.Columns; column++)
            {
                var values = _values.AsSpan(((row * light.AllColumns) + column) * BlockSize, BlockSize);
                if (values[1..].IndexOfAnyExcept((short)0) < 0)
                {
                    // Most blocks of a drawn code are of one shade
                    block.Fill(values[0] * table[0] / 8f);
                }
                else
                {
                    Transform(values, table, block, half);
                }

                for (var y = 0; y < 8 && (row * 8) + y < picture.Height; y++)
                {
                    for (var x = 0; x < 8 && (column * 8) + x < picture.Width; x++)
                    {
                        picture.Gray[(((row * 8) + y) * picture.Width) + (column * 8) + x] = (byte)Math.Clamp(block[(y * 8) + x] + 128.5f, 0, 255);
                    }
                }
            }
        }

        return picture;
    }

    private static float[] CreateWaves()
    {
        var waves = new float[BlockSize];
        for (var x = 0; x < 8; x++)
        {
            for (var u = 0; u < 8; u++)
            {
                waves[(x * 8) + u] = (float)((u == 0 ? Math.Sqrt(0.125) : 0.5) * Math.Cos(((2 * x) + 1) * u * Math.PI / 16));
            }
        }

        return waves;
    }

    /// <summary>The inverse of the cosine transform, first for the columns and then for the rows.</summary>
    private static void Transform(ReadOnlySpan<short> values, ushort[] table, Span<float> result, Span<float> half)
    {
        for (var u = 0; u < 8; u++)
        {
            for (var y = 0; y < 8; y++)
            {
                var sum = 0f;
                for (var v = 0; v < 8; v++)
                {
                    sum += Waves[(y * 8) + v] * values[(v * 8) + u] * table[(v * 8) + u];
                }

                half[(y * 8) + u] = sum;
            }
        }

        for (var y = 0; y < 8; y++)
        {
            for (var x = 0; x < 8; x++)
            {
                var sum = 0f;
                for (var u = 0; u < 8; u++)
                {
                    sum += Waves[(x * 8) + u] * half[(y * 8) + u];
                }

                result[(y * 8) + x] = sum;
            }
        }
    }
}
