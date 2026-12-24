namespace NineLives.Core.Services;

/// <summary>
/// Unpacks LZMA and LZMA2, the compression of 7-Zip, which .NET does not know. It follows the public specification of
/// LZMA. The output is also the dictionary, so nothing is reserved for what a header only claims to need.
/// </summary>
internal sealed class LzmaDecoder
{
    private const int ProbabilityBits = 11;
    private const ushort Half = 1 << (ProbabilityBits - 1);
    private const int States = 12;
    private const int MaxPositionStates = 16;
    private const int DistanceSlots = 4;
    private const int FirstSlotWithDirectBits = 4;
    private const int FirstSlotWithAlignment = 14;
    private const int AlignmentBits = 4;
    private const int ShortestMatch = 2;

    // LZMA2 has blocks of up to 64 KB. Each can start afresh, which costs more than reading a small one.
    private const int MaxBlocks = 20_000;

    private readonly byte[] _input;
    private readonly int _inputEnd;
    private readonly int _limit;
    private int _at;
    private byte[] _output = new byte[64 * 1024];
    private int _length;

    // Where the dictionary begins, which a reset moves
    private int _dictionaryStart;

    private uint _range;
    private uint _code;

    private int _literalContextBits;
    private int _literalPositionMask;
    private int _positionMask;
    private int _state;
    private readonly uint[] _repeated = new uint[4];

    private ushort[] _literals = [];
    private readonly ushort[] _isMatch = new ushort[States * MaxPositionStates];
    private readonly ushort[] _isRepeated = new ushort[States];
    private readonly ushort[] _isRepeated0 = new ushort[States];
    private readonly ushort[] _isRepeated0Long = new ushort[States * MaxPositionStates];
    private readonly ushort[] _isRepeated1 = new ushort[States];
    private readonly ushort[] _isRepeated2 = new ushort[States];
    private readonly ushort[] _slots = new ushort[DistanceSlots * 64];
    private readonly ushort[] _distances = new ushort[128];
    private readonly ushort[] _alignment = new ushort[1 << AlignmentBits];
    private readonly LengthDecoder _matchLength = new();
    private readonly LengthDecoder _repeatedLength = new();

    /// <summary>Lengths come in three ranges, the first two of which depend on the position.</summary>
    private sealed class LengthDecoder
    {
        public readonly ushort[] Choices = new ushort[2];
        public readonly ushort[] Low = new ushort[MaxPositionStates * 8];
        public readonly ushort[] Middle = new ushort[MaxPositionStates * 8];
        public readonly ushort[] High = new ushort[256];

        public void Reset()
        {
            Choices.AsSpan().Fill(Half);
            Low.AsSpan().Fill(Half);
            Middle.AsSpan().Fill(Half);
            High.AsSpan().Fill(Half);
        }
    }

    private LzmaDecoder(ArraySegment<byte> input, int limit)
    {
        _input = input.Array!;
        _at = input.Offset;
        _inputEnd = input.Offset + input.Count;
        _limit = limit;
    }

    /// <param name="properties">Five bytes: how the bits of a position are used, and the size of the dictionary.</param>
    /// <param name="limit">How much is unpacked at most. What comes after that is left out.</param>
    public static byte[] Decode(ArraySegment<byte> input, ReadOnlySpan<byte> properties, long unpackedLength, int limit)
    {
        var decoder = new LzmaDecoder(input, (int)Math.Min(unpackedLength, limit));
        if (properties.Length < 1)
        {
            throw new InvalidDataException("The settings of the compression are missing.");
        }

        decoder.SetProperties(properties[0]);
        decoder.ResetState();
        decoder.StartRange();
        decoder.ReadUntil(decoder._limit);
        return decoder._output[..decoder._length];
    }

    /// <summary>LZMA2 is a list of blocks, each with its own length, some of which are not compressed.</summary>
    public static byte[] DecodeBlocks(ArraySegment<byte> input, int limit)
    {
        const int endOfBlocks = 0;
        const int plainWithNewDictionary = 1;
        const int plain = 2;
        const int newDictionary = 3;
        var decoder = new LzmaDecoder(input, limit);
        for (var blocks = 0; decoder._length < limit; blocks++)
        {
            if (blocks == MaxBlocks)
            {
                throw new InvalidDataException("There are too many blocks.");
            }

            var control = decoder.NextByte();
            if (control == endOfBlocks)
            {
                break;
            }

            if (control is plain or plainWithNewDictionary)
            {
                var length = (decoder.NextByte() << 8 | decoder.NextByte()) + 1;
                decoder._dictionaryStart = control == plainWithNewDictionary ? decoder._length : decoder._dictionaryStart;
                decoder.CopyInput(length);
                continue;
            }

            if (control < 0x80)
            {
                throw new InvalidDataException("There is a block of an unknown kind.");
            }

            var unpacked = ((control & 0x1F) << 16 | decoder.NextByte() << 8 | decoder.NextByte()) + 1;
            var packed = (decoder.NextByte() << 8 | decoder.NextByte()) + 1;
            var reset = control >> 5 & 3;
            decoder._dictionaryStart = reset == newDictionary ? decoder._length : decoder._dictionaryStart;
            if (reset >= 2)
            {
                const int maxBits = 4;
                decoder.SetProperties(decoder.NextByte(), maxBits);
            }

            if (reset >= 1)
            {
                decoder.ResetState();
            }

            var end = decoder._at + packed;
            decoder.StartRange();
            decoder.ReadUntil(Math.Min(limit, decoder._length + unpacked));
            decoder._at = end;
        }

        return decoder._output[..decoder._length];
    }

    private void SetProperties(byte value, int maxLiteralBits = 12)
    {
        const int maxValue = 9 * 5 * 5;
        if (value >= maxValue)
        {
            throw new InvalidDataException("The settings of the compression are damaged.");
        }

        _literalContextBits = value % 9;
        var literalPositionBits = value / 9 % 5;
        _literalPositionMask = (1 << literalPositionBits) - 1;
        _positionMask = (1 << (value / 45)) - 1;
        if (_literalContextBits + literalPositionBits > maxLiteralBits)
        {
            throw new InvalidDataException("The settings of the compression are damaged.");
        }

        var length = 0x300 << (_literalContextBits + literalPositionBits);
        _literals = _literals.Length == length ? _literals : new ushort[length];
    }

    private void ResetState()
    {
        _state = 0;
        Array.Clear(_repeated);
        foreach (var probabilities in new[] { _literals, _isMatch, _isRepeated, _isRepeated0, _isRepeated0Long, _isRepeated1, _isRepeated2, _slots, _distances, _alignment })
        {
            probabilities.AsSpan().Fill(Half);
        }

        _matchLength.Reset();
        _repeatedLength.Reset();
    }

    private void StartRange()
    {
        // The first byte is always zero
        NextByte();
        _range = uint.MaxValue;
        _code = 0;
        for (var i = 0; i < 4; i++)
        {
            _code = _code << 8 | NextByte();
        }
    }

    private void ReadUntil(int end)
    {
        while (_length < end)
        {
            var position = (_length - _dictionaryStart) & _positionMask;
            if (Bit(ref _isMatch[(_state * MaxPositionStates) + position]) == 0)
            {
                ReadLiteral();
                continue;
            }

            int length;
            if (Bit(ref _isRepeated[_state]) == 0)
            {
                _repeated[3] = _repeated[2];
                _repeated[2] = _repeated[1];
                _repeated[1] = _repeated[0];
                length = ReadLength(_matchLength, position);
                _state = _state < 7 ? 7 : 10;
                _repeated[0] = ReadDistance(length);
                if (_repeated[0] == uint.MaxValue)
                {
                    // The mark for the end
                    return;
                }
            }
            else
            {
                if (Bit(ref _isRepeated0[_state]) == 0)
                {
                    if (Bit(ref _isRepeated0Long[(_state * MaxPositionStates) + position]) == 0)
                    {
                        _state = _state < 7 ? 9 : 11;
                        Copy(_repeated[0], 1, end);
                        continue;
                    }
                }
                else
                {
                    uint distance;
                    if (Bit(ref _isRepeated1[_state]) == 0)
                    {
                        distance = _repeated[1];
                    }
                    else
                    {
                        if (Bit(ref _isRepeated2[_state]) == 0)
                        {
                            distance = _repeated[2];
                        }
                        else
                        {
                            distance = _repeated[3];
                            _repeated[3] = _repeated[2];
                        }

                        _repeated[2] = _repeated[1];
                    }

                    _repeated[1] = _repeated[0];
                    _repeated[0] = distance;
                }

                length = ReadLength(_repeatedLength, position);
                _state = _state < 7 ? 8 : 11;
            }

            Copy(_repeated[0], length + ShortestMatch, end);
        }
    }

    private void ReadLiteral()
    {
        var previous = _length > _dictionaryStart ? _output[_length - 1] : 0;
        var context = (((_length - _dictionaryStart) & _literalPositionMask) << _literalContextBits) + (previous >> (8 - _literalContextBits));
        var probabilities = _literals.AsSpan(0x300 * context, 0x300);
        var symbol = 1;
        if (_state >= 7)
        {
            // Behind a match, the letter that would have continued it is a hint
            var matched = Earlier(_repeated[0]);
            while (symbol < 0x100)
            {
                var expected = matched >> 7 & 1;
                matched <<= 1;
                var bit = Bit(ref probabilities[((1 + expected) << 8) + symbol]);
                symbol = symbol << 1 | bit;
                if (bit != expected)
                {
                    break;
                }
            }
        }

        while (symbol < 0x100)
        {
            symbol = symbol << 1 | Bit(ref probabilities[symbol]);
        }

        Write((byte)symbol);
        _state = _state < 4 ? 0 : _state < 10 ? _state - 3 : _state - 6;
    }

    private int ReadLength(LengthDecoder lengths, int position) =>
        Bit(ref lengths.Choices[0]) == 0 ? Tree(lengths.Low.AsSpan(position * 8, 8), 3)
            : Bit(ref lengths.Choices[1]) == 0 ? 8 + Tree(lengths.Middle.AsSpan(position * 8, 8), 3)
            : 16 + Tree(lengths.High, 8);

    private uint ReadDistance(int length)
    {
        var slot = Tree(_slots.AsSpan(Math.Min(length, DistanceSlots - 1) * 64, 64), 6);
        if (slot < FirstSlotWithDirectBits)
        {
            return (uint)slot;
        }

        var bits = (slot >> 1) - 1;
        var distance = (2u | (uint)(slot & 1)) << bits;
        if (slot < FirstSlotWithAlignment)
        {
            return distance + ReverseTree(_distances.AsSpan((int)distance - slot), bits);
        }

        var direct = 0u;
        for (var i = 0; i < bits - AlignmentBits; i++)
        {
            _range >>= 1;
            _code -= _range;
            var isLow = 0 - (_code >> 31);
            _code += _range & isLow;
            Normalize();
            direct = (direct << 1) + isLow + 1;
        }

        return distance + (direct << AlignmentBits) + ReverseTree(_alignment, AlignmentBits);
    }

    private int Tree(Span<ushort> probabilities, int bits)
    {
        var symbol = 1;
        for (var i = 0; i < bits; i++)
        {
            symbol = symbol << 1 | Bit(ref probabilities[symbol]);
        }

        return symbol - (1 << bits);
    }

    private uint ReverseTree(Span<ushort> probabilities, int bits)
    {
        var node = 1;
        var symbol = 0u;
        for (var i = 0; i < bits; i++)
        {
            var bit = Bit(ref probabilities[node]);
            node = node << 1 | bit;
            symbol |= (uint)bit << i;
        }

        return symbol;
    }

    private int Bit(ref ushort probability)
    {
        const int speed = 5;
        var bound = (_range >> ProbabilityBits) * probability;
        int bit;
        if (_code < bound)
        {
            probability += (ushort)(((1 << ProbabilityBits) - probability) >> speed);
            _range = bound;
            bit = 0;
        }
        else
        {
            probability -= (ushort)(probability >> speed);
            _code -= bound;
            _range -= bound;
            bit = 1;
        }

        Normalize();
        return bit;
    }

    private void Normalize()
    {
        if (_range < 1 << 24)
        {
            _range <<= 8;
            _code = _code << 8 | NextByte();
        }
    }

    private byte NextByte() => _at < _inputEnd ? _input[_at++] : throw new InvalidDataException("The compressed data is cut off.");

    private byte Earlier(uint distance) =>
        distance < (uint)(_length - _dictionaryStart) ? _output[_length - 1 - (int)distance] : throw new InvalidDataException("The compressed data is damaged.");

    private void Copy(uint distance, int length, int end)
    {
        for (var i = 0; i < length && _length < end; i++)
        {
            Write(Earlier(distance));
        }
    }

    private void CopyInput(int length)
    {
        length = Math.Min(length, _limit - _length);
        for (var i = 0; i < length; i++)
        {
            Write(NextByte());
        }
    }

    private void Write(byte value)
    {
        if (_length == _output.Length)
        {
            Array.Resize(ref _output, (int)Math.Min(_limit, _output.Length * 2L));
        }

        _output[_length++] = value;
    }
}
