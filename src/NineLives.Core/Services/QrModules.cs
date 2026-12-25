using System.Text;

namespace NineLives.Core.Services;

/// <summary>Reads what the light and dark modules of a QR code say (ISO/IEC 18004).</summary>
internal static class QrModules
{
    // For each level of error correction (low, medium, quartile, high) and each size from 1 to 40
    private static readonly byte[][] CheckBytesPerBlock =
    [
        [7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
        [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
        [13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
        [17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30]
    ];

    private static readonly byte[][] BlockCounts =
    [
        [1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
        [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
        [1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
        [1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81]
    ];

    // The number that the code gives for each of the levels above
    private static readonly int[] LevelNumbers = [1, 0, 3, 2];

    private const string Letters = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

    /// <returns>The text, or null when this is no code or too much of it is damaged.</returns>
    public static string? Read(bool[,] modules)
    {
        var size = modules.GetLength(0);
        if (ReadUpright(modules, size) is { } text)
        {
            return text;
        }

        // Seen in a mirror or from behind
        var mirrored = new bool[size, size];
        for (var row = 0; row < size; row++)
        {
            for (var column = 0; column < size; column++)
            {
                mirrored[row, column] = modules[column, row];
            }
        }

        return ReadUpright(mirrored, size);
    }

    /// <summary>The corners and the lines between them are the same in every code of a size.</summary>
    /// <param name="isDark">Whether the module in a row and a column is.</param>
    /// <param name="cornersOnly">Leaves out the lines between them, which are bent in a photo.</param>
    public static bool LooksRight(Func<int, int, bool> isDark, int size, bool cornersOnly = false)
    {
        var (wrong, all) = (0, 0);
        void Expect(int row, int column, bool expected)
        {
            all++;
            wrong += isDark(row, column) == expected ? 0 : 1;
        }

        for (var row = 0; row < 7; row++)
        {
            for (var column = 0; column < 7; column++)
            {
                // Some are drawn as circles, and the modules at the ends of the diagonals say nothing then
                if (Math.Min(Math.Abs(row - 3), Math.Abs(column - 3)) <= 1)
                {
                    var expected = Math.Max(Math.Abs(row - 3), Math.Abs(column - 3)) != 2;
                    Expect(row, column, expected);
                    Expect(row, size - 1 - column, expected);
                    Expect(size - 1 - row, column, expected);
                }
            }
        }

        for (var at = 8; at < size - 8 && !cornersOnly; at++)
        {
            Expect(6, at, at % 2 == 0);
            Expect(at, 6, at % 2 == 0);
        }

        return wrong * 4 <= all;
    }

    private static string? ReadUpright(bool[,] modules, int size)
    {
        var version = (size - 17) / 4;
        foreach (var (level, mask) in ReadFormat(modules, size))
        {
            if (ReadBytes(modules, size, version, level, mask) is { } bytes && ReadText(bytes, version) is { } text)
            {
                return text;
            }
        }

        return null;
    }

    /// <summary>The level of error correction and the pattern over the code, which is in it twice and can be damaged.</summary>
    private static IEnumerable<(int Level, int Mask)> ReadFormat(bool[,] modules, int size)
    {
        var (first, second) = (0, 0);
        for (var i = 0; i < 15; i++)
        {
            var (row, column) = i < 6 ? (i, 8) : i == 6 ? (7, 8) : i == 7 ? (8, 8) : i == 8 ? (8, 7) : (8, 14 - i);
            first |= modules[row, column] ? 1 << i : 0;
            second |= (i < 8 ? modules[8, size - 1 - i] : modules[size - 15 + i, 8]) ? 1 << i : 0;
        }

        const int maxDamage = 3;
        return Enumerable.Range(0, 32).Select(data =>
        {
            var rest = data;
            for (var i = 0; i < 10; i++)
            {
                rest = (rest << 1) ^ ((rest >> 9) * 0x537);
            }

            var bits = ((data << 10) | rest) ^ 0x5412;
            return (Data: data, Damage: Math.Min(int.PopCount(bits ^ first), int.PopCount(bits ^ second)));
        }).Where(f => f.Damage <= maxDamage).OrderBy(f => f.Damage).Select(f => (Array.IndexOf(LevelNumbers, f.Data >> 3), f.Data & 7)).Take(2).ToList();
    }

    private static byte[]? ReadBytes(bool[,] modules, int size, int version, int level, int mask)
    {
        var marks = MarkPositions(version, size);
        var length = ModulesForData(version) / 8;
        var bytes = new byte[length];
        var bit = 0;

        // Two columns at a time from right to left, up and down in turns
        for (var right = size - 1; right >= 1; right -= 2)
        {
            right = right == 6 ? 5 : right;
            for (var step = 0; step < size; step++)
            {
                var row = ((right + 1) & 2) == 0 ? size - 1 - step : step;
                for (var column = right; column > right - 2 && bit < length * 8; column--)
                {
                    if (!IsFixed(row, column, size, version, marks))
                    {
                        bytes[bit >> 3] |= (byte)(modules[row, column] != IsMasked(mask, column, row) ? 0x80 >> (bit & 7) : 0);
                        bit++;
                    }
                }
            }
        }

        // The blocks take turns with each of their bytes, and the last ones have one byte more in front of the check bytes
        var (blocks, check) = (BlockCounts[level][version - 1], CheckBytesPerBlock[level][version - 1]);
        var (shortLength, shortBlocks) = (length / blocks, blocks - (length % blocks));
        var parts = Enumerable.Range(0, blocks).Select(i => new byte[shortLength + (i < shortBlocks ? 0 : 1)]).ToArray();
        var from = 0;
        for (var i = 0; i <= shortLength; i++)
        {
            for (var block = 0; block < blocks; block++)
            {
                var isMissing = i == shortLength - check && block < shortBlocks;
                if (!isMissing)
                {
                    parts[block][i > shortLength - check && block < shortBlocks ? i - 1 : i] = bytes[from++];
                }
            }
        }

        return parts.All(part => Correct(part, check)) ? [.. parts.SelectMany(part => part[..^check])] : null;
    }

    private static int ModulesForData(int version)
    {
        var modules = (((16 * version) + 128) * version) + 64;
        if (version >= 2)
        {
            var marks = (version / 7) + 2;
            modules -= (((25 * marks) - 10) * marks) - 55;
            modules -= version >= 7 ? 36 : 0;
        }

        return modules;
    }

    /// <summary>The rows and columns of the small marks that help to follow a bent code.</summary>
    private static int[] MarkPositions(int version, int size)
    {
        if (version == 1)
        {
            return [];
        }

        var count = (version / 7) + 2;
        var step = version == 32 ? 26 : ((version * 4) + (count * 2) + 1) / ((count * 2) - 2) * 2;
        return [6, .. Enumerable.Range(0, count - 1).Select(i => size - 7 - (i * step)).Reverse()];
    }

    private static bool IsFixed(int row, int column, int size, int version, int[] marks)
    {
        if (row == 6 || column == 6 || (row < 9 && (column < 9 || column >= size - 8)) || (row >= size - 8 && column < 9) ||
            (version >= 7 && ((column >= size - 11 && row < 6) || (row >= size - 11 && column < 6))))
        {
            return true;
        }

        foreach (var markRow in marks)
        {
            foreach (var markColumn in marks)
            {
                // Three of the places belong to the corners
                var isCorner = (markRow == 6 && (markColumn == 6 || markColumn == size - 7)) || (markColumn == 6 && markRow == size - 7);
                if (!isCorner && Math.Abs(row - markRow) <= 2 && Math.Abs(column - markColumn) <= 2)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsMasked(int mask, int x, int y) => mask switch
    {
        0 => (x + y) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (x + y) % 3 == 0,
        4 => ((x / 3) + (y / 2)) % 2 == 0,
        5 => (x * y % 2) + (x * y % 3) == 0,
        6 => ((x * y % 2) + (x * y % 3)) % 2 == 0,
        _ => (((x + y) % 2) + (x * y % 3)) % 2 == 0
    };

    // Reed-Solomon codes calculate with bytes in a field where 2 to the power of 255 is 1 again
    private static readonly (byte[] Power, byte[] Logarithm) Field = CreateField();

    private static (byte[] Power, byte[] Logarithm) CreateField()
    {
        var (power, logarithm) = (new byte[510], new byte[256]);
        var value = 1;
        for (var i = 0; i < 255; i++)
        {
            power[i] = power[i + 255] = (byte)value;
            logarithm[value] = (byte)i;
            value = (value << 1) ^ (value >= 128 ? 0x11D : 0);
        }

        return (power, logarithm);
    }

    private static byte Times(byte a, byte b) => a == 0 || b == 0 ? (byte)0 : Field.Power[Field.Logarithm[a] + Field.Logarithm[b]];

    private static byte Divide(byte a, byte b) => a == 0 ? (byte)0 : Field.Power[Field.Logarithm[a] + 255 - Field.Logarithm[b]];

    /// <summary>The value of a polynomial whose first coefficient is that of the power 0.</summary>
    private static byte Evaluate(ReadOnlySpan<byte> coefficients, byte at)
    {
        byte value = 0;
        for (var i = coefficients.Length - 1; i >= 0; i--)
        {
            value = (byte)(Times(value, at) ^ coefficients[i]);
        }

        return value;
    }

    /// <summary>Repairs a block (Berlekamp-Massey, Chien and Forney). Returns false when too much of it is damaged.</summary>
    private static bool Correct(byte[] block, int check)
    {
        var syndromes = Syndromes(block, check);
        if (syndromes.All(s => s == 0))
        {
            return true;
        }

        var (locator, previous) = (new byte[check + 1], new byte[check + 1]);
        locator[0] = previous[0] = 1;
        var (errors, shift, last) = (0, 1, (byte)1);
        for (var n = 0; n < check; n++)
        {
            var difference = syndromes[n];
            for (var i = 1; i <= errors; i++)
            {
                difference ^= Times(locator[i], syndromes[n - i]);
            }

            if (difference == 0)
            {
                shift++;
                continue;
            }

            var before = (byte[])locator.Clone();
            var factor = Divide(difference, last);
            for (var i = shift; i <= check; i++)
            {
                locator[i] ^= Times(factor, previous[i - shift]);
            }

            if (2 * errors <= n)
            {
                (errors, previous, last, shift) = (n + 1 - errors, before, difference, 1);
            }
            else
            {
                shift++;
            }
        }

        if (errors > check / 2)
        {
            return false;
        }

        var values = new byte[check];
        var derivative = new byte[check];
        for (var i = 0; i < check; i++)
        {
            for (var j = 0; j <= Math.Min(i, errors); j++)
            {
                values[i] ^= Times(locator[j], syndromes[i - j]);
            }

            derivative[i] = i % 2 == 0 ? locator[i + 1] : (byte)0;
        }

        for (var power = 0; power < block.Length; power++)
        {
            var inverse = Field.Power[(255 - power) % 255];
            if (Evaluate(locator, inverse) == 0 && Evaluate(derivative, inverse) is var slope and not 0)
            {
                block[^(power + 1)] ^= Times(Field.Power[power], Divide(Evaluate(values, inverse), slope));
            }
        }

        return Syndromes(block, check).All(s => s == 0);
    }

    private static byte[] Syndromes(byte[] block, int check)
    {
        var syndromes = new byte[check];
        for (var i = 0; i < check; i++)
        {
            foreach (var value in block)
            {
                syndromes[i] = (byte)(Times(syndromes[i], Field.Power[i]) ^ value);
            }
        }

        return syndromes;
    }

    private static string? ReadText(byte[] data, int version)
    {
        var at = 0;
        var left = data.Length * 8;
        int Take(int count)
        {
            var value = 0;
            for (var i = 0; i < count; i++, at++)
            {
                value = (value << 1) | ((data[at >> 3] >> (7 - (at & 7))) & 1);
            }

            left -= count;
            return value;
        }

        var text = new StringBuilder();
        var bytes = new List<byte>();
        void AddBytes()
        {
            var part = bytes.ToArray();
            text.Append((System.Text.Unicode.Utf8.IsValid(part) ? Encoding.UTF8 : Encoding.Latin1).GetString(part));
            bytes.Clear();
        }

        var size = version < 10 ? 0 : version < 27 ? 1 : 2;
        while (left >= 4)
        {
            var mode = Take(4);
            if (mode == 0)
            {
                break;
            }

            if (mode != 4)
            {
                AddBytes();
            }

            // One of several codes that belong together, or a mark for goods or for another character set
            var skipped = mode switch { 3 => 16, 5 => 0, 9 => 8, _ => -1 };
            if (skipped >= 0)
            {
                if (left < skipped)
                {
                    return null;
                }

                Take(skipped);
                continue;
            }

            if (mode == 7)
            {
                if (left < 8)
                {
                    return null;
                }

                var first = Take(8);
                var more = first < 128 ? 0 : first < 192 ? 8 : 16;
                if (left < more)
                {
                    return null;
                }

                Take(more);
                continue;
            }

            var lengthBits = mode switch { 1 => 10 + (2 * size), 2 => 9 + (2 * size), 4 => size == 0 ? 8 : 16, 8 => 8 + (2 * size), _ => 0 };
            if (lengthBits == 0 || left < lengthBits)
            {
                return null;
            }

            var count = Take(lengthBits);
            var needed = mode switch { 1 => (count / 3 * 10) + (count % 3 == 0 ? 0 : (count % 3 * 3) + 1), 2 => (count / 2 * 11) + (count % 2 * 6), 4 => count * 8, _ => count * 13 };
            if (left < needed)
            {
                return null;
            }

            switch (mode)
            {
                case 1:
                    for (; count > 0; count -= 3)
                    {
                        var digits = Math.Min(count, 3);
                        text.Append(Take((digits * 3) + 1).ToString(System.Globalization.CultureInfo.InvariantCulture).PadLeft(digits, '0'));
                    }

                    break;
                case 2:
                    for (; count > 0; count -= 2)
                    {
                        var pair = Take(count > 1 ? 11 : 6);
                        if (pair >= (count > 1 ? 45 * 45 : 45))
                        {
                            return null;
                        }

                        text.Append(count > 1 ? Letters[pair / 45].ToString() : string.Empty).Append(Letters[pair % 45]);
                    }

                    break;
                case 4:
                    for (; count > 0; count--)
                    {
                        bytes.Add((byte)Take(8));
                    }

                    break;
                default:
                    // Japanese characters are no part of an address
                    Take(needed);
                    text.Append('\uFFFD', count);
                    break;
            }
        }

        AddBytes();
        return text.ToString();
    }
}
