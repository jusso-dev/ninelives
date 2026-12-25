namespace NineLives.Core.Services;

/// <summary>
/// Reads the black and white pictures of fax machines (ITU-T T.6, "Group 4"). Many programs that make a QR code save it in a
/// PDF file like this.
/// </summary>
internal static class FaxPicture
{
    // How many pixels have the same color, from 0 to 63, then every 64 up to 1728
    private const string White =
        "00110101 000111 0111 1000 1011 1100 1110 1111 10011 10100 00111 01000 001000 000011 110100 110101 101010 101011 0100111 0001100 0001000 0010111 0000011 0000100 0101000 0101011 0010011 0100100 0011000 " +
        "00000010 00000011 00011010 00011011 00010010 00010011 00010100 00010101 00010110 00010111 00101000 00101001 00101010 00101011 00101100 00101101 00000100 00000101 00001010 00001011 01010010 01010011 " +
        "01010100 01010101 00100100 00100101 01011000 01011001 01011010 01011011 01001010 01001011 00110010 00110011 00110100 " +
        "11011 10010 010111 0110111 00110110 00110111 01100100 01100101 01101000 01100111 011001100 011001101 011010010 011010011 011010100 011010101 011010110 011010111 011011000 011011001 011011010 011011011 " +
        "010011000 010011001 010011010 011000 010011011";

    private const string Black =
        "0000110111 010 11 10 011 0011 0010 00011 000101 000100 0000100 0000101 0000111 00000100 00000111 000011000 0000010111 0000011000 0000001000 00001100111 00001101000 00001101100 00000110111 00000101000 " +
        "00000010111 00000011000 000011001010 000011001011 000011001100 000011001101 000001101000 000001101001 000001101010 000001101011 000011010010 000011010011 000011010100 000011010101 000011010110 000011010111 " +
        "000001101100 000001101101 000011011010 000011011011 000001010100 000001010101 000001010110 000001010111 000001100100 000001100101 000001010010 000001010011 000000100100 000000110111 000000111000 000000100111 " +
        "000000101000 000001011000 000001011001 000000101011 000000101100 000001011010 000001100110 000001100111 " +
        "0000001111 000011001000 000011001001 000001011011 000000110011 000000110100 000000110101 0000001101100 0000001101101 0000001001010 0000001001011 0000001001100 0000001001101 0000001110010 0000001110011 " +
        "0000001110100 0000001110101 0000001110110 0000001110111 0000001010010 0000001010011 0000001010100 0000001010101 0000001011010 0000001011011 0000001100100 0000001100101";

    // From 1792 to 2560, for both colors
    private const string Long =
        "00000001000 00000001100 00000001101 000000010010 000000010011 000000010100 000000010101 000000010110 000000010111 000000011100 000000011101 000000011110 000000011111";

    private static readonly Dictionary<int, int>[] Runs = [ReadTable(White), ReadTable(Black)];

    // A row is described by how it differs from the one above
    private const int Pass = 100;
    private const int Horizontal = 101;
    private static readonly Dictionary<int, int> Modes = new() { [Key("1")] = 0, [Key("011")] = 1, [Key("000011")] = 2, [Key("0000011")] = 3, [Key("010")] = -1, [Key("000010")] = -2, [Key("0000010")] = -3, [Key("0001")] = Pass, [Key("001")] = Horizontal };

    private static int Key(string code) => (code.Length << 16) | Convert.ToInt32(code, 2);

    private static Dictionary<int, int> ReadTable(string codes)
    {
        const int terminating = 64;
        const int firstLong = 1792;
        return codes.Split(' ').Select((code, i) => (code, Run: i < terminating ? i : (i - terminating + 1) * terminating))
            .Concat(Long.Split(' ').Select((code, i) => (code, Run: firstLong + (i * terminating))))
            .ToDictionary(c => Key(c.code), c => c.Run);
    }

    /// <summary>What is damaged or missing stays white.</summary>
    public static Picture? Read(byte[] data, int width, int height, Func<long, bool> take)
    {
        if (Picture.Blank(width, height, take) is not { } picture)
        {
            return null;
        }

        var at = 0;

        // Where the color changes in the row above and in this one, with the end of the row twice
        var above = new List<int> { width, width };
        for (var y = 0; y < height; y++)
        {
            if (!take(0))
            {
                return null;
            }

            var row = new List<int>();
            var (position, isBlack, next) = (-1, false, 0);
            while (position < width)
            {
                if (Next(Modes, 7) is not { } mode)
                {
                    return picture;
                }

                // The first change above behind this position that is to the other color. It can be one before the last one.
                while (next > 0 && above[next - 1] > position)
                {
                    next--;
                }

                while (next < above.Count - 1 && (above[next] <= position || next % 2 == 1 != isBlack))
                {
                    next++;
                }

                if (mode == Pass)
                {
                    position = above[Math.Min(next + 1, above.Count - 1)];
                }
                else if (mode == Horizontal)
                {
                    position = Math.Max(position, 0);
                    for (var i = 0; i < 2; i++)
                    {
                        if (ReadRun(isBlack == (i == 0)) is not { } run)
                        {
                            return picture;
                        }

                        position = Math.Min(width, position + run);
                        row.Add(position);
                    }
                }
                else
                {
                    var change = Math.Clamp(above[next] + mode, Math.Max(position, 0), width);
                    if (change == position && mode < 0)
                    {
                        return picture;
                    }

                    position = change;
                    row.Add(position);
                    isBlack = !isBlack;
                }
            }

            for (var i = 0; i + 1 <= row.Count; i += 2)
            {
                var (start, end) = (Math.Min(row[i], width), i + 1 < row.Count ? Math.Min(row[i + 1], width) : width);
                Array.Fill(picture.Gray, (byte)0, (y * width) + start, Math.Max(0, end - start));
            }

            row.AddRange([width, width]);
            above = row;
        }

        return picture;

        int? Next(Dictionary<int, int> codes, int longest)
        {
            var code = 0;
            for (var length = 1; length <= longest && at + length <= data.Length * 8; length++)
            {
                var bit = at + length - 1;
                code = (code << 1) | ((data[bit >> 3] >> (7 - (bit & 7))) & 1);
                if (codes.TryGetValue((length << 16) | code, out var value))
                {
                    at += length;
                    return value;
                }
            }

            return null;
        }

        int? ReadRun(bool isBlack)
        {
            const int longest = 13;
            var sum = 0;
            while (Next(Runs[isBlack ? 1 : 0], longest) is { } run)
            {
                sum = Math.Min(width, sum + run);
                if (run < 64)
                {
                    return sum;
                }
            }

            return null;
        }
    }
}
