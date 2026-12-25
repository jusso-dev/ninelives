using System.Buffers.Binary;
using System.IO.Compression;
using System.Numerics;

namespace NineLives.Core.Services;

/// <summary>A picture in shades of gray, row by row, from 0 for black to 255 for white.</summary>
internal sealed record Picture(int Width, int Height, byte[] Gray)
{
    /// <summary>The part of a drawing that it shows. The same one can be drawn in several sizes, of which only one is right.</summary>
    public (object Drawing, CodePlaces.Box Place)? Part { get; init; }

    /// <summary>Enough for the photo of a phone. Whoever writes the file decides what it claims to be.</summary>
    public const int MaxPixels = 50_000_000;

    /// <summary>What to ask for when a picture is of a form that is not read, which nobody can have.</summary>
    public const long NotRead = long.MaxValue;

    /// <summary>What to ask for when there is more to a picture than is read.</summary>
    public const long TooMuch = MaxCost + 1;

    private const long MaxCost = 8L * MaxPixels;

    // A code does not get easier to read with more than this
    private const int EnoughPixels = 5_000_000;

    private const int MaxFrames = 200;

    /// <summary>Reads PNG, GIF, BMP and JPEG files. A damaged picture is read as far as possible, as programs show it.</summary>
    /// <returns>One for each frame of an animation, and two when what is behind a picture shows through.</returns>
    /// <param name="take">Whether that many bytes can be used.</param>
    /// <param name="problem">What kept the picture from being read completely. Not for a file that no program shows.</param>
    public static List<Picture> Read(byte[] file, Func<long, bool> take, out PictureProblem problem)
    {
        var found = IsUnknownPhoto(file) ? PictureProblem.Kind : PictureProblem.None;
        var counted = take;
        take = bytes =>
        {
            found |= bytes == NotRead ? PictureProblem.Kind : bytes > MaxCost || !counted(bytes) ? PictureProblem.Size : PictureProblem.None;
            return found == PictureProblem.None;
        };
        try
        {
            var pictures = file.Length > 8 && file[0] == 0x89 && file.AsSpan(1).StartsWith("PNG"u8) ? ReadPng(file, take)
                : file.AsSpan().StartsWith("GIF8"u8) ? ReadGif(file, take)
                : file.AsSpan().StartsWith("BM"u8) ? ReadBmp(file, take) is { } bitmap ? [bitmap] : []
                : file.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8]) ? JpegPicture.Read(file, take)
                : [];

            // The other frames of an animated PNG are in parts that only browsers know
            problem = found | (pictures.Count >= MaxFrames ? PictureProblem.Size : PictureProblem.None) | (file[0] == 0x89 && file.AsSpan().IndexOf("acTL"u8) is > 0 and < 200 ? PictureProblem.Kind : PictureProblem.None);
            return [.. pictures.Select(p => p.Shrunk())];
        }
        catch (Exception ex) when (ex is InvalidDataException or IndexOutOfRangeException or ArgumentException or OverflowException or IOException)
        {
            // Nobody sees anything of it
            problem = found;
            return [];
        }
    }

    /// <summary>TIFF and WebP can show a code. The icons and drawings of Windows are not read either, but nobody uses them for that.</summary>
    private static bool IsUnknownPhoto(ReadOnlySpan<byte> file) => file.StartsWith("II*\0"u8) || file.StartsWith("MM\0*"u8) || file.StartsWith("RIFF"u8) || IsPhotoOfPhone(file);

    /// <summary>HEIC and AVIF, which are kept like films.</summary>
    public static bool IsPhotoOfPhone(ReadOnlySpan<byte> file) =>
        file.Length >= 12 && file.Slice(4, 4).SequenceEqual("ftyp"u8) && file.Slice(8, 4) is var brand &&
        (brand.SequenceEqual("heic"u8) || brand.SequenceEqual("heix"u8) || brand.SequenceEqual("mif1"u8) || brand.SequenceEqual("msf1"u8) || brand.SequenceEqual("avif"u8) || brand.SequenceEqual("hevc"u8));

    /// <summary>Returns null when a file claims more than is read.</summary>
    public static Picture? Blank(long width, long height, Func<long, bool> take)
    {
        if (width is <= 0 or > int.MaxValue || height is <= 0 or > int.MaxValue || !take(width * height > MaxPixels ? MaxCost + 1 : width * height))
        {
            return null;
        }

        var gray = new byte[width * height];
        Array.Fill(gray, (byte)255);
        return new Picture((int)width, (int)height, gray);
    }

    /// <summary>The same with dark parts that are larger by some pixels on each side.</summary>
    public Picture Thickened(int by)
    {
        // First to the sides, then up and down
        var gray = Gray;
        foreach (var step in (int[])[1, Width])
        {
            var next = (byte[])gray.Clone();
            for (var distance = step; distance <= by * step; distance += step)
            {
                // What moves over the end of a row lands in the white margin of the next one
                Darken(next.AsSpan(distance), gray);
                Darken(next, gray.AsSpan(distance));
            }

            gray = next;
        }

        return this with { Gray = gray };

        static void Darken(Span<byte> pixels, ReadOnlySpan<byte> others)
        {
            var length = Math.Min(pixels.Length, others.Length);
            var i = 0;
            for (; i <= length - Vector<byte>.Count; i += Vector<byte>.Count)
            {
                Vector.Min(new Vector<byte>(pixels[i..]), new Vector<byte>(others[i..])).CopyTo(pixels[i..]);
            }

            for (; i < length; i++)
            {
                pixels[i] = Math.Min(pixels[i], others[i]);
            }
        }
    }

    /// <summary>How light a color looks.</summary>
    public static byte Lightness(int red, int green, int blue) => (byte)(((red * 299) + (green * 587) + (blue * 114)) / 1000);

    private Picture Shrunk()
    {
        var factor = 1;
        while ((long)Width / factor * (Height / factor) > EnoughPixels)
        {
            factor++;
        }

        if (factor == 1)
        {
            return this;
        }

        var (width, height) = (Width / factor, Height / factor);
        var gray = new byte[width * height];
        for (var y = 0; y < height; y++)
        {
            for (var x = 0; x < width; x++)
            {
                var sum = 0;
                for (var row = 0; row < factor; row++)
                {
                    var start = (((y * factor) + row) * Width) + (x * factor);
                    for (var i = 0; i < factor; i++)
                    {
                        sum += Gray[start + i];
                    }
                }

                gray[(y * width) + x] = (byte)(sum / (factor * factor));
            }
        }

        return new Picture(width, height, gray);
    }

    /// <summary>One limit between light and dark for the whole picture, where it separates the two best (Otsu).</summary>
    public bool[] DarkerThanMiddle()
    {
        var counts = new long[256];
        foreach (var value in Gray)
        {
            counts[value]++;
        }

        var (sum, darkCount, darkSum, best, limit) = (0L, 0L, 0L, -1.0, 127);
        for (var i = 0; i < 256; i++)
        {
            sum += i * counts[i];
        }

        for (var i = 0; i < 255; i++)
        {
            darkCount += counts[i];
            darkSum += i * counts[i];
            var lightCount = Gray.Length - darkCount;
            if (darkCount == 0 || lightCount == 0)
            {
                continue;
            }

            var difference = ((double)darkSum / darkCount) - ((double)(sum - darkSum) / lightCount);
            var spread = (double)darkCount * lightCount * difference * difference;
            if (spread > best)
            {
                (best, limit) = (spread, i);
            }
        }

        var dark = new bool[Gray.Length];
        for (var i = 0; i < dark.Length; i++)
        {
            dark[i] = Gray[i] <= limit;
        }

        return dark;
    }

    /// <summary>A limit for each place: what is darker than the pixels around it, whatever shadow is on all of them.</summary>
    public bool[] DarkerThanAround()
    {
        var radius = Math.Max(8, Math.Min(Width, Height) / 16);
        var sums = new uint[(Width + 1) * (Height + 1)];
        for (var y = 0; y < Height; y++)
        {
            var line = 0u;
            for (var x = 0; x < Width; x++)
            {
                line += Gray[(y * Width) + x];
                sums[((y + 1) * (Width + 1)) + x + 1] = sums[(y * (Width + 1)) + x + 1] + line;
            }
        }

        var dark = new bool[Gray.Length];
        for (var y = 0; y < Height; y++)
        {
            var (top, bottom) = (Math.Max(0, y - radius), Math.Min(Height, y + radius + 1));
            for (var x = 0; x < Width; x++)
            {
                var (left, right) = (Math.Max(0, x - radius), Math.Min(Width, x + radius + 1));
                var sum = sums[(bottom * (Width + 1)) + right] - sums[(top * (Width + 1)) + right] - sums[(bottom * (Width + 1)) + left] + sums[(top * (Width + 1)) + left];

                // A little darker, so that noise on an even area stays light
                dark[(y * Width) + x] = (Gray[(y * Width) + x] + 5L) * (bottom - top) * (right - left) < sum;
            }
        }

        return dark;
    }

    private static List<Picture> ReadPng(byte[] file, Func<long, bool> take)
    {
        const int signature = 8;
        var (width, height, depth, kind, isInterlaced) = (0u, 0u, 0, 0, false);
        byte[] palette = [], transparent = [];
        var data = new MemoryStream();
        for (var at = signature; at + 8 <= file.Length;)
        {
            var length = (int)Math.Min(BinaryPrimitives.ReadUInt32BigEndian(file.AsSpan(at)), (uint)(file.Length - at - 8));
            var type = file.AsSpan(at + 4, 4);
            var content = file.AsSpan(at + 8, length);
            if (type.SequenceEqual("IHDR"u8) && length >= 13)
            {
                (width, height, depth, kind, isInterlaced) = (BinaryPrimitives.ReadUInt32BigEndian(content), BinaryPrimitives.ReadUInt32BigEndian(content[4..]), content[8], content[9], content[12] == 1);
            }
            else if (type.SequenceEqual("PLTE"u8))
            {
                palette = content.ToArray();
            }
            else if (type.SequenceEqual("tRNS"u8))
            {
                transparent = content.ToArray();
            }
            else if (type.SequenceEqual("IDAT"u8))
            {
                data.Write(content);
            }
            else if (type.SequenceEqual("IEND"u8))
            {
                break;
            }

            at += 12 + length;
        }

        var channels = kind switch { 0 or 3 => 1, 2 => 3, 4 => 2, 6 => 4, _ => 0 };
        if (channels == 0 || depth is not (1 or 2 or 4 or 8 or 16) || Blank(width, height, take) is not { } picture)
        {
            return [];
        }

        // A light code can be on nothing at all, with a dark page behind it
        var onDark = kind is 4 or 6 || transparent.Length > 0 ? Blank(width, height, take) : null;
        data.Position = 0;
        using var unpacked = new ZLibStream(data, CompressionMode.Decompress);
        try
        {
            foreach (var (startX, startY, stepX, stepY) in isInterlaced ? Passes : [(0, 0, 1, 1)])
            {
                var (columns, rows) = ((picture.Width - startX + stepX - 1) / stepX, (picture.Height - startY + stepY - 1) / stepY);
                if (columns > 0 && rows > 0)
                {
                    foreach (var (row, y) in Unfilter(unpacked, columns, rows, channels * depth))
                    {
                        for (var x = 0; x < columns; x++)
                        {
                            var at = ((startY + (y * stepY)) * picture.Width) + startX + (x * stepX);
                            var (light, alpha) = PngPixel(row, x, kind, depth, palette, transparent);
                            picture.Gray[at] = Over(light, alpha, 255);
                            if (onDark is not null)
                            {
                                onDark.Gray[at] = Over(light, alpha, 0);
                            }
                        }
                    }
                }
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            // What came before the damage is shown
        }

        return onDark is null || onDark.Gray.AsSpan().SequenceEqual(picture.Gray) ? [picture] : [picture, onDark];
    }

    private static byte Over(int light, int alpha, int background) => (byte)(((light * alpha) + (background * (255 - alpha))) / 255);

    // Where an interlaced picture starts and how far its pixels are apart, seven times
    private static readonly (int X, int Y, int StepX, int StepY)[] Passes = [(0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)];

    /// <summary>Each row is kept as the difference to what is next to it, in one of five ways. PDF files can do the same.</summary>
    /// <param name="distance">How many bytes the pixel before is away.</param>
    public static IEnumerable<(byte[] Row, int Y)> Unfilter(Stream source, int columns, int rows, int bitsPerPixel, int? distance = null)
    {
        var length = checked((int)((((long)columns * bitsPerPixel) + 7) / 8));
        var before = distance ?? Math.Max(1, bitsPerPixel / 8);
        var (row, above) = (new byte[length], new byte[length]);
        for (var y = 0; y < rows; y++)
        {
            var filter = source.ReadByte();
            if (filter < 0)
            {
                yield break;
            }

            source.ReadExactly(row);
            for (var i = 0; i < length; i++)
            {
                var (left, up, corner) = (i >= before ? row[i - before] : 0, above[i], i >= before ? above[i - before] : 0);
                row[i] += filter switch
                {
                    1 => (byte)left,
                    2 => (byte)up,
                    3 => (byte)((left + up) / 2),
                    4 => (byte)Nearest(left, up, corner),
                    _ => 0
                };
            }

            yield return (row, y);
            (row, above) = (above, row);
        }

        static int Nearest(int left, int up, int corner)
        {
            var guess = left + up - corner;
            var (toLeft, toUp, toCorner) = (Math.Abs(guess - left), Math.Abs(guess - up), Math.Abs(guess - corner));
            return toLeft <= toUp && toLeft <= toCorner ? left : toUp <= toCorner ? up : corner;
        }
    }

    private static (byte Light, int Alpha) PngPixel(byte[] row, int x, int kind, int depth, byte[] palette, byte[] transparent)
    {
        if (depth < 8)
        {
            var value = Bits(row, x, depth);
            return kind == 3 ? (FromPalette(palette, value, 3, isBlueFirst: false), value < transparent.Length ? transparent[value] : 255)
                : ((byte)(value * 255 / ((1 << depth) - 1)), transparent.Length >= 2 && value == transparent[1] ? 0 : 255);
        }

        // With 16 bits, the first byte says enough
        var size = depth / 8;
        int Channel(int number, int channels) => row[((x * channels) + number) * size];
        return kind switch
        {
            0 => ((byte)Channel(0, 1), transparent.Length >= 2 && Channel(0, 1) == transparent[2 - size] ? 0 : 255),
            2 => (Lightness(Channel(0, 3), Channel(1, 3), Channel(2, 3)),
                transparent.Length >= 6 && Channel(0, 3) == transparent[2 - size] && Channel(1, 3) == transparent[4 - size] && Channel(2, 3) == transparent[6 - size] ? 0 : 255),
            3 => (FromPalette(palette, row[x], 3, isBlueFirst: false), row[x] < transparent.Length ? transparent[row[x]] : 255),
            4 => ((byte)Channel(0, 2), Channel(1, 2)),
            _ => (Lightness(Channel(0, 4), Channel(1, 4), Channel(2, 4)), Channel(3, 4))
        };
    }

    /// <summary>The number of a pixel that needs less than a byte.</summary>
    public static int Bits(ReadOnlySpan<byte> row, int x, int depth) => (row[x * depth / 8] >> (8 - depth - (x * depth % 8))) & ((1 << depth) - 1);

    public static byte FromPalette(ReadOnlySpan<byte> palette, int number, int size, bool isBlueFirst) =>
        ((number * size) + 2) >= palette.Length ? (byte)0
        : Lightness(palette[(number * size) + (isBlueFirst ? 2 : 0)], palette[(number * size) + 1], palette[(number * size) + (isBlueFirst ? 0 : 2)]);

    private static Picture? ReadBmp(byte[] file, Func<long, bool> take)
    {
        const int header = 14;
        var start = BinaryPrimitives.ReadInt32LittleEndian(file.AsSpan(10));
        var headerSize = BinaryPrimitives.ReadInt32LittleEndian(file.AsSpan(header));
        if (headerSize < 40)
        {
            return null;
        }

        var (width, height) = (BinaryPrimitives.ReadInt32LittleEndian(file.AsSpan(18)), BinaryPrimitives.ReadInt32LittleEndian(file.AsSpan(22)));
        var (depth, compression) = (BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(28)), BinaryPrimitives.ReadInt32LittleEndian(file.AsSpan(30)));
        if ((compression is not (0 or 3) && !take(NotRead)) || depth is not (1 or 4 or 8 or 24 or 32) || Blank(width, Math.Abs((long)height), take) is not { } picture)
        {
            return null;
        }

        var palette = file.AsSpan(header + headerSize, Math.Clamp(start - header - headerSize, 0, 1024)).ToArray();
        var length = (((picture.Width * depth) + 31) / 32) * 4;
        for (var y = 0; y < picture.Height && start + ((y + 1) * (long)length) <= file.Length; y++)
        {
            var row = file.AsSpan(start + (y * length), length);

            // Usually from the bottom to the top
            var target = (height > 0 ? picture.Height - 1 - y : y) * picture.Width;
            for (var x = 0; x < picture.Width; x++)
            {
                var size = depth / 8;
                picture.Gray[target + x] = depth <= 8 ? FromPalette(palette, Bits(row, x, depth), 4, isBlueFirst: true) : Lightness(row[(x * size) + 2], row[(x * size) + 1], row[x * size]);
            }
        }

        return picture;
    }

    private static List<Picture> ReadGif(byte[] file, Func<long, bool> take)
    {
        var frames = new List<Picture>();
        var canvas = Blank(BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(6)), BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(8)), take);
        if (canvas is null)
        {
            return frames;
        }

        var at = 13;
        var shared = Palette(file[10]);
        var transparent = -1;
        try
        {
            while (at < file.Length && frames.Count < MaxFrames)
            {
                switch (file[at++])
                {
                    case 0x21:
                        // What is said about the next frame, or a remark
                        if (file[at++] == 0xF9)
                        {
                            transparent = (file[at + 1] & 1) != 0 ? file[at + 4] : -1;
                        }

                        Blocks();
                        break;

                    case 0x2C:
                        var (left, top) = (BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(at)), BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(at + 2)));
                        var (width, height) = (BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(at + 4)), BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(at + 6)));
                        var flags = file[at + 8];
                        at += 9;
                        var palette = Palette(flags) is { Length: > 0 } own ? own : shared;
                        var minimum = file[at++];

                        // What is outside of the picture is not shown
                        var numbers = UnpackGif(Blocks(), minimum, (int)Math.Min((long)width * height, canvas.Gray.Length));
                        var order = (flags & 0x40) == 0 ? Enumerable.Range(0, height)
                            : new[] { (0, 8), (4, 8), (2, 4), (1, 2) }.SelectMany(pass => Enumerable.Range(0, height).Where(y => y % pass.Item2 == pass.Item1));
                        var next = 0;
                        foreach (var y in order)
                        {
                            for (var x = 0; x < width && next < numbers.Count; x++, next++)
                            {
                                if (numbers[next] != transparent && left + x < canvas.Width && top + y < canvas.Height)
                                {
                                    canvas.Gray[((top + y) * canvas.Width) + left + x] = FromPalette(palette, numbers[next], 3, isBlueFirst: false);
                                }
                            }
                        }

                        if (!take(canvas.Gray.Length))
                        {
                            return frames;
                        }

                        frames.Add(canvas with { Gray = (byte[])canvas.Gray.Clone() });
                        transparent = -1;
                        break;

                    default:
                        return frames;
                }
            }
        }
        catch (Exception ex) when (ex is IndexOutOfRangeException or ArgumentException)
        {
            // What came before the damage is shown
        }

        return frames;

        byte[] Palette(byte flags)
        {
            if ((flags & 0x80) == 0)
            {
                return [];
            }

            var length = 3 << ((flags & 7) + 1);
            at += length;
            return file.AsSpan(at - length, length).ToArray();
        }

        byte[] Blocks()
        {
            var data = new MemoryStream();
            for (int length; at < file.Length && (length = file[at++]) > 0; at += length)
            {
                data.Write(file, at, Math.Min(length, file.Length - at));
            }

            return data.ToArray();
        }
    }

    /// <summary>LZW: each number stands for a row of pixels that came before.</summary>
    private static List<byte> UnpackGif(byte[] data, int minimum, int count)
    {
        const int maxCodes = 4096;
        var pixels = new List<byte>(Math.Min(count, MaxPixels));
        if (minimum is < 1 or > 8)
        {
            return pixels;
        }

        var (clear, end) = (1 << minimum, (1 << minimum) + 1);
        var (before, last, lengths) = (new int[maxCodes], new byte[maxCodes], new int[maxCodes]);
        for (var i = 0; i < clear; i++)
        {
            (before[i], last[i], lengths[i]) = (-1, (byte)i, 1);
        }

        var (size, next, previous, bits, buffer) = (minimum + 1, end + 1, -1, 0, 0);
        var row = new byte[maxCodes + 1];
        foreach (var value in data)
        {
            buffer |= value << bits;
            bits += 8;
            while (bits >= size)
            {
                var code = buffer & ((1 << size) - 1);
                buffer >>= size;
                bits -= size;
                if (code == clear)
                {
                    (size, next, previous) = (minimum + 1, end + 1, -1);
                    continue;
                }

                if (code == end || code > next || (code == next && previous < 0) || pixels.Count >= count)
                {
                    return pixels;
                }

                // A number that is about to be defined stands for the row before and its first pixel again
                var source = code == next ? previous : code;
                var length = lengths[source];
                for (int i = length - 1, at = source; i >= 0; i--, at = before[at])
                {
                    row[i] = last[at];
                }

                var first = row[0];
                if (code == next)
                {
                    row[length++] = first;
                }

                pixels.AddRange(row.AsSpan(0, length));
                if (previous >= 0 && next < maxCodes)
                {
                    (before[next], last[next], lengths[next]) = (previous, first, lengths[previous] + 1);
                    next++;
                    size += next == 1 << size && size < 12 ? 1 : 0;
                }

                previous = code;
            }
        }

        return pixels;
    }
}
