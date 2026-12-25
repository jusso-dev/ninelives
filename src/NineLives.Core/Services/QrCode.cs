using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Reads QR codes (ISO/IEC 18004). Attackers put a link into one, because filters do not look into pictures and a phone
/// opens it outside the protection of the computer.
/// </summary>
internal static class QrCode
{
    private const int MinSize = 21;
    private const int MaxSize = 177;

    /// <summary>How many arrangements of corners are tried in one picture. A photo of a carpet has thousands.</summary>
    private const int MaxAttempts = 400;

    private const int MaxCorners = 60;
    private const int MaxCodes = 20;

    /// <summary>A light or dark square of the code is called a module.</summary>
    private readonly record struct Corner(double X, double Y, double Width, int Count);

    private readonly record struct Spot(double X, double Y)
    {
        public static Spot operator +(Spot a, Spot b) => new(a.X + b.X, a.Y + b.Y);
        public static Spot operator -(Spot a, Spot b) => new(a.X - b.X, a.Y - b.Y);
        public static Spot operator *(Spot a, double factor) => new(a.X * factor, a.Y * factor);
        public double Length => Math.Sqrt((X * X) + (Y * Y));
    }

    /// <returns>What the codes in the picture say, without repetitions.</returns>
    public static List<string> Read(Picture picture, Func<bool> isOutOfTime)
    {
        var found = new List<string>();
        if (picture.Width < MinSize || picture.Height < MinSize)
        {
            return found;
        }

        // One limit for the whole picture is right for a drawn code, and one for each place for a photo with a shadow
        foreach (var dark in new Func<bool[]>[] { () => picture.DarkerThanMiddle(), () => picture.DarkerThanAround() })
        {
            var pixels = new Pixels(picture.Width, picture.Height, dark());
            ReadCodes(pixels, found, isOutOfTime);
            if (found.Count == 0)
            {
                // Light on dark
                pixels.Invert();
                ReadCodes(pixels, found, isOutOfTime);
            }

            if (found.Count > 0 || isOutOfTime())
            {
                break;
            }
        }

        return found;
    }

    private sealed class Pixels(int width, int height, bool[] dark)
    {
        public int Width => width;
        public int Height => height;

        public bool this[int x, int y] => (uint)x < (uint)width && (uint)y < (uint)height && dark[(y * width) + x];

        public bool At(Spot spot) => this[(int)Math.Floor(spot.X), (int)Math.Floor(spot.Y)];

        public void Invert()
        {
            for (var i = 0; i < dark.Length; i++)
            {
                dark[i] = !dark[i];
            }
        }
    }

    private static void ReadCodes(Pixels pixels, List<string> found, Func<bool> isOutOfTime)
    {
        var corners = FindCorners(pixels, isOutOfTime);
        var used = new bool[corners.Count];
        var attempts = 0;
        for (var a = 0; a < corners.Count; a++)
        {
            for (var b = 0; b < corners.Count && !used[a]; b++)
            {
                for (var c = b + 1; c < corners.Count && !used[a] && !used[b]; c++)
                {
                    if (a == b || a == c || used[c] || !AreCornersOfOneCode(corners[a], corners[b], corners[c]))
                    {
                        continue;
                    }

                    if (attempts++ >= MaxAttempts || found.Count >= MaxCodes || isOutOfTime())
                    {
                        return;
                    }

                    if (Decode(pixels, corners[a], corners[b], corners[c]) is { } text)
                    {
                        (used[a], used[b], used[c]) = (true, true, true);
                        if (text.Length > 0 && !found.Contains(text, StringComparer.Ordinal))
                        {
                            found.Add(text);
                        }
                    }
                }
            }
        }
    }

    /// <summary>Three of the corners of a code have a dark square of three modules in a light and a dark frame of one module each.</summary>
    private static List<Corner> FindCorners(Pixels pixels, Func<bool> isOutOfTime)
    {
        var corners = new List<Corner>();
        var ends = new List<int>();
        var step = Math.Max(1, pixels.Height / 1200);
        for (var y = 0; y < pixels.Height && !isOutOfTime(); y += step)
        {
            // Where the color changes in this row. The first run is a light one, which can be empty.
            ends.Clear();
            var isDark = false;
            for (var x = 0; x < pixels.Width; x++)
            {
                if (pixels[x, y] != isDark)
                {
                    ends.Add(x);
                    isDark = !isDark;
                }
            }

            ends.Add(pixels.Width);
            for (var i = 1; i + 4 < ends.Count; i += 2)
            {
                Span<double> runs = [ends[i] - ends[i - 1], ends[i + 1] - ends[i], ends[i + 2] - ends[i + 1], ends[i + 3] - ends[i + 2], ends[i + 4] - ends[i + 3]];
                if (!IsCorner(runs))
                {
                    continue;
                }

                var x = (ends[i + 1] + ends[i + 2]) / 2.0;
                if (Cross(pixels, x, y, 0, 1) is not { } vertical || Cross(pixels, x, vertical.Middle, 1, 0) is not { } horizontal ||
                    Math.Abs(vertical.Length - horizontal.Length) > 0.5 * Math.Max(vertical.Length, horizontal.Length))
                {
                    continue;
                }

                Add(new Corner(horizontal.Middle, vertical.Middle, (vertical.Length + horizontal.Length) / 2, 1));
            }
        }

        // The frame of a real corner is crossed by many rows
        return corners.OrderByDescending(c => c.Count).Take(MaxCorners).ToList();

        void Add(Corner next)
        {
            for (var i = 0; i < corners.Count; i++)
            {
                var known = corners[i];
                if (Math.Abs(known.X - next.X) < known.Width / 4 && Math.Abs(known.Y - next.Y) < known.Width / 4 && Math.Abs(known.Width - next.Width) < known.Width / 2)
                {
                    var count = known.Count + 1;
                    corners[i] = new Corner(((known.X * known.Count) + next.X) / count, ((known.Y * known.Count) + next.Y) / count, ((known.Width * known.Count) + next.Width) / count, count);
                    return;
                }
            }

            // Noise can look like thousands of corners, and each is compared with all others
            const int maxCandidates = 2000;
            if (corners.Count < maxCandidates)
            {
                corners.Add(next);
            }
        }
    }

    private static bool IsCorner(ReadOnlySpan<double> runs)
    {
        var total = runs[0] + runs[1] + runs[2] + runs[3] + runs[4];
        if (total < 7)
        {
            return false;
        }

        // Half a module, and at least one pixel for the edges
        var module = total / 7;
        var tolerance = Math.Max(module * 0.6, 1);
        return Math.Abs(runs[0] - module) <= tolerance && Math.Abs(runs[1] - module) <= tolerance && Math.Abs(runs[3] - module) <= tolerance && Math.Abs(runs[4] - module) <= tolerance &&
            Math.Abs(runs[2] - (3 * module)) <= 2 * tolerance && runs[2] > Math.Max(runs[1], runs[3]);
    }

    /// <summary>Measures a corner along a line through its middle.</summary>
    private static (double Middle, double Length)? Cross(Pixels pixels, double startX, double startY, int dx, int dy)
    {
        var (x, y) = ((int)startX, (int)startY);
        if (!pixels[x, y])
        {
            return null;
        }

        // How far each of the three parts goes on both sides. The one in the middle is counted twice.
        Span<double> runs = stackalloc double[5];
        Span<int> parts = stackalloc int[3];
        var limit = Math.Max(pixels.Width, pixels.Height);
        var ends = (Before: 0, After: 0);
        foreach (var direction in new[] { -1, 1 })
        {
            parts.Clear();
            var at = 1;
            for (var part = 0; part < 3; part++)
            {
                while (at < limit && Inside(x + (direction * at * dx), y + (direction * at * dy)) && pixels[x + (direction * at * dx), y + (direction * at * dy)] == (part != 1))
                {
                    parts[part]++;
                    at++;
                }
            }

            if (direction < 0)
            {
                (runs[2], runs[1], runs[0], ends.Before) = (parts[0] + 1, parts[1], parts[2], parts[0]);
            }
            else
            {
                (runs[2], runs[3], runs[4], ends.After) = (runs[2] + parts[0], parts[1], parts[2], parts[0]);
            }
        }

        var middle = (dx == 1 ? x : y) + ((ends.After - ends.Before + 1) / 2.0);
        return IsCorner(runs) ? (middle, runs[0] + runs[1] + runs[2] + runs[3] + runs[4]) : null;

        bool Inside(int px, int py) => (uint)px < (uint)pixels.Width && (uint)py < (uint)pixels.Height;
    }

    /// <summary>The first one is where the two sides meet, and they are about as long as each other and at a right angle.</summary>
    private static bool AreCornersOfOneCode(Corner a, Corner b, Corner c)
    {
        var width = (a.Width + b.Width + c.Width) / 3;
        if (Math.Abs(a.Width - width) > width / 3 || Math.Abs(b.Width - width) > width / 3 || Math.Abs(c.Width - width) > width / 3)
        {
            return false;
        }

        var (first, second) = (new Spot(b.X - a.X, b.Y - a.Y), new Spot(c.X - a.X, c.Y - a.Y));
        var (longer, shorter) = (Math.Max(first.Length, second.Length), Math.Min(first.Length, second.Length));
        return shorter > 1.4 * width && longer < 40 * width && longer < 1.6 * shorter && Math.Abs((first.X * second.X) + (first.Y * second.Y)) < 0.35 * first.Length * second.Length;
    }

    private static string? Decode(Pixels pixels, Corner a, Corner b, Corner c)
    {
        var corner = new Spot(a.X, a.Y);
        var (right, down) = (new Spot(b.X, b.Y), new Spot(c.X, c.Y));
        if (((right.X - corner.X) * (down.Y - corner.Y)) - ((right.Y - corner.Y) * (down.X - corner.X)) < 0)
        {
            (right, down) = (down, right);
        }

        // A line through a square that is turned is longer than its side
        var side = right - corner;
        var width = (a.Width + b.Width + c.Width) / 3 * Math.Max(Math.Abs(side.X), Math.Abs(side.Y)) / side.Length;
        var estimate = (int)Math.Round(((side.Length + (down - corner).Length) / 2 / (width / 7)) + 7);
        var sizes = new List<int> { CountModules(pixels, corner, right, down, width / 7), CountModules(pixels, corner, down, right, width / 7) };
        var nearest = MinSize + (4 * (int)Math.Round((estimate - MinSize) / 4.0));
        sizes.AddRange([nearest, nearest - 4, nearest + 4, nearest - 8, nearest + 8]);
        foreach (var size in sizes.Where(s => s is >= MinSize and <= MaxSize && s % 4 == 1 && Math.Abs(s - estimate) <= 4 + (estimate / 6)).Distinct())
        {
            foreach (var map in Maps(pixels, corner, right, down, size))
            {
                // Most arrangements of corners are none, and a few modules show that
                if (!QrModules.LooksRight((row, column) => pixels.At(map(column + 0.5, row + 0.5)), size))
                {
                    continue;
                }

                var modules = new bool[size, size];
                for (var row = 0; row < size; row++)
                {
                    for (var column = 0; column < size; column++)
                    {
                        modules[row, column] = pixels.At(map(column + 0.5, row + 0.5));
                    }
                }

                if (QrModules.Read(modules) is { } text)
                {
                    return text;
                }
            }
        }

        return null;
    }

    /// <summary>Between two corners, light and dark modules take turns, so that their number can be counted.</summary>
    private static int CountModules(Pixels pixels, Spot from, Spot to, Spot other, double module)
    {
        var (along, across) = (to - from, other - from);
        var start = from + (across * (3 * module / across.Length));
        var steps = (int)(along.Length * 2);
        var changes = 0;
        var isDark = true;
        for (var i = 0; i <= steps; i++)
        {
            if (pixels.At(start + (along * ((double)i / Math.Max(1, steps)))) != isDark)
            {
                changes++;
                isDark = !isDark;
            }
        }

        return changes + 13;
    }

    /// <summary>Where the modules are in the picture: on a plain grid, and then as a camera sees it from the side.</summary>
    private static IEnumerable<Func<double, double, Spot>> Maps(Pixels pixels, Spot corner, Spot right, Spot down, int size)
    {
        var (x, y) = ((right - corner) * (1.0 / (size - 7)), (down - corner) * (1.0 / (size - 7)));
        yield return (column, row) => corner + (x * (column - 3.5)) + (y * (row - 3.5));

        // All but the smallest codes have a mark near the fourth corner, 6.5 modules away from both sides
        if (size == MinSize)
        {
            yield break;
        }

        var expected = corner + (x * (size - 10)) + (y * (size - 10));
        const int range = 6;
        var best = (Matches: 0, Distance: double.MaxValue, Spot: expected);
        for (var i = -2 * range; i <= 2 * range; i++)
        {
            for (var j = -2 * range; j <= 2 * range; j++)
            {
                var middle = expected + (x * (i / 2.0)) + (y * (j / 2.0));
                var matches = 0;
                for (var row = -2; row <= 2; row++)
                {
                    for (var column = -2; column <= 2; column++)
                    {
                        matches += pixels.At(middle + (x * column) + (y * row)) == (Math.Max(Math.Abs(row), Math.Abs(column)) != 1) ? 1 : 0;
                    }
                }

                var distance = (middle - expected).Length;
                if (matches > best.Matches || (matches == best.Matches && distance < best.Distance))
                {
                    best = (matches, distance, middle);
                }
            }
        }

        const int enough = 22;
        if (best.Matches >= enough && Perspective([(3.5, 3.5, corner), (size - 3.5, 3.5, right), (3.5, size - 3.5, down), (size - 6.5, size - 6.5, best.Spot)]) is { } map)
        {
            yield return map;
        }
    }

    /// <summary>The projection that puts four points where they are in the picture.</summary>
    private static Func<double, double, Spot>? Perspective((double Column, double Row, Spot Spot)[] points)
    {
        // Eight equations: x = (ac + br + c) / (gc + hr + 1), and the same for y
        var equations = new double[8, 9];
        for (var i = 0; i < 4; i++)
        {
            var (column, row, spot) = points[i];
            double[] forX = [column, row, 1, 0, 0, 0, -column * spot.X, -row * spot.X, spot.X];
            double[] forY = [0, 0, 0, column, row, 1, -column * spot.Y, -row * spot.Y, spot.Y];
            for (var j = 0; j < 9; j++)
            {
                (equations[2 * i, j], equations[(2 * i) + 1, j]) = (forX[j], forY[j]);
            }
        }

        for (var i = 0; i < 8; i++)
        {
            var pivot = Enumerable.Range(i, 8 - i).MaxBy(row => Math.Abs(equations[row, i]));
            if (Math.Abs(equations[pivot, i]) < 1e-9)
            {
                return null;
            }

            for (var j = 0; j < 9; j++)
            {
                (equations[i, j], equations[pivot, j]) = (equations[pivot, j], equations[i, j]);
            }

            for (var row = 0; row < 8; row++)
            {
                var factor = row == i ? 0 : equations[row, i] / equations[i, i];
                for (var j = i; j < 9 && factor != 0; j++)
                {
                    equations[row, j] -= factor * equations[i, j];
                }
            }
        }

        var s = Enumerable.Range(0, 8).Select(i => equations[i, 8] / equations[i, i]).ToArray();
        return (column, row) =>
        {
            var scale = (s[6] * column) + (s[7] * row) + 1;
            return new Spot(((s[0] * column) + (s[1] * row) + s[2]) / scale, ((s[3] * column) + (s[4] * row) + s[5]) / scale);
        };
    }
}
