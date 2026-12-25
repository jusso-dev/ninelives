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
    private const int MaxAttempts = 1000;

    private const int MaxCorners = 60;
    private const int MaxCodes = 20;

    /// <summary>A light or dark square of the code is called a module.</summary>
    /// <param name="Count">How many rows of the picture show it.</param>
    private readonly record struct Corner(double X, double Y, double Width, double Height, int Count)
    {
        public bool IsAsLargeAs(Corner other) => Math.Abs(Width - other.Width) <= 0.35 * Math.Max(Width, other.Width) && Math.Abs(Height - other.Height) <= 0.35 * Math.Max(Height, other.Height);
    }

    /// <param name="Texts">What the codes in a picture say, without repetitions.</param>
    /// <param name="IsUnclear">There are parts of a code that could not be read, or too much that looks like one.</param>
    public readonly record struct Codes(List<string> Texts, bool IsUnclear);

    private sealed class Search(Func<bool> isOutOfTime)
    {
        /// <summary>Where codes were found: a corner and the two sides that begin there.</summary>
        public List<(Corner Corner, Spot Right, Spot Down)> Found { get; } = [];
        public int Attempts { get; set; }
        public bool IsUnclear { get; set; }
        public bool IsOver => Attempts >= MaxAttempts || isOutOfTime();

        /// <summary>What is inside a code can look like a corner of another one.</summary>
        public bool IsInCode(Corner corner) => Found.Exists(code =>
        {
            // Between the middles of the corners, and half a corner around them
            var origin = new Spot(code.Corner.X, code.Corner.Y);
            var (x, y, right, down) = (corner.X - origin.X, corner.Y - origin.Y, code.Right - origin, code.Down - origin);
            var area = (right.X * down.Y) - (right.Y * down.X);
            var (along, across) = (((x * down.Y) - (y * down.X)) / area, ((right.X * y) - (right.Y * x)) / area);
            var margin = 0.6 * Math.Max(code.Corner.Width, code.Corner.Height) / Math.Min(right.Length, down.Length);
            return along > -margin && along < 1 + margin && across > -margin && across < 1 + margin;
        });
    }

    private readonly record struct Spot(double X, double Y)
    {
        public static Spot operator +(Spot a, Spot b) => new(a.X + b.X, a.Y + b.Y);
        public static Spot operator -(Spot a, Spot b) => new(a.X - b.X, a.Y - b.Y);
        public static Spot operator *(Spot a, double factor) => new(a.X * factor, a.Y * factor);
        public double Length => Math.Sqrt((X * X) + (Y * Y));
    }

    public static Codes Read(Picture picture, Func<bool> isOutOfTime)
    {
        var found = new List<string>();
        var search = new Search(isOutOfTime);
        if (picture.Width < MinSize || picture.Height < MinSize)
        {
            return new Codes(found, false);
        }

        // One limit for the whole picture is right for a drawn code, and one for each place for a photo with a shadow. Each of
        // them for dark on light and light on dark, because a picture can have several codes, and one of them can be a decoy.
        foreach (var dark in new Func<bool[]>[] { picture.DarkerThanMiddle, picture.DarkerThanAround })
        {
            var pixels = new Pixels(picture.Width, picture.Height, dark());
            ReadCodes(pixels, found, search);
            pixels.Invert();
            ReadCodes(pixels, found, search);
        }

        return new Codes(found, search.IsUnclear || search.IsOver);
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

    private static void ReadCodes(Pixels pixels, List<string> found, Search search)
    {
        var corners = FindCorners(pixels, search);
        var used = new bool[corners.Count];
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

                    if (search.IsOver || found.Count >= MaxCodes)
                    {
                        return;
                    }

                    search.Attempts++;
                    if (Decode(pixels, corners[a], corners[b], corners[c]) is { } text)
                    {
                        search.Found.Add((corners[a], new Spot(corners[b].X, corners[b].Y), new Spot(corners[c].X, corners[c].Y)));
                        for (var i = 0; i < corners.Count; i++)
                        {
                            used[i] |= search.IsInCode(corners[i]);
                        }

                        if (text.Length > 0 && !found.Contains(text, StringComparer.Ordinal))
                        {
                            found.Add(text);
                        }
                    }
                }
            }
        }

        // Two corners of a size are left over: a code that is damaged, or that continues in the next picture
        var clear = corners.Where((corner, i) => !used[i] && !search.IsInCode(corner) && corner.Count * Step(pixels) >= corner.Height * 0.35).ToList();
        search.IsUnclear |= clear.Exists(a => clear.Exists(b => a != b && a.IsAsLargeAs(b) &&
            Math.Sqrt(Math.Pow((a.X - b.X) / a.Width, 2) + Math.Pow((a.Y - b.Y) / a.Height, 2)) is > 1.8 and < 25));
    }

    private static int Step(Pixels pixels) => Math.Max(1, pixels.Height / 1200);

    /// <summary>Three of the corners of a code have a dark square of three modules in a light and a dark frame of one module each.</summary>
    private static List<Corner> FindCorners(Pixels pixels, Search search)
    {
        var corners = new List<Corner>();
        var ends = new List<int>();
        for (var y = 0; y < pixels.Height && !search.IsOver; y += Step(pixels))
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
                const int maxStretch = 4;
                var limit = (int)(maxStretch * (runs[0] + runs[1] + runs[2] + runs[3] + runs[4]));
                if (Cross(pixels, x, y, 0, 1, limit) is { } vertical && Cross(pixels, x, vertical.Middle, 1, 0, limit) is { } horizontal &&
                    vertical.Length < maxStretch * horizontal.Length && horizontal.Length < maxStretch * vertical.Length)
                {
                    Add(new Corner(horizontal.Middle, vertical.Middle, horizontal.Length, vertical.Length, 1));
                }
            }
        }

        // The frame of a real corner is crossed by many rows
        var best = corners.OrderByDescending(c => c.Count / c.Height).ToList();
        search.IsUnclear |= best.Count > MaxCorners && best[MaxCorners].Count * Step(pixels) >= best[MaxCorners].Height * 0.35;
        return best.GetRange(0, Math.Min(best.Count, MaxCorners));

        void Add(Corner next)
        {
            for (var i = 0; i < corners.Count; i++)
            {
                var known = corners[i];
                if (Math.Abs(known.X - next.X) < known.Width / 4 && Math.Abs(known.Y - next.Y) < known.Height / 4 && Math.Abs(known.Width - next.Width) < known.Width / 2 && Math.Abs(known.Height - next.Height) < known.Height / 2)
                {
                    var count = known.Count + 1;
                    corners[i] = new Corner(((known.X * known.Count) + next.X) / count, ((known.Y * known.Count) + next.Y) / count, ((known.Width * known.Count) + next.Width) / count, ((known.Height * known.Count) + next.Height) / count, count);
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
    /// <param name="limit">No corner goes on for longer than this.</param>
    private static (double Middle, double Length)? Cross(Pixels pixels, double startX, double startY, int dx, int dy, int limit)
    {
        var (x, y) = ((int)startX, (int)startY);
        if (!pixels[x, y])
        {
            return null;
        }

        // How far each of the three parts goes on both sides. The one in the middle is counted twice.
        Span<double> runs = stackalloc double[5];
        Span<int> parts = stackalloc int[3];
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
        if (!a.IsAsLargeAs(b) || !a.IsAsLargeAs(c) || !b.IsAsLargeAs(c))
        {
            return false;
        }

        // Measured in corners, so that it does not matter when the picture is stretched
        var (width, height) = ((a.Width + b.Width + c.Width) / 3, (a.Height + b.Height + c.Height) / 3);
        var (first, second) = (new Spot((b.X - a.X) / width, (b.Y - a.Y) / height), new Spot((c.X - a.X) / width, (c.Y - a.Y) / height));
        var (longer, shorter) = (Math.Max(first.Length, second.Length), Math.Min(first.Length, second.Length));
        return shorter > 1.4 && longer < 40 && longer < 1.5 * shorter && Math.Abs((first.X * second.X) + (first.Y * second.Y)) < 0.35 * first.Length * second.Length;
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
        var (width, height) = ((a.Width + b.Width + c.Width) / 3, (a.Height + b.Height + c.Height) / 3);
        double ModulesOf(Spot side)
        {
            var (x, y) = (side.X / width, side.Y / height);
            return 7 * ((x * x) + (y * y)) / Math.Max(Math.Abs(x), Math.Abs(y));
        }

        var estimate = (int)Math.Round((ModulesOf(right - corner) + ModulesOf(down - corner)) / 2) + 7;
        var sizes = new List<int> { CountModules(pixels, corner, right, down, estimate), CountModules(pixels, corner, down, right, estimate) };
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
    private static int CountModules(Pixels pixels, Spot from, Spot to, Spot other, int estimate)
    {
        var (along, across) = (to - from, other - from);
        var start = from + (across * (3.0 / Math.Max(1, estimate - 7)));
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
        Spot Plain(double column, double row) => corner + (x * (column - 3.5)) + (y * (row - 3.5));
        yield return Plain;

        // All but the smallest codes have a mark near the fourth corner, 6.5 modules away from both sides. It is only worth a
        // search when the corners themselves are where they should be.
        if (size == MinSize || !QrModules.LooksRight((row, column) => pixels.At(Plain(column + 0.5, row + 0.5)), size, cornersOnly: true))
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
