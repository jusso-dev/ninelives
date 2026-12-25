namespace NineLives.Core.Services;

/// <summary>
/// Where among many small shapes a code can be. A single one far away from the others must not keep them from being drawn, and
/// neither must a page full of them.
/// </summary>
internal static class CodePlaces
{
    public readonly record struct Box(double Left, double Top, double Right, double Bottom)
    {
        public bool Overlaps(Box other) => Left < other.Right && other.Left < Right && Top < other.Bottom && other.Top < Bottom;

        public bool IsWithin(Box other, double tolerance) => Left >= other.Left - tolerance && Top >= other.Top - tolerance && Right <= other.Right + tolerance && Bottom <= other.Bottom + tolerance;
    }

    // In modules. A code has at most 177 of them on a side, so with this overlap it is in one piece somewhere.
    private const int Size = 740;
    private const int Step = 540;

    // Two parts of a code are never this far from each other
    private const int Gap = 10;
    /// <summary>So many are drawn.</summary>
    public const int MaxPlaces = 20;

    /// <summary>The sizes that many shapes have, the most frequent one first. A table next to a code can have more lines than the code.</summary>
    public static List<double> CommonSizes(IEnumerable<double> sizes, int least)
    {
        const int maxSizes = 5;
        return [.. sizes.Where(s => s > 0).GroupBy(s => Math.Round(s, 2)).Where(g => g.Count() >= least).OrderByDescending(g => g.Count()).Take(maxSizes).Select(g => g.Key).Where(s => s > 0)];
    }

    /// <summary>True for the length of some modules side by side.</summary>
    public static bool IsInGrid(double length, double module) => length < 180 * module && Math.Abs((length / module) - Math.Round(length / module)) < 0.15 && length > 0.5 * module;

    /// <returns>Those with the most shapes come first.</returns>
    public static List<Box> Find(IReadOnlyList<Box> shapes, double module, int minShapes)
    {
        var places = new List<(Box Place, int Count)>();
        foreach (var column in Split(shapes, module, b => b.Left, b => b.Right).Where(c => c.Count >= minShapes))
        {
            foreach (var group in Split(column, module, b => b.Top, b => b.Bottom).Where(g => g.Count >= minShapes))
            {
                var (left, top, right, bottom) = (group.Min(b => b.Left), group.Min(b => b.Top), group.Max(b => b.Right), group.Max(b => b.Bottom));
                if (right - left <= Size * module && bottom - top <= Size * module)
                {
                    places.Add((new Box(left, top, right, bottom), group.Count));
                    continue;
                }

                var counts = new Dictionary<(long X, long Y), int>();
                foreach (var box in group)
                {
                    foreach (var x in Pieces(((box.Left + box.Right) / 2) - left))
                    {
                        foreach (var y in Pieces(((box.Top + box.Bottom) / 2) - top))
                        {
                            counts[(x, y)] = counts.GetValueOrDefault((x, y)) + 1;
                        }
                    }
                }

                places.AddRange(counts.Where(c => c.Value >= minShapes).Select(c => (Piece(left + (c.Key.X * Step * module), top + (c.Key.Y * Step * module), right, bottom), c.Value)));
            }
        }

        return [.. places.OrderByDescending(p => p.Count).Select(p => p.Place)];

        IEnumerable<long> Pieces(double distance)
        {
            var piece = (long)(distance / (Step * module));
            yield return piece;
            if (piece > 0 && distance - ((piece - 1) * Step * module) < Size * module)
            {
                yield return piece - 1;
            }
        }

        Box Piece(double x, double y, double right, double bottom) => new(x, y, Math.Min(right, x + (Size * module)), Math.Min(bottom, y + (Size * module)));
    }

    private static List<List<Box>> Split(IReadOnlyList<Box> shapes, double module, Func<Box, double> start, Func<Box, double> end)
    {
        var (groups, reached) = (new List<List<Box>>(), double.NegativeInfinity);
        foreach (var shape in shapes.OrderBy(start))
        {
            if (groups.Count == 0 || start(shape) > reached + (Gap * module))
            {
                groups.Add([]);
            }

            groups[^1].Add(shape);
            reached = Math.Max(reached, end(shape));
        }

        return groups;
    }
}
