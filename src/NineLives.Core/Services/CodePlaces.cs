namespace NineLives.Core.Services;

/// <summary>
/// Where among many small shapes a code can be. A single one far away from the others must not keep them from being drawn, and
/// neither must a page full of them.
/// </summary>
internal static class CodePlaces
{
    public readonly record struct Box(double Left, double Top, double Right, double Bottom);

    // In modules. A code has at most 177 of them on a side, so with this overlap it is in one piece somewhere.
    private const int Size = 740;
    private const int Step = 540;

    // Two parts of a code are never this far from each other
    private const int Gap = 10;
    private const int MaxPlaces = 20;

    /// <returns>Those with the most shapes come first, and there is a note when there are too many.</returns>
    public static List<Box> Find(IReadOnlyList<Box> shapes, double module, int minShapes, AnalysisBudget budget)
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

        budget.PictureProblems |= places.Count > MaxPlaces ? PictureProblem.Size : PictureProblem.None;
        return [.. places.OrderByDescending(p => p.Count).Take(MaxPlaces).Select(p => p.Place)];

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
