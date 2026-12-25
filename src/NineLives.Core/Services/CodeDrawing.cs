namespace NineLives.Core.Services;

/// <summary>
/// QR codes that are no pictures. Attackers put them together from letters or the cells of a table, because a filter that
/// reads pictures does not see them and a phone does.
/// </summary>
internal static class CodeDrawing
{
    // The smallest code has 21 rows, and one line of text can have two of them
    private const int MinLines = 11;
    public const int MinSquares = 100;
    private const int MaxSide = 3000;

    // The largest code has 177 modules in a row, and one of them can take two letters
    private const int MaxLetters = 400;
    private const int MinLetters = 10;

    // Which quarters of the letter are filled: upper left 1, upper right 2, lower left 4, lower right 8
    private const string Blocks = "\u2580\u2584\u2588\u258C\u2590\u2596\u2597\u2598\u2599\u259A\u259B\u259C\u259D\u259E\u259F\u2593\u25A0\u2B1B\u2589\u258A\u258B";
    private static readonly byte[] Quarters = [3, 12, 15, 5, 10, 4, 8, 1, 13, 9, 7, 11, 2, 6, 14, 15, 15, 15, 15, 15, 15];

    /// <summary>Lines of block letters, as programs for the command line draw codes.</summary>
    public static IEnumerable<Picture> InText(string text, AnalysisBudget budget)
    {
        const int maxDrawings = 200;
        const int maxLines = 370;
        if (!text.AsSpan().ContainsAny(Blocks))
        {
            yield break;
        }

        var lines = new List<string>();
        var drawings = 0;
        foreach (var quoted in text.Split('\n').Append(string.Empty))
        {
            // Whoever sends the drawing on puts a mark in front of each line
            var marks = 0;
            while (marks < quoted.Length && quoted[marks] is '>' or '|')
            {
                marks += marks + 1 < quoted.Length && quoted[marks + 1] == ' ' ? 2 : 1;
            }

            var line = quoted[Math.Min(marks, quoted.Length)..].TrimEnd();
            var isDrawn = line.AsSpan().TrimStart().Length <= MaxLetters && line.AsSpan().ContainsAny(Blocks) && line.All(ch => Blocks.Contains(ch) || char.IsWhiteSpace(ch) || ch is '\u2B1C' or '\u25A1');
            if (isDrawn && lines.Count < maxLines)
            {
                lines.Add(line);
                continue;
            }

            // Nothing is in the rows above and below a code, and in some of its own
            if (lines.Count > 0 && string.IsNullOrWhiteSpace(line) && lines.Count < MinLines)
            {
                continue;
            }

            if (lines.Count >= MinLines && lines.Exists(l => l.Length >= MinLetters))
            {
                if (++drawings > maxDrawings || isDrawn)
                {
                    budget.PictureProblems |= PictureProblem.Size;
                }

                if (drawings <= maxDrawings && Draw(lines, budget) is { } picture)
                {
                    yield return picture;
                }
            }

            lines.Clear();
            if (isDrawn)
            {
                lines.Add(line);
            }
        }
    }

    private static Picture? Draw(List<string> lines, AnalysisBudget budget)
    {
        // A letter is about twice as high as it is wide
        const int width = 4;
        const int height = 8;
        const int margin = 4 * height;

        // What is in front of all lines moves the drawing to the right and is no part of it
        var indent = lines.Min(line => line.Length - line.AsSpan().TrimStart().Length);
        lines = [.. lines.Select(line => line[indent..])];

        // Squares are as wide as they are high, so two ordinary letters or one of these make a module
        var isWide = lines.Exists(line => line.Contains('\u2B1B'));
        var letter = isWide ? 2 * width : width;
        var longest = lines.Max(line => line.Length) * letter;
        if (longest > 2 * MaxSide || Picture.Blank(longest + (2 * margin), (lines.Count * height) + (2 * margin), budget.TakeDrawing) is not { } picture)
        {
            return null;
        }

        for (var row = 0; row < lines.Count; row++)
        {
            for (var column = 0; column < lines[row].Length; column++)
            {
                var quarters = Blocks.IndexOf(lines[row][column]) is var index and >= 0 ? Quarters[index] : 0;
                for (var quarter = 0; quarter < 4; quarter++)
                {
                    if ((quarters & (1 << quarter)) != 0)
                    {
                        Fill(picture, margin + (column * letter) + (quarter % 2 * letter / 2), margin + (row * height) + (quarter / 2 * height / 2), letter / 2, height / 2, 0);
                    }
                }
            }
        }

        return picture;
    }

    private static long Fill(Picture picture, int left, int top, int width, int height, byte gray)
    {
        var (right, bottom) = (Math.Min(picture.Width, left + width), Math.Min(picture.Height, top + height));
        (left, top) = (Math.Max(0, left), Math.Max(0, top));
        for (var y = top; y < bottom && right > left; y++)
        {
            Array.Fill(picture.Gray, gray, (y * picture.Width) + left, right - left);
        }

        return right > left ? (long)(right - left) * Math.Max(0, bottom - top) : 0;
    }

    /// <summary>Rectangles of one size, or a whole number of them side by side, which are drawn in the order of the list.</summary>
    public static IEnumerable<Picture> OfRectangles(IReadOnlyList<(double X, double Y, double Width, double Height, byte Gray)> all, AnalysisBudget budget)
    {
        const long maxWork = 200_000_000;
        const int pixels = 4;
        const int margin = 4 * pixels;
        var dark = all.Where(r => r.Gray < 128 && r.Width > 0 && r.Height > 0).ToList();
        if (dark.Count < MinSquares)
        {
            yield break;
        }

        // Most of them are as high as a module, whether they are one or many wide
        var places = CodePlaces.CommonSizes(dark.Select(r => Math.Min(r.Width, r.Height)), MinSquares / 2).SelectMany(module =>
        {
            var squares = dark.Where(r => Math.Min(r.Width, r.Height) < 8 * module && Math.Max(r.Width, r.Height) < 180 * module).Select(r => new CodePlaces.Box(r.X, r.Y, r.X + r.Width, r.Y + r.Height)).ToList();
            return squares.Count < MinSquares ? [] : CodePlaces.Find(squares, module, MinSquares).Select(place => (Module: module, Place: place));
        }).ToList();
        budget.PictureProblems |= places.Count > 2 * CodePlaces.MaxPlaces ? PictureProblem.Size : PictureProblem.None;
        foreach (var (module, place) in places.Take(2 * CodePlaces.MaxPlaces))
        {
            var scale = pixels / module;
            if (Picture.Blank((long)((place.Right - place.Left) * scale) + (2 * margin), (long)((place.Bottom - place.Top) * scale) + (2 * margin), budget.TakeDrawing) is not { } picture)
            {
                yield break;
            }

            // A code needs a few of them at each place. More than that only cost time.
            var work = 0L;
            foreach (var (x, y, w, h, gray) in all)
            {
                if (work > maxWork)
                {
                    budget.PictureProblems |= PictureProblem.Size;
                    break;
                }

                var (startX, startY) = (At(x - place.Left), At(y - place.Top));
                work += 1 + Fill(picture, startX, startY, At(x + w - place.Left) - startX, At(y + h - place.Top) - startY, gray);
            }

            yield return picture with { Part = (all, place) };

            int At(double distance) => (int)Math.Round(Math.Clamp(distance * scale, -margin, MaxSide * 2.0)) + margin;
        }
    }
}
