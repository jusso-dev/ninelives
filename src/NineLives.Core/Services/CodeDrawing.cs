using System.Globalization;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// QR codes that are no pictures. Attackers put them together from letters, the cells of a table or the lines of a PDF
/// file, because a filter that reads pictures does not see them and a phone does.
/// </summary>
internal static partial class CodeDrawing
{
    // The smallest code has 21 rows, and one line of text can have two of them
    private const int MinLines = 11;
    private const int MinSquares = 100;
    private const int MaxSide = 3000;

    // Which quarters of the letter are filled: upper left 1, upper right 2, lower left 4, lower right 8
    private const string Blocks = "\u2580\u2584\u2588\u258C\u2590\u2596\u2597\u2598\u2599\u259A\u259B\u259C\u259D\u259E\u259F\u2593\u25A0\u2B1B";
    private static readonly byte[] Quarters = [3, 12, 15, 5, 10, 4, 8, 1, 13, 9, 7, 11, 2, 6, 14, 15, 15, 15];

    /// <summary>Lines of block letters, as programs for the command line draw codes.</summary>
    public static IEnumerable<Picture> InText(string text)
    {
        const int maxDrawings = 10;
        if (!text.AsSpan().ContainsAny(Blocks))
        {
            yield break;
        }

        var lines = new List<string>();
        var drawings = 0;
        foreach (var line in text.Split('\n').Append(string.Empty))
        {
            var isDrawn = line.AsSpan().ContainsAny(Blocks) && line.All(ch => Blocks.Contains(ch) || char.IsWhiteSpace(ch) || ch is '\u2B1C' or '\u25A1');
            if (isDrawn)
            {
                lines.Add(line);
                continue;
            }

            // Nothing is in the rows above and below a code, and in some of its own
            if (lines.Count > 0 && string.IsNullOrWhiteSpace(line) && lines.Count < MinLines)
            {
                continue;
            }

            if (lines.Count >= MinLines && drawings++ < maxDrawings && Draw(lines) is { } picture)
            {
                yield return picture;
            }

            lines.Clear();
        }
    }

    private static Picture? Draw(List<string> lines)
    {
        // A letter is about twice as high as it is wide
        const int width = 4;
        const int height = 8;
        const int margin = 4 * height;

        // Squares are as wide as they are high, so two ordinary letters or one of these make a module
        var isWide = lines.Exists(line => line.Contains('\u2B1B'));
        var letter = isWide ? 2 * width : width;
        var longest = lines.Max(line => line.Length) * letter;
        if (longest > MaxSide || lines.Count * height > MaxSide || Picture.Blank(longest + (2 * margin), (lines.Count * height) + (2 * margin), _ => true) is not { } picture)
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

    private static void Fill(Picture picture, int left, int top, int width, int height, byte gray)
    {
        var (right, bottom) = (Math.Min(picture.Width, left + width), Math.Min(picture.Height, top + height));
        (left, top) = (Math.Max(0, left), Math.Max(0, top));
        for (var y = top; y < bottom && right > left; y++)
        {
            Array.Fill(picture.Gray, gray, (y * picture.Width) + left, right - left);
        }
    }

    /// <summary>Rectangles of one size, or a whole number of them side by side, which are drawn in the order of the list.</summary>
    public static Picture? OfRectangles(IReadOnlyList<(double X, double Y, double Width, double Height, byte Gray)> all)
    {
        const int pixels = 4;
        const int margin = 4;
        var dark = all.Where(r => r.Gray < 128 && r.Width > 0 && r.Height > 0).ToList();
        if (dark.Count < MinSquares)
        {
            return null;
        }

        // Most of them are as high as a module, whether they are one or many wide
        var module = dark.GroupBy(r => Math.Round(Math.Min(r.Width, r.Height), 2)).MaxBy(g => g.Count())!.Key;
        var squares = dark.Where(r => module > 0 && Math.Min(r.Width, r.Height) < 8 * module && Math.Max(r.Width, r.Height) < 180 * module).ToList();
        if (squares.Count < MinSquares)
        {
            return null;
        }

        var (left, top) = (squares.Min(r => r.X), squares.Min(r => r.Y));
        var scale = pixels / module;
        var (width, height) = ((squares.Max(r => r.X + r.Width) - left) * scale, (squares.Max(r => r.Y + r.Height) - top) * scale);
        if (width > MaxSide || height > MaxSide || Picture.Blank((long)width + (2 * margin * pixels), (long)height + (2 * margin * pixels), _ => true) is not { } picture)
        {
            return null;
        }

        foreach (var (x, y, w, h, gray) in all)
        {
            var (startX, startY) = ((int)Math.Round((x - left) * scale) + (margin * pixels), (int)Math.Round((y - top) * scale) + (margin * pixels));
            Fill(picture, startX, startY, (int)Math.Round((x + w - left) * scale) + (margin * pixels) - startX, (int)Math.Round((y + h - top) * scale) + (margin * pixels) - startY, gray);
        }

        return picture;
    }

    /// <summary>Follows the commands of a page in a PDF file, as far as they fill rectangles.</summary>
    public static Picture? InPdfPage(string commands)
    {
        const int maxRectangles = 100_000;
        var (numbers, rectangles) = (new List<double>(), new List<(double X, double Y, double Width, double Height, byte Gray)>());
        var (pending, path) = (new List<(double X, double Y, double Width, double Height)>(), new List<(double X, double Y)>());
        var state = (A: 1.0, B: 0.0, C: 0.0, D: 1.0, E: 0.0, F: 0.0, Gray: (byte)0);
        var saved = new Stack<(double, double, double, double, double, double, byte)>();
        foreach (var token in PdfWord().EnumerateMatches(commands))
        {
            var word = commands.AsSpan(token.Index, token.Length);
            if (char.IsAsciiDigit(word[0]) || word[0] is '-' or '+' or '.')
            {
                numbers.Add(double.TryParse(word, NumberStyles.Float, CultureInfo.InvariantCulture, out var number) ? number : 0);
                continue;
            }

            double Last(int fromEnd) => numbers.Count >= fromEnd ? numbers[^fromEnd] : 0;
            switch (word)
            {
                case "q" when saved.Count < 100:
                    saved.Push(state);
                    break;
                case "Q" when saved.Count > 0:
                    state = saved.Pop();
                    break;
                case "cm":
                    var (a, b, c, d, e, f) = (Last(6), Last(5), Last(4), Last(3), Last(2), Last(1));
                    state = ((a * state.A) + (b * state.C), (a * state.B) + (b * state.D), (c * state.A) + (d * state.C), (c * state.B) + (d * state.D),
                        (e * state.A) + (f * state.C) + state.E, (e * state.B) + (f * state.D) + state.F, state.Gray);
                    break;
                case "g":
                    state.Gray = (byte)Math.Clamp(Last(1) * 255, 0, 255);
                    break;
                case "rg" or "sc" or "scn" when numbers.Count is 1 or 3:
                    state.Gray = numbers.Count == 1 ? (byte)Math.Clamp(Last(1) * 255, 0, 255) : Picture.Lightness((int)Math.Clamp(Last(3) * 255, 0, 255), (int)Math.Clamp(Last(2) * 255, 0, 255), (int)Math.Clamp(Last(1) * 255, 0, 255));
                    break;
                case "k" or "sc" or "scn" when numbers.Count == 4:
                    state.Gray = (byte)Math.Clamp(255 * (1 - Math.Max(Last(1), (Last(2) + Last(3) + Last(4)) / 3)), 0, 255);
                    break;
                case "re":
                    var (first, second) = (Place(Last(4), Last(3)), Place(Last(4) + Last(2), Last(3) + Last(1)));
                    pending.Add(Between(first, second));
                    break;
                case "m":
                    AddPath();
                    path.Add(Place(Last(2), Last(1)));
                    break;
                case "l":
                    path.Add(Place(Last(2), Last(1)));
                    break;
                case "f" or "F" or "f*" or "B" or "B*" or "b" or "b*":
                    AddPath();
                    if (rectangles.Count + pending.Count > maxRectangles)
                    {
                        return OfRectangles(rectangles);
                    }

                    rectangles.AddRange(pending.Select(r => (r.X, r.Y, r.Width, r.Height, state.Gray)));
                    pending.Clear();
                    break;
                case "n" or "S" or "s":
                    path.Clear();
                    pending.Clear();
                    break;
            }

            numbers.Clear();
        }

        return OfRectangles(rectangles);

        (double X, double Y) Place(double x, double y) => ((x * state.A) + (y * state.C) + state.E, (x * state.B) + (y * state.D) + state.F);

        static (double X, double Y, double Width, double Height) Between((double X, double Y) a, (double X, double Y) b) => (Math.Min(a.X, b.X), Math.Min(a.Y, b.Y), Math.Abs(a.X - b.X), Math.Abs(a.Y - b.Y));

        // Four corners make a rectangle as well
        void AddPath()
        {
            if (path.Count is 4 or 5)
            {
                var (low, high) = ((X: path.Min(p => p.X), Y: path.Min(p => p.Y)), (X: path.Max(p => p.X), Y: path.Max(p => p.Y)));
                const double tolerance = 0.01;
                if (path.TrueForAll(p => (Math.Abs(p.X - low.X) < tolerance || Math.Abs(p.X - high.X) < tolerance) && (Math.Abs(p.Y - low.Y) < tolerance || Math.Abs(p.Y - high.Y) < tolerance)))
                {
                    pending.Add(Between(low, high));
                }
            }

            path.Clear();
        }
    }

    [GeneratedRegex(@"[-+]?(?:\d{1,10}(?:\.\d{0,10})?|\.\d{1,10})|[A-Za-z]{1,10}\*?", RegexOptions.CultureInvariant)]
    private static partial Regex PdfWord();
}
