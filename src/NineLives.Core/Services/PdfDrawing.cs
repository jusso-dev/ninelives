using System.Globalization;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Follows the commands of a page in a PDF file, as far as they fill shapes and draw lines, because a QR code can be drawn
/// with both.
/// </summary>
internal static partial class PdfDrawing
{
    /// <summary>Fewer cannot show a code.</summary>
    public const int MinShapes = 60;

    private const int MaxPoints = 400_000;
    private const int MaxSide = 3000;
    private const int MaxWork = 100_000_000;

    private readonly record struct Point(double X, double Y);

    /// <param name="Outlines">Several can belong together: one in another one is a hole.</param>
    private sealed record Shape(List<List<Point>> Outlines, byte Gray, bool IsEvenOdd);

    /// <param name="isUnclear">There was more to draw than is drawn.</param>
    public static Picture? Draw(string commands, out bool isUnclear)
    {
        var shapes = Read(commands, out isUnclear);
        var edges = new List<double>();
        var (left, top, right, bottom) = (double.MaxValue, double.MaxValue, double.MinValue, double.MinValue);
        foreach (var outline in shapes.Where(s => s.Gray < 128).SelectMany(s => s.Outlines))
        {
            for (var i = 0; i < outline.Count; i++)
            {
                var (a, b) = (outline[i], outline[(i + 1) % outline.Count]);
                (left, top, right, bottom) = (Math.Min(left, a.X), Math.Min(top, a.Y), Math.Max(right, a.X), Math.Max(bottom, a.Y));
                edges.Add(Math.Round(Math.Max(Math.Abs(a.X - b.X), Math.Abs(a.Y - b.Y)), 2));
            }
        }

        // Most edges are as long as a module
        const int minEdges = 4 * MinShapes;
        const int pixels = 4;
        const int margin = 16;
        var module = edges.Count < minEdges ? 0 : edges.Where(e => e > 0).GroupBy(e => e).Select(g => (Length: g.Key, Count: g.Count())).DefaultIfEmpty().MaxBy(g => g.Count).Length;
        if (module <= 0)
        {
            return null;
        }

        var scale = Math.Min(pixels / module, (MaxSide - (2 * margin)) / Math.Max(right - left, bottom - top));
        if (!double.IsFinite(scale) || Picture.Blank((long)((right - left) * scale) + (2 * margin), (long)((bottom - top) * scale) + (2 * margin), _ => true) is not { } picture)
        {
            return null;
        }

        long work = 0;
        foreach (var shape in shapes)
        {
            work += Fill(picture, shape, p => new Point(((p.X - left) * scale) + margin, ((p.Y - top) * scale) + margin), MaxWork - work);
            if (work > MaxWork)
            {
                isUnclear = true;
                break;
            }
        }

        return picture;
    }

    /// <summary>Fills the pixels whose middle is in the shape, row by row between its edges.</summary>
    /// <returns>What it has cost. More than allowed when the shape is not finished.</returns>
    private static long Fill(Picture picture, Shape shape, Func<Point, Point> place, long allowed)
    {
        // Each takes some memory
        const int costOfCrossing = 32;
        long work = 0;
        var crossings = new Dictionary<int, List<(double X, int Direction)>>();
        foreach (var outline in shape.Outlines)
        {
            for (var i = 0; i < outline.Count; i++)
            {
                var (a, b) = (place(outline[i]), place(outline[(i + 1) % outline.Count]));
                var (upper, lower) = a.Y <= b.Y ? (a, b) : (b, a);
                var last = Math.Min(picture.Height - 1, (int)Math.Ceiling(lower.Y - 0.5) - 1);
                for (var y = Math.Max(0, (int)Math.Ceiling(upper.Y - 0.5)); y <= last; y++)
                {
                    if (!crossings.TryGetValue(y, out var row))
                    {
                        crossings[y] = row = [];
                    }

                    row.Add((upper.X + ((y + 0.5 - upper.Y) * (lower.X - upper.X) / (lower.Y - upper.Y)), a.Y <= b.Y ? 1 : -1));
                    work += costOfCrossing;
                }

                if (work > allowed)
                {
                    return work;
                }
            }
        }

        foreach (var (y, row) in crossings.TakeWhile(_ => work <= allowed))
        {
            row.Sort((a, b) => a.X.CompareTo(b.X));
            var inside = 0;
            for (var i = 0; i + 1 < row.Count; i++)
            {
                inside = shape.IsEvenOdd ? inside ^ 1 : inside + row[i].Direction;
                var (start, end) = (Math.Max(0, (int)Math.Ceiling(row[i].X - 0.5)), Math.Min(picture.Width, (int)Math.Ceiling(row[i + 1].X - 0.5)));
                if (inside != 0 && end > start)
                {
                    Array.Fill(picture.Gray, shape.Gray, (y * picture.Width) + start, end - start);
                    work += (end - start) / 8;
                }
            }
        }

        return work;
    }

    private static List<Shape> Read(string commands, out bool isUnclear)
    {
        isUnclear = false;
        var (shapes, numbers, path, points) = (new List<Shape>(), new List<double>(), new List<List<Point>>(), 0);
        var state = (A: 1.0, B: 0.0, C: 0.0, D: 1.0, E: 0.0, F: 0.0, Fill: (byte)0, Line: (byte)0, LineWidth: 1.0);
        var saved = new Stack<(double, double, double, double, double, double, byte, byte, double)>();
        foreach (var token in Word().EnumerateMatches(commands))
        {
            var word = commands.AsSpan(token.Index, token.Length);
            if (char.IsAsciiDigit(word[0]) || word[0] is '-' or '+' or '.')
            {
                numbers.Add(double.TryParse(word, NumberStyles.Float, CultureInfo.InvariantCulture, out var number) ? number : 0);
                continue;
            }

            if (points > MaxPoints)
            {
                isUnclear = true;
                return shapes;
            }

            double Last(int fromEnd) => numbers.Count >= fromEnd ? numbers[^fromEnd] : 0;
            Point End() => Place(Last(2), Last(1));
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
                        (e * state.A) + (f * state.C) + state.E, (e * state.B) + (f * state.D) + state.F, state.Fill, state.Line, state.LineWidth);
                    break;
                case "g" or "rg" or "k" or "sc" or "scn":
                    state.Fill = Color(numbers, state.Fill);
                    break;
                case "G" or "RG" or "K" or "SC" or "SCN":
                    state.Line = Color(numbers, state.Line);
                    break;
                case "w":
                    state.LineWidth = Last(1);
                    break;
                case "re":
                    var (x, y, width, height) = (Last(4), Last(3), Last(2), Last(1));
                    path.Add([Place(x, y), Place(x + width, y), Place(x + width, y + height), Place(x, y + height)]);
                    points += 4;
                    break;
                case "m":
                    path.Add([End()]);
                    points++;
                    break;
                case "l" or "c" or "v" or "y" when path.Count > 0:
                    // A curve is as good as a line for something as small as a module
                    path[^1].Add(End());
                    points++;
                    break;
                case "f" or "F" or "f*":
                    Paint(isFilled: true, isDrawn: false, isEvenOdd: word is "f*");
                    break;
                case "B" or "B*" or "b" or "b*":
                    Paint(isFilled: true, isDrawn: true, isEvenOdd: word.EndsWith("*"));
                    break;
                case "S" or "s":
                    Paint(isFilled: false, isDrawn: true, isEvenOdd: false);
                    break;
                case "n":
                    path = [];
                    break;
            }

            numbers.Clear();
        }

        return shapes;

        Point Place(double x, double y) => new((x * state.A) + (y * state.C) + state.E, (x * state.B) + (y * state.D) + state.F);

        void Paint(bool isFilled, bool isDrawn, bool isEvenOdd)
        {
            if (isFilled && path.Exists(o => o.Count > 2))
            {
                shapes.Add(new Shape([.. path.Where(o => o.Count > 2)], state.Fill, isEvenOdd));
            }

            // A thick line is a rectangle. Those along the edge of a filled shape are thin and add nothing.
            if (isDrawn && !isFilled)
            {
                var half = Math.Max(0.01, state.LineWidth * Math.Sqrt(Math.Abs((state.A * state.D) - (state.B * state.C)))) / 2;
                foreach (var outline in path)
                {
                    for (var i = 0; i + 1 < outline.Count; i++)
                    {
                        var (from, to) = (outline[i], outline[i + 1]);
                        var length = Math.Sqrt(Math.Pow(to.X - from.X, 2) + Math.Pow(to.Y - from.Y, 2));
                        if (length > 0)
                        {
                            var (acrossX, acrossY) = (-(to.Y - from.Y) / length * half, (to.X - from.X) / length * half);
                            shapes.Add(new Shape([[new(from.X + acrossX, from.Y + acrossY), new(to.X + acrossX, to.Y + acrossY), new(to.X - acrossX, to.Y - acrossY), new(from.X - acrossX, from.Y - acrossY)]], state.Line, false));
                            points += 4;
                        }
                    }
                }
            }

            path = [];
        }
    }

    /// <summary>One number for gray, three for light and four for ink. Anything else is the name of a pattern.</summary>
    private static byte Color(List<double> numbers, byte otherwise)
    {
        static int Part(double value) => (int)Math.Clamp(value * 255, 0, 255);
        return numbers.Count switch
        {
            1 => (byte)Part(numbers[0]),
            3 => Picture.Lightness(Part(numbers[0]), Part(numbers[1]), Part(numbers[2])),
            4 => (byte)Part((1 - numbers[3]) * (1 - ((numbers[0] + numbers[1] + numbers[2]) / 3))),
            _ => otherwise
        };
    }

    [GeneratedRegex(@"[-+]?(?:\d{1,10}(?:\.\d{0,10})?|\.\d{1,10})|[A-Za-z]{1,10}\*?", RegexOptions.CultureInvariant)]
    private static partial Regex Word();
}
