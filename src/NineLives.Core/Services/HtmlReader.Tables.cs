using System.Globalization;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

internal static partial class HtmlReader
{
    /// <summary>Tables whose cells are light and dark, as pictures. A QR code can be put together from them.</summary>
    public static IEnumerable<Picture> ReadDrawnTables(string html, AnalysisBudget budget)
    {
        // Emails nest their tables, and few of these are large
        const int maxNested = 200;
        const int maxCells = 1_000_000;
        var tables = new List<List<(double X, double Y, double Width, double Height, byte Gray)>>();
        var open = new Stack<(List<(double X, double Y, double Width, double Height, byte Gray)> Cells, double X, double Y, double RowHeight, string Color, string RowColor)>();
        var count = 0;
        for (var position = 0; (position = html.IndexOf('<', position)) >= 0;)
        {
            if (count >= maxCells || open.Count > maxNested || budget.IsOutOfTime)
            {
                budget.PictureProblems |= PictureProblem.Size;
                break;
            }

            // Everything else is passed over quickly
            if (position + 2 >= html.Length || (html[position + 1] | 0x20) is not 't' && (html[position + 1] != '/' || (html[position + 2] | 0x20) is not 't'))
            {
                position++;
                continue;
            }

            var tag = Tag.Read(html, position + 1, out position);
            switch (tag.Name)
            {
                case "table":
                    open.Push((new List<(double, double, double, double, byte)>(), 0, 0, 0, ColorOf(tag), string.Empty));
                    break;
                case "/table" when open.TryPop(out var closed):
                    if (closed.Cells.Count >= CodeDrawing.MinSquares)
                    {
                        tables.Add(closed.Cells);
                    }

                    break;
                case "tr" when open.TryPop(out var row):
                    open.Push((row.Cells, 0, row.Y + row.RowHeight, SizeOf(tag, "height") ?? 0, row.Color, ColorOf(tag)));
                    break;
                case "td" or "th" when open.TryPop(out var current):
                    count++;
                    var width = double.TryParse(tag["colspan"], NumberStyles.None, CultureInfo.InvariantCulture, out var span) && span is > 0 and < 1000 ? span * (SizeOf(tag, "width") is { } all ? all / span : 1) : SizeOf(tag, "width") ?? 1;
                    var height = SizeOf(tag, "height") ?? (current.RowHeight > 0 ? current.RowHeight : 1);
                    var color = ColorOf(tag) is { Length: > 0 } own ? own : current.RowColor.Length > 0 ? current.RowColor : current.Color;
                    current.Cells.Add((current.X, current.Y, width, height, LightnessOf(color)));
                    open.Push((current.Cells, current.X + width, current.Y, Math.Max(current.RowHeight, height), current.Color, current.RowColor));
                    break;
            }
        }

        foreach (var cells in tables.Concat(open.Select(t => t.Cells)))
        {
            // Without a size of its own, a cell is as high as the others are wide
            foreach (var picture in CodeDrawing.OfRectangles(cells, budget))
            {
                yield return picture;
            }

            if (cells.Count > 0 && cells.TrueForAll(c => c.Height == cells[0].Height) && cells.Where(c => c.Width > 0).Select(c => c.Width).DefaultIfEmpty(1).Min() is var unit && unit != cells[0].Height)
            {
                foreach (var square in CodeDrawing.OfRectangles([.. cells.Select(c => (c.X, c.Y / cells[0].Height * unit, c.Width, unit, c.Gray))], budget))
                {
                    yield return square;
                }
            }
        }
    }

    /// <summary>The style counts more than the attribute, and the last color of a style more than those before it.</summary>
    private static string ColorOf(Tag tag) => BackgroundColor().Matches(tag["style"] ?? string.Empty).LastOrDefault()?.Groups[1].Value ?? tag["bgcolor"] ?? string.Empty;

    private static double? SizeOf(Tag tag, string side) =>
        double.TryParse(tag[side]?.Trim().TrimEnd('p', 'x', 'P', 'X'), NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var value) && value is > 0 and < 10_000 ? value
        : (side == "width" ? WidthInStyle() : HeightInStyle()).Match(tag["style"] ?? string.Empty) is { Success: true } style && double.TryParse(style.Groups[1].Value, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out value) && value is > 0 and < 10_000 ? value
        : null;

    [GeneratedRegex(@"(?:^|[;\s])width\s{0,5}:\s{0,5}([0-9.]{1,8})px", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WidthInStyle();

    [GeneratedRegex(@"(?:^|[;\s])height\s{0,5}:\s{0,5}([0-9.]{1,8})px", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HeightInStyle();

    private static byte LightnessOf(string color)
    {
        const int longest = 100;
        if (color.Length > longest)
        {
            return 255;
        }

        color = color.Trim().TrimStart('#').ToLowerInvariant();
        if (DarkColors.Contains(color))
        {
            return 0;
        }

        if (ColorNumbers().Match(color) is { Success: true } numbers)
        {
            return Picture.Lightness(Channel(1), Channel(2), Channel(3));
            int Channel(int number) => Math.Min(255, int.Parse(numbers.Groups[number].Value, NumberStyles.None, CultureInfo.InvariantCulture));
        }

        color = color.Length == 3 ? $"{color[0]}{color[0]}{color[1]}{color[1]}{color[2]}{color[2]}" : color;
        return color.Length == 6 && int.TryParse(color, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var value) ? Picture.Lightness(value >> 16, (value >> 8) & 255, value & 255) : (byte)255;
    }

    [GeneratedRegex(@"\bbackground(?:-color)?\s{0,5}:\s{0,5}(#[0-9a-f]{3,8}|[a-z]{3,20}(?:\([^)]{1,60}\))?)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BackgroundColor();

    [GeneratedRegex(@"^rgba?\(\s{0,5}(\d{1,3})\s{0,5}[, ]\s{0,5}(\d{1,3})\s{0,5}[, ]\s{0,5}(\d{1,3})", RegexOptions.CultureInvariant)]
    private static partial Regex ColorNumbers();
}
