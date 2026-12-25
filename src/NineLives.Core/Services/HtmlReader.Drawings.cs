using System.Collections.Frozen;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

internal static partial class HtmlReader
{
    // Only those that are darker than the middle. Whoever draws a code needs a clear difference.
    private static readonly FrozenSet<string> DarkColors = FrozenSet.ToFrozenSet(
    [
        "black", "navy", "darkblue", "mediumblue", "blue", "midnightblue", "indigo", "purple", "darkmagenta", "darkviolet", "rebeccapurple", "darkslateblue", "maroon", "darkred", "brown", "firebrick", "crimson", "red",
        "darkgreen", "green", "forestgreen", "darkolivegreen", "seagreen", "teal", "darkcyan", "darkslategray", "darkslategrey", "dimgray", "dimgrey", "slategray", "slategrey", "saddlebrown", "sienna", "mediumvioletred",
        "royalblue", "steelblue", "blueviolet", "darkorchid"
    ], StringComparer.Ordinal);

    private readonly record struct Cell(double X, double Y, double Width, double Height, byte Gray);

    /// <summary>What an element passes on to those in it.</summary>
    private sealed record Look(string Name, string Color, string Background, bool IsItem);

    /// <summary>
    /// Boxes and letters that stand next to each other in light and dark, as pictures. A QR code can be put together from
    /// elements of any kind.
    /// </summary>
    public static IEnumerable<Picture> ReadDrawings(string html, AnalysisBudget budget)
    {
        const int maxItems = 500_000;
        const int maxDepth = 100_000;
        const int maxClassesOfElement = 100;
        var classes = ReadClasses(html, budget);
        var looks = new Stack<Look>();
        looks.Push(new Look(string.Empty, "black", string.Empty, false));
        var openNames = new Dictionary<string, int>(StringComparer.Ordinal);
        var (drawings, rows, row) = (new List<List<List<Cell>>>(), new List<List<Cell>>(), new List<Cell>());
        var (x, items, drawnShadows) = (0.0, 0, new HashSet<object>(ReferenceEqualityComparer.Instance));
        for (var position = 0; position < html.Length;)
        {
            if (items >= maxItems || looks.Count >= maxDepth || budget.IsOutOfTime)
            {
                budget.PictureProblems |= PictureProblem.Size;
                break;
            }

            var start = html.IndexOf('<', position);
            var end = start < 0 ? html.Length : start;
            if (end > position && !looks.Peek().IsItem)
            {
                AddText(Decode(html[position..end]));
            }

            if (start < 0)
            {
                break;
            }

            var tag = Tag.Read(html, start + 1, out position);
            if (tag.Name is "!--" or "style" or "script" or "title")
            {
                if (tag.Name == "!--" && (string.CompareOrdinal(html, position, ">", 0, 1) == 0 || string.CompareOrdinal(html, position, "->", 0, 2) == 0))
                {
                    // Such a comment is over before it has begun
                    continue;
                }

                var close = tag.Name == "!--" ? "-->" : $"</{tag.Name}";
                position = html.IndexOf(close, position, StringComparison.OrdinalIgnoreCase) is var next and >= 0 ? next + (tag.Name == "!--" ? 3 : 0) : html.Length;
                continue;
            }

            if (tag.Name.StartsWith('/'))
            {
                var name = tag.Name[1..];
                if (openNames.GetValueOrDefault(name) > 0)
                {
                    var closed = Close();
                    while (closed.Name != name)
                    {
                        closed = Close();
                    }

                    if (!closed.IsItem && name is "div" or "p" or "tr" or "li" or "pre")
                    {
                        EndRow();
                    }
                }

                continue;
            }

            if (tag.Name is "br" or "p" or "tr" or "li")
            {
                EndRow();
            }

            // A cell also ends where the next one or a new row begins
            while (tag.Name is "td" or "th" && looks.Peek().Name is "td" or "th" || tag.Name == "tr" && looks.Peek().Name is "td" or "th" or "tr" || tag.Name is "p" or "li" or "option" or "dt" or "dd" && looks.Peek().Name == tag.Name)
            {
                Close();
            }

            var styles = (tag["class"] ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries).Take(maxClassesOfElement).Select(c => classes.GetValueOrDefault(c)).Append(ReadStyle(tag["style"] ?? string.Empty)).OfType<Dictionary<string, StyleValue>>().ToList();
            var own = ColorIn(ValueOf(styles, "background")) ?? tag["bgcolor"] ?? string.Empty;

            // Many elements can have the same one
            if (ValueOf(styles, "box-shadow") is { Length: > 1000 } shadow && drawnShadows.Add(shadow))
            {
                foreach (var drawn in CodeDrawing.OfRectangles(ReadShadows(shadow, budget), budget))
                {
                    yield return drawn;
                }
            }

            if (tag.IsAlwaysEmpty)
            {
                continue;
            }

            var background = own.Length > 0 ? own : looks.Peek().Background;
            var (width, height) = (NumberOf(ValueOf(styles, "width") ?? tag["width"]), NumberOf(ValueOf(styles, "height") ?? tag["height"]));

            // Only what is about as small as a module can be a part of a code
            const int largest = 60;
            var isItem = tag.Name is not ("table" or "tr" or "body" or "html") && width is > 0 && height is > 0 and < largest && (width < largest || own.Length > 0);
            if (isItem)
            {
                Add(width!.Value, height!.Value, LightnessOf(background));
            }
            else if (tag.Name is "div" && row.Count > 0)
            {
                EndRow();
            }

            looks.Push(new Look(tag.Name, ValueOf(styles, "color") ?? tag["color"] ?? looks.Peek().Color, background, isItem));
            openNames[tag.Name] = openNames.GetValueOrDefault(tag.Name) + 1;
        }

        EndRow();
        EndDrawing();
        foreach (var picture in drawings.SelectMany(rowsOfDrawing => Draw(rowsOfDrawing, budget)))
        {
            yield return picture;
        }

        Look Close()
        {
            var closed = looks.Pop();
            openNames[closed.Name]--;
            return closed;
        }

        void Add(double width, double height, byte gray)
        {
            row.Add(new Cell(x, 0, width, height, gray));
            x += width;
            items++;
        }

        // A letter is about twice as high as it is wide
        void AddText(string text)
        {
            foreach (var ch in text)
            {
                if (ch is '\u2588' or '\u2589' or '\u2593')
                {
                    Add(1, 2, LightnessOf(looks.Peek().Color));
                }
                else if (ch == '\u00A0')
                {
                    Add(1, 2, LightnessOf(looks.Peek().Background));
                }
                else if (!char.IsWhiteSpace(ch) && row.Count > 0)
                {
                    // Words between them are no drawing
                    Add(1, 2, 255);
                }
            }
        }

        void EndRow()
        {
            const int minInRow = 10;
            if (row.Count >= minInRow)
            {
                rows.Add(row);
            }
            else if (row.Count > 0)
            {
                EndDrawing();
            }

            (row, x) = (row.Count > 0 ? [] : row, 0);
        }

        void EndDrawing()
        {
            if (rows.Count >= 21)
            {
                drawings.Add(rows);
            }

            rows = rows.Count > 0 ? [] : rows;
        }
    }

    private static IEnumerable<Picture> Draw(List<List<Cell>> rows, AnalysisBudget budget)
    {
        var (cells, y) = (new List<(double, double, double, double, byte)>(), 0.0);
        foreach (var row in rows)
        {
            var height = row.Max(c => c.Height);
            cells.AddRange(row.Select(c => (c.X, y, c.Width, height, c.Gray)));
            y += height;
        }

        return CodeDrawing.OfRectangles(cells, budget);
    }

    /// <summary>One element can throw a thousand shadows, each a square of the code.</summary>
    private static List<(double X, double Y, double Width, double Height, byte Gray)> ReadShadows(string value, AnalysisBudget budget)
    {
        // The largest code has 31,329 modules
        const int maxShadows = 100_000;
        budget.PictureProblems |= value.AsSpan().Count(',') > maxShadows ? PictureProblem.Size : PictureProblem.None;
        var places = ShadowOfBox().Matches(value).Take(maxShadows).Select(m => (X: NumberIn(m.Groups["x"].Value), Y: NumberIn(m.Groups["y"].Value), Gray: LightnessOf(m.Groups["color"].Value is { Length: > 0 } color ? color : "black"))).ToList();
        var steps = places.Select(p => p.X).Distinct().Order().ToList();
        var size = steps.Zip(steps.Skip(1), (a, b) => b - a).Where(d => d > 0.01).DefaultIfEmpty(1).Min();
        return [.. places.Select(p => (p.X, p.Y, size, size, p.Gray))];

        static double NumberIn(string text) => double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var number) ? number : 0;
    }

    private readonly record struct StyleValue(string Value, bool IsImportant);

    private static readonly FrozenSet<string> StylesOfDrawings = FrozenSet.ToFrozenSet(["width", "height", "color", "background", "background-color", "box-shadow"], StringComparer.OrdinalIgnoreCase);

    /// <summary>What a style says about the looks of a box, or null when it says nothing about that.</summary>
    private static Dictionary<string, StyleValue>? ReadStyle(string style)
    {
        Dictionary<string, StyleValue>? known = null;
        foreach (var range in style.AsSpan().Split(';'))
        {
            var part = style.AsSpan()[range];
            var colon = part.IndexOf(':');
            if (colon > 0 && StylesOfDrawings.TryGetValue(part[..colon].Trim().ToString(), out var name))
            {
                var value = part[(colon + 1)..];

                // Both set the color, and the later one counts
                name = name == "background-color" ? "background" : name;
                var important = value.IndexOf('!');
                known ??= [];
                if (important >= 0 || !known.TryGetValue(name, out var before) || !before.IsImportant)
                {
                    known[name] = new StyleValue((important < 0 ? value : value[..important]).Trim().ToString().ToLowerInvariant(), important >= 0);
                }
            }
        }

        return known;
    }

    /// <summary>The last one counts, unless one before it is important.</summary>
    private static string? ValueOf(List<Dictionary<string, StyleValue>> styles, string name)
    {
        StyleValue? found = null;
        foreach (var style in styles)
        {
            if (style.TryGetValue(name, out var value) && (value.IsImportant || found is not { IsImportant: true }))
            {
                found = value;
            }
        }

        return found?.Value;
    }

    /// <summary>The color among the other things that a background can have, or null.</summary>
    private static string? ColorIn(string? background)
    {
        const int longest = 500;
        return background is null || background.Length > longest ? null : ColorInBackground().Match(background) is { Success: true } color ? color.Value : null;
    }

    [GeneratedRegex(@"#[0-9a-f]{3,8}\b|\brgba?\([^)]{1,60}\)|(?<![\w(/.-])(?:black|white|navy|(?:dark|medium|midnight|rebecca|royal|steel|blue|forest|sea|fire|saddle|dim|slate)[a-z]{2,16}|blue|indigo|purple|maroon|brown|crimson|red|green|teal|sienna|transparent|yellow|silver|gray|grey|ivory|snow|beige|pink|orange|gold|lime|cyan|aqua|light[a-z]{3,20})(?![\w(/.-])", RegexOptions.CultureInvariant)]
    private static partial Regex ColorInBackground();

    /// <summary>What a page says about the looks of its classes.</summary>
    private static Dictionary<string, Dictionary<string, StyleValue>> ReadClasses(string html, AnalysisBudget budget)
    {
        const int maxClasses = 20_000;
        const int maxSelector = 20_000;
        var classes = new Dictionary<string, Dictionary<string, StyleValue>>(StringComparer.Ordinal);
        for (var at = 0; (at = html.IndexOf("<style", at, StringComparison.OrdinalIgnoreCase)) >= 0;)
        {
            var end = html.IndexOf("</style", at, StringComparison.OrdinalIgnoreCase) is var close and >= 0 ? close : html.Length;
            for (int start = at, open = Next(at, "{"); open < end; open = Next(open + 1, "{"))
            {
                // A group of rules, such as those for telephones, has others in it
                var next = Next(open + 1, "{}");
                if (next < end && html[next] == '{')
                {
                    start = open + 1;
                    continue;
                }

                var selector = html[Math.Max(start, open - maxSelector)..open];
                var rule = ReadStyle(html[(open + 1)..next]);
                foreach (var name in rule is null ? [] : ClassName().Matches(selector).Select(m => m.Groups[1].Value))
                {
                    if (classes.Count >= maxClasses)
                    {
                        budget.PictureProblems |= PictureProblem.Size;
                        return classes;
                    }

                    var known = classes.TryGetValue(name, out var before) ? before : classes[name] = [];
                    foreach (var (property, value) in rule!)
                    {
                        known[property] = value.IsImportant || !known.TryGetValue(property, out var old) || !old.IsImportant ? value : old;
                    }
                }

                (start, open) = (next + 1, next);
            }

            at = end;

            int Next(int from, string signs) => from < end && html.AsSpan(from, end - from).IndexOfAny(signs) is var found and >= 0 ? from + found : end;
        }

        return classes;
    }

    /// <summary>The shapes of the drawings in a page or an SVG file, as the commands of a PDF page.</summary>
    public static string? ReadVectors(string html, AnalysisBudget budget)
    {
        const int maxLength = 4 * 1024 * 1024;
        var commands = new StringBuilder();
        var fill = "black";
        for (var position = html.IndexOf("<svg", StringComparison.OrdinalIgnoreCase); position >= 0 && position < html.Length && commands.Length < maxLength;)
        {
            var start = html.IndexOf('<', position);
            if (start < 0)
            {
                break;
            }

            var tag = Tag.Read(html, start + 1, out position);
            if (tag.Name.Length == 0 || position <= start)
            {
                position = start + 1;
                continue;
            }

            // An editor can put its own name in front of each element
            var name = tag.Name[(tag.Name.LastIndexOf(':') + 1)..];
            var style = tag["style"] ?? string.Empty;
            var color = LastValueOf(style, "fill") ?? tag["fill"];
            if (name is "g" or "svg")
            {
                fill = color ?? "black";
            }
            else if (name is "rect" && Length("width") is > 0 and var width && Length("height") is > 0 and var height)
            {
                Paint(color ?? fill, $"{Number(Length("x") ?? 0)} {Number(Length("y") ?? 0)} {Number(width)} {Number(height)} re f\n");
            }
            else if (name is "path" or "polygon" && (tag["d"] ?? $"M{tag["points"]}Z") is { Length: > 1 } path)
            {
                var stroke = LastValueOf(style, "stroke") ?? tag["stroke"];
                var isDrawn = stroke is not (null or "none");
                if (color is null or not "none" && !isDrawn)
                {
                    Paint(color ?? fill, $"{ReadPath(path)}{(LastValueOf(style, "fill-rule") ?? tag["fill-rule"]) switch { "evenodd" => "f*", _ => "f" }}\n");
                }
                else if (isDrawn)
                {
                    commands.Append(Number(LightnessOf(stroke!) / 255.0)).Append(" G ").Append(Number(NumberOf(LastValueOf(style, "stroke-width") ?? tag["stroke-width"]) ?? 1)).Append(" w ").Append(ReadPath(path)).Append("S\n");
                }
            }

            double? Length(string side) => NumberOf(tag[side]?.Trim());
        }

        budget.PictureProblems |= commands.Length >= maxLength ? PictureProblem.Size : PictureProblem.None;
        return commands.Length > 0 ? commands.ToString() : null;

        static string Number(double value) => value.ToString("0.####", CultureInfo.InvariantCulture);

        void Paint(string color, string shape)
        {
            if (color is not ("none" or "transparent"))
            {
                commands.Append(Number(LightnessOf(color) / 255.0)).Append(" g ").Append(shape);
            }
        }
    }

    /// <summary>Capitals stand for places, and small letters for the way from the last one.</summary>
    private static string ReadPath(string path)
    {
        var (commands, numbers, command) = (new StringBuilder(), new List<double>(), 'M');
        var (x, y, startX, startY) = (0.0, 0.0, 0.0, 0.0);
        foreach (var token in PathWord().EnumerateMatches(path))
        {
            var word = path.AsSpan(token.Index, token.Length);
            if (char.IsAsciiLetter(word[0]))
            {
                command = word[0];
                numbers.Clear();
                if (command is 'Z' or 'z')
                {
                    // The next part goes on from where this one began
                    (x, y) = (startX, startY);
                }

                continue;
            }

            numbers.Add(double.Parse(word, NumberStyles.Float, CultureInfo.InvariantCulture));
            var needed = char.ToUpperInvariant(command) switch { 'H' or 'V' => 1, 'C' => 6, 'S' or 'Q' => 4, 'A' => 7, _ => 2 };
            if (numbers.Count < needed)
            {
                continue;
            }

            var isRelative = char.IsAsciiLetterLower(command);
            var (nextX, nextY) = char.ToUpperInvariant(command) switch
            {
                'H' => (numbers[0] + (isRelative ? x : 0), y),
                'V' => (x, numbers[0] + (isRelative ? y : 0)),
                _ => (numbers[^2] + (isRelative ? x : 0), numbers[^1] + (isRelative ? y : 0))
            };
            (x, y) = (nextX, nextY);
            commands.Append(CultureInfo.InvariantCulture, $"{x:0.####} {y:0.####} {(command is 'M' or 'm' ? "m" : "l")} ");
            if (command is 'M' or 'm')
            {
                (startX, startY) = (x, y);
                command = command == 'M' ? 'L' : 'l';
            }

            numbers.Clear();
        }

        return commands.ToString();
    }

    [GeneratedRegex(@"[A-Za-z]|[-+]?(?:\d{1,10}(?:\.\d{0,10})?|\.\d{1,10})(?:[eE][-+]?\d{1,2})?", RegexOptions.CultureInvariant)]
    private static partial Regex PathWord();

    [GeneratedRegex(@"\.([\w-]{1,60})\s*(?:,|$)", RegexOptions.CultureInvariant)]
    private static partial Regex ClassName();

    [GeneratedRegex(@"(?<x>-?[0-9.]{1,8})(?:px|em|rem)?\s{1,5}(?<y>-?[0-9.]{1,8})(?:px|em|rem)?(?:\s{1,5}-?[0-9.]{1,8}(?:px|em|rem)?){0,2}\s{0,5}(?<color>#[0-9a-f]{3,8}|[a-z]{3,20}(?:\([^)]{1,60}\))?)?(?:,|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ShadowOfBox();
}
