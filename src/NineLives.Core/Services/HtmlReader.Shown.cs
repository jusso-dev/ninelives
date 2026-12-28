using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

internal static partial class HtmlReader
{
    private const int MaxBreaks = 2;
    private const int MaxNumber = 200;

    /// <summary>
    /// The beginning of a page as its reader sees it: in its order, with the texts of links, and without what a style hides.
    /// The analysis reads everything, but this is for people.
    /// </summary>
    /// <param name="forRules">For a search instead of for people: with the telephone number that a link dials behind its text, and
    /// without what the styles of the page hide, which can be there on another screen.</param>
    public static string ReadShown(string html, int maxLength, bool forRules = false)
    {
        var text = new StringBuilder();
        string? hidden = null;
        string? number = null;
        var styles = forRules ? HidingRules(html) : [];
        var depth = 0;
        var isTooSmall = false;
        string? preformatted = null;
        var preformattedDepth = 0;
        for (var position = 0; position < html.Length && text.Length < maxLength;)
        {
            var start = html.IndexOf('<', position);
            var end = start < 0 ? html.Length : start;
            if (end > position && hidden is null)
            {
                AddRun(Decode(html[position..Math.Min(end, position + (4 * maxLength))]));
            }

            if (start < 0)
            {
                break;
            }

            var tag = Tag.Read(html, start + 1, out position);
            if (tag.Name == "!--")
            {
                position = html.IndexOf("-->", position, StringComparison.Ordinal) is var close and >= 0 ? close + 3 : html.Length;
                continue;
            }

            if (tag.Name is "style" or "script" or "title" or "template")
            {
                position = html.IndexOf($"</{tag.Name}", position, StringComparison.OrdinalIgnoreCase) is var close and >= 0 ? close : html.Length;
                continue;
            }

            if (hidden is not null)
            {
                if (tag.Name == hidden && hidden is not ("p" or "li"))
                {
                    depth++;
                }
                else if (tag.Name == $"/{hidden}")
                {
                    depth--;
                }

                // A paragraph also ends where the next one begins. Templates set the size of the text to zero for the gaps
                // between their cells, and give the cells another one.
                var isNextParagraph = tag.Name == hidden && hidden is "p" or "li";
                if (depth > 0 && !isNextParagraph && !(isTooSmall && FontSize(tag) > 0))
                {
                    continue;
                }

                hidden = null;
            }

            var style = tag["style"] ?? string.Empty;
            if (preformatted is null)
            {
                (preformatted, preformattedDepth) = !tag.IsAlwaysEmpty && !tag.Name.StartsWith('/') && (tag.Name == "pre" || LastValueOf(style, "white-space") is ['p', 'r', 'e', ..] or "break-spaces") ? (tag.Name, 1) : (null, 0);
            }
            else
            {
                preformattedDepth += tag.Name == preformatted ? 1 : tag.Name == $"/{preformatted}" ? -1 : 0;
                preformatted = preformattedDepth > 0 ? preformatted : null;
            }

            var isUnseen = tag.Attributes.ContainsKey("hidden") || IsUnseen(style) || (styles.Count > 0 && IsHiddenBy(styles, tag, style));
            if ((isUnseen || FontSize(tag) == 0) && !tag.IsAlwaysEmpty && !tag.Name.StartsWith('/'))
            {
                isTooSmall = !isUnseen;
                (hidden, depth) = (tag.Name, 1);
            }

            switch (tag.Name)
            {
                case "a":
                    AddNumber();
                    number = forRules && tag["href"]?.Trim() is { } target && target.StartsWith("tel:", StringComparison.OrdinalIgnoreCase) ? Uri.UnescapeDataString(target[4..Math.Min(target.Length, MaxNumber)]) : null;
                    break;
                case "/a":
                    AddNumber();
                    break;
                case "br":
                    AddBreak(1 + Breaks());
                    break;
                case "p" or "/p" or "table" or "/table" or "ul" or "/ul" or "ol" or "/ol" or "blockquote" or "/blockquote" or "h1" or "/h1" or "h2" or "/h2" or "h3" or "/h3":
                    AddBreak(MaxBreaks);
                    break;
                case "td" or "th":
                    AddRun(" ");
                    break;
                case var block when IsBlock(block):
                    AddBreak(1);
                    break;
            }
        }

        // A browser closes what is still open
        AddNumber();
        return text.ToString();

        void AddNumber()
        {
            AddRun(number is null ? string.Empty : $" {number} ");
            number = null;
        }

        int Breaks() => text.Length == 0 ? MaxBreaks : text[^1] != '\n' ? 0 : text.Length > 1 && text[^2] == '\n' ? 2 : 1;

        void AddBreak(int wanted) => text.Append('\n', Math.Max(0, Math.Min(wanted, MaxBreaks) - Breaks()));

        // Line breaks in the source mean no more than a blank
        void AddRun(string run)
        {
            if (preformatted is not null)
            {
                text.Append(run.Replace("\r", string.Empty, StringComparison.Ordinal));
                return;
            }

            foreach (var ch in run)
            {
                var isBlank = ch is ' ' or '\t' or '\r' or '\n';
                if (!isBlank || (text.Length > 0 && text[^1] is not (' ' or '\n')))
                {
                    text.Append(isBlank ? ' ' : ch);
                }
            }
        }
    }

    /// <summary>What begins and ends on a line of its own, whether it begins or ends here.</summary>
    private static bool IsBlock(string tag) => tag.TrimStart('/') is "p" or "div" or "tr" or "li" or "h1" or "h2" or "h3" or "h4" or "h5" or "h6" or "hr" or "pre" or "table" or "caption" or "ul" or "ol" or "dl" or "dt" or "dd"
        or "blockquote" or "section" or "article" or "header" or "footer" or "main" or "nav" or "aside" or "address" or "figure" or "figcaption" or "fieldset" or "legend" or "form" or "center" or "details" or "summary" or "option";

    /// <summary>
    /// What the styles of a page say about being seen, for the name of an element, class or id. Where in the page it has to be is
    /// left out.
    /// </summary>
    private static Dictionary<string, List<(int Order, string[] Names, bool IsHidden, bool IsTiny)>> HidingRules(string html)
    {
        const int maxRules = 2_000;
        var known = new Dictionary<string, List<(int, string[], bool, bool)>>(StringComparer.OrdinalIgnoreCase);
        var order = 0;
        foreach (var (selector, declarations) in html.Contains("<style", StringComparison.OrdinalIgnoreCase) ? RulesOf(FrameStylesOf(html), withPhones: false) : [])
        {
            if (!SaysWhetherItIsSeen().IsMatch(declarations))
            {
                continue;
            }

            var isTiny = NumberOf(LastValueOf(declarations, "font-size")) == 0;
            foreach (var part in selector.Split(','))
            {
                // With ":hover" and the like, it is not always so
                var last = part.Split([' ', '>', '+', '~', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries).LastOrDefault();
                if (last is null || last.AsSpan().IndexOfAny(':', '[', '*') >= 0 || ++order > maxRules)
                {
                    continue;
                }

                var names = NameInSelector().Matches(last).Select(m => m.Value).ToArray();
                if (names.Length > 0)
                {
                    (known.TryGetValue(names[^1], out var rules) ? rules : known[names[^1]] = []).Add((order, names, IsUnseen(declarations), isTiny));
                }
            }
        }

        return known;
    }

    private static bool IsHiddenBy(Dictionary<string, List<(int Order, string[] Names, bool IsHidden, bool IsTiny)>> rules, Tag tag, string style)
    {
        const int maxNames = 20;
        if (tag.Name.StartsWith('/') || LastValueOf(style, "display") is not null)
        {
            return false;
        }

        string[] names = [tag.Name, .. (tag["class"] ?? string.Empty).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Take(maxNames).Select(name => $".{name}"), $"#{tag["id"]}"];

        // Templates set the size to zero around the cells of a table, which have another one
        var canBeTiny = !IsBlock(tag.Name) && tag.Name is not ("td" or "th" or "body");
        return names.SelectMany(name => rules.GetValueOrDefault(name) ?? []).Where(rule => rule.Names.All(name => names.Contains(name, StringComparer.OrdinalIgnoreCase)))
            .OrderBy(rule => rule.Order).Select(rule => rule.IsHidden || (rule.IsTiny && canBeTiny)).LastOrDefault();
    }

    [GeneratedRegex(@"\b(?:display|visibility|opacity|font-size|max-height)\s{0,5}:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SaysWhetherItIsSeen();

    [GeneratedRegex(@"[.#]?[\w\-]{1,100}", RegexOptions.CultureInvariant)]
    private static partial Regex NameInSelector();

    private static double? FontSize(Tag tag) => NumberOf(LastValueOf(tag["style"] ?? string.Empty, "font-size"));

    /// <summary>Hides something in every program. "mso-hide" does it in Outlook only.</summary>
    private static bool IsUnseen(string style) => style.Length > 0 && (LastValueOf(style, "display") == "none" || LastValueOf(style, "visibility") == "hidden" ||
        NumberOf(LastValueOf(style, "opacity")) == 0 || (NumberOf(LastValueOf(style, "max-height")) == 0 && LastValueOf(style, "overflow") == "hidden"));

    /// <summary>When a style says something twice, the last one counts, unless the first one is important.</summary>
    private static string? LastValueOf(string style, string property)
    {
        if (!style.Contains(property, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var (last, isImportant) = ((string?)null, false);
        foreach (var part in style.Split(';'))
        {
            var colon = part.IndexOf(':');
            if (colon > 0 && part.AsSpan(0, colon).Trim().Equals(property, StringComparison.OrdinalIgnoreCase))
            {
                var value = part[(colon + 1)..].Trim().ToLowerInvariant();
                var important = value.Contains('!');
                if (important || !isImportant)
                {
                    (last, isImportant) = (value.Split('!')[0].TrimEnd(), important);
                }
            }
        }

        return last;
    }

    /// <summary>The number at the beginning of a value such as "13.5px".</summary>
    private static double? NumberOf(string? value)
    {
        var end = value is null ? 0 : value.AsSpan().IndexOfAnyExcept("0123456789.") is var other and >= 0 ? other : value.Length;
        return end > 0 && double.TryParse(value.AsSpan(0, end), NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var number) ? number : null;
    }
}
