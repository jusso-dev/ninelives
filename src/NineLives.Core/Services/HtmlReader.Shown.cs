using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

internal static partial class HtmlReader
{
    private const int MaxBreaks = 2;

    /// <summary>
    /// The beginning of a page as its reader sees it: in its order, with the texts of links, and without what a style hides.
    /// The analysis reads everything, but this is for people.
    /// </summary>
    public static string ReadShown(string html, int maxLength)
    {
        var text = new StringBuilder();
        string? hidden = null;
        var depth = 0;
        var isTooSmall = false;
        var preformatted = 0;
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

            preformatted += tag.Name == "pre" || (!tag.IsAlwaysEmpty && !tag.Name.StartsWith('/') && tag["style"]?.Contains("white-space", StringComparison.OrdinalIgnoreCase) == true) ? 1 : tag.Name == "/pre" && preformatted > 0 ? -1 : 0;
            var isUnseen = tag.Attributes.ContainsKey("hidden") || UnseenStyle().IsMatch(tag["style"] ?? string.Empty);
            if ((isUnseen || FontSize(tag) == 0) && !tag.IsAlwaysEmpty && !tag.Name.StartsWith('/'))
            {
                isTooSmall = !isUnseen;
                (hidden, depth) = (tag.Name, 1);
            }

            switch (tag.Name)
            {
                case "br":
                    AddBreak(1 + Breaks());
                    break;
                case "p" or "/p" or "table" or "/table" or "ul" or "/ul" or "ol" or "/ol" or "blockquote" or "/blockquote" or "h1" or "/h1" or "h2" or "/h2" or "h3" or "/h3":
                    AddBreak(MaxBreaks);
                    break;
                case "div" or "/div" or "tr" or "/tr" or "li" or "/li" or "h4" or "/h4" or "hr" or "pre" or "/pre":
                    AddBreak(1);
                    break;
                case "td" or "th":
                    AddRun(" ");
                    break;
            }
        }

        return text.ToString();

        int Breaks() => text.Length == 0 ? MaxBreaks : text[^1] != '\n' ? 0 : text.Length > 1 && text[^2] == '\n' ? 2 : 1;

        void AddBreak(int wanted) => text.Append('\n', Math.Max(0, Math.Min(wanted, MaxBreaks) - Breaks()));

        // Line breaks in the source mean no more than a blank
        void AddRun(string run)
        {
            if (preformatted > 0)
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
    private static double? FontSize(Tag tag) =>
        FontSizeInStyle().Match(tag["style"] ?? string.Empty) is { Success: true } size && double.TryParse(size.Groups[1].Value, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var value) ? value : null;

    [GeneratedRegex(@"\bfont-size ?: ?([0-9.]{1,8})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FontSizeInStyle();

    /// <summary>Hides something in every program. "mso-hide" does it in Outlook only.</summary>
    [GeneratedRegex(@"\b(?:display ?: ?none|visibility ?: ?hidden|(?:opacity|max-height) ?: ?0(?![.\d]*[1-9]))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UnseenStyle();
}
