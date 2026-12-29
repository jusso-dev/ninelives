using System.Globalization;
using System.Text;

namespace NineLives.Core.Services;

internal static partial class HtmlReader
{
    private const int MaxBreaks = 2;
    private const int MaxNumber = 200;

    /// <summary>
    /// The beginning of a page as its reader sees it: in its order, with the texts of links, and without what a style hides.
    /// The analysis reads everything, but this is for people.
    /// </summary>
    public static string ReadShown(string html, int maxLength) => ReadShown(html, maxLength, withNumbers: false, withStyles: false, out _);

    /// <summary>
    /// The text of a page for a search, in its order and with the numbers that links dial: with everything that its styles hide,
    /// and without that. Also a word with something in it that only a program sees, or null.
    /// </summary>
    public static (IReadOnlyList<string> Readings, string? CutWord) ReadInOrder(string html, int maxLength)
    {
        var all = ReadShown(html, maxLength, withNumbers: true, withStyles: false, out var cutWord);
        if (!html.Contains("<style", StringComparison.OrdinalIgnoreCase))
        {
            return ([all], cutWord);
        }

        var seen = ReadShown(html, maxLength, withNumbers: true, withStyles: true, out var otherWord);
        return (seen == all ? [all] : [all, seen], cutWord ?? otherWord);
    }

    /// <param name="withNumbers">Whether to put the telephone number that a link dials behind its text, which need not name it.</param>
    /// <param name="withStyles">Whether to leave out what the styles of the page hide, too. Some of it can be there on another screen.</param>
    /// <param name="cutWord">A word with something in it that only a program sees, or null.</param>
    private static string ReadShown(string html, int maxLength, bool withNumbers, bool withStyles, out string? cutWord)
    {
        var (cutAt, wordStart, wordEnd, hidesLetters) = (-1, 0, -1, false);
        var isInOwnWord = false;
        cutWord = null;
        var text = new StringBuilder();
        string? hidden = null;
        string? number = null;
        var styles = withStyles ? new PageStyles(html) : null;
        var depth = 0;
        var isTooSmall = false;
        string? preformatted = null;
        var preformattedDepth = 0;
        for (var position = 0; position < html.Length && text.Length < maxLength;)
        {
            var start = html.IndexOf('<', position);
            var end = start < 0 ? html.Length : start;
            if (end > position)
            {
                var run = Decode(html[position..Math.Min(end, position + (4 * maxLength))]);
                hidesLetters |= hidden is not null && run.Any(char.IsLetterOrDigit);

                // Some signs, such as "&Tab;", are nothing at all
                if (hidden is null && run.Length > 0)
                {
                    // "HomeShop" are two words, between which a template has something
                    if (hidesLetters && cutAt > 0 && cutAt == text.Length && !(isInOwnWord && wordStart == cutAt) && char.IsLetter(text[^1]) && char.IsLetter(run[0]) && (char.IsLower(run[0]) || char.IsUpper(text[^1])))
                    {
                        cutWord ??= $"{WordAtEnd(text)}\u2026{WordAtStart(run)}";
                    }

                    (cutAt, hidesLetters) = (-1, false);
                    AddRun(run);
                }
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

            if (hidden is null && EndsWord(tag.Name))
            {
                // An empty one separates nothing
                (cutAt, wordEnd) = tag.Name.StartsWith('/') && text.Length > wordStart ? (-1, text.Length) : (cutAt, wordEnd);
                (wordStart, isInOwnWord) = (text.Length, !tag.Name.StartsWith('/') && tag.Name != "a");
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
                if (depth > 0 && !isNextParagraph && !(isTooSmall && FontSize(styles?.Of(tag) ?? tag["style"] ?? string.Empty) > 0))
                {
                    continue;
                }

                hidden = null;
            }

            var style = styles?.Of(tag) ?? tag["style"] ?? string.Empty;
            if (preformatted is null)
            {
                (preformatted, preformattedDepth) = !tag.IsAlwaysEmpty && !tag.Name.StartsWith('/') && (tag.Name == "pre" || LastValueOf(style, "white-space") is ['p', 'r', 'e', ..] or "break-spaces") ? (tag.Name, 1) : (null, 0);
            }
            else
            {
                preformattedDepth += tag.Name == preformatted ? 1 : tag.Name == $"/{preformatted}" ? -1 : 0;
                preformatted = preformattedDepth > 0 ? preformatted : null;
            }

            var isUnseen = tag.Attributes.ContainsKey("hidden") || IsUnseen(style);
            if ((isUnseen || FontSize(style) == 0) && !tag.IsAlwaysEmpty && !tag.Name.StartsWith('/'))
            {
                isTooSmall = !isUnseen;
                (hidden, depth) = (tag.Name, 1);

                // One that is hidden itself separates nothing
                isInOwnWord &= !EndsWord(tag.Name);
                cutAt = wordEnd == text.Length ? -1 : cutAt < 0 ? text.Length : cutAt;
            }

            switch (tag.Name)
            {
                case "a":
                    AddNumber();
                    number = withNumbers && tag["href"]?.Trim() is { } target && target.StartsWith("tel:", StringComparison.OrdinalIgnoreCase) ? Uri.UnescapeDataString(target[4..Math.Min(target.Length, MaxNumber)]) : null;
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

    /// <summary>Buttons and most links are apart from the word next to them. A browser shows what it does not know without a gap.</summary>
    private static bool EndsWord(string tag) => IsBlock(tag) || tag.TrimStart('/') is "a" or "button" or "td" or "th" or "select" or "textarea";

    private static string WordAtEnd(StringBuilder text)
    {
        const int most = 20;
        var start = text.Length;
        while (start > 0 && text.Length - start < most && char.IsLetter(text[start - 1]))
        {
            start--;
        }

        return text.ToString(start, text.Length - start);
    }

    private static string WordAtStart(string text)
    {
        const int most = 20;
        return string.Concat(text.Take(most).TakeWhile(char.IsLetter));
    }

    private static double? FontSize(string style) => NumberOf(LastValueOf(style, "font-size"));

    /// <summary>Hides something in every program. "mso-hide" does it in Outlook only.</summary>
    private static bool IsUnseen(string style) => style.Length > 0 && (LastValueOf(style, "display") == "none" || LastValueOf(style, "visibility") == "hidden" ||
        NumberOf(LastValueOf(style, "opacity")) == 0 || (NumberOf(LastValueOf(style, "max-height")) == 0 && LastValueOf(style, "overflow") == "hidden"));

    /// <summary>When a style says something twice, the last one counts, unless the first one is important.</summary>
    private static string? LastValueOf(string style, string property) => LastValueOf(style, property, out _);

    private static string? LastValueOf(string style, string property, out bool isImportant)
    {
        isImportant = false;
        if (!style.Contains(property, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string? last = null;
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
