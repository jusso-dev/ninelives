using System.Collections.Frozen;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <param name="Target">Where the link goes, resolved against the base address of the page.</param>
/// <param name="Text">What the reader sees.</param>
/// <param name="FullText">With what a style hides, which depends on the program that shows it.</param>
internal sealed record HtmlLink(string Target, string Text, string? FullText = null);

/// <param name="Text">The text outside links. Link texts are left out, because a deceptive one names an innocent site.</param>
/// <param name="HasMoreLinks">There are more links than are read, or it is not known where they lead.</param>
/// <param name="Shares">Files on other computers that the page loads.</param>
/// <param name="Refresh">Where the page sends its visitor after at most a few seconds.</param>
/// <param name="Origin">The address that the page calls its own.</param>
/// <param name="Inner">Pages and scripts that are the value of an attribute, where they can be written in another way.</param>
internal sealed record HtmlContents(
    string Text, IReadOnlyList<HtmlLink> Links, string Title, bool AsksForPassword, IReadOnlyList<string> FormTargets, string? Refresh, IReadOnlyList<string> Shares, string Inner, bool HasMoreLinks = false, string? Origin = null)
{
    /// <summary>The same as <see cref="Refresh"/> when it takes so long that a visitor can read the page first.</summary>
    public string? SlowRefresh { get; init; }

    /// <summary>Other pages that can be seen in this one.</summary>
    public IReadOnlyList<HtmlFrame> Frames { get; init; } = [];
}

/// <param name="FillsPage">Then, a visitor sees nothing but the page in it.</param>
internal sealed record HtmlFrame(string Target, bool FillsPage);

/// <summary>Reads the links and text of an HTML document in one pass, the way a browser or mail client reads them.</summary>
internal static partial class HtmlReader
{
    private const int MaxLinks = 2000;
    private const int MaxLinkText = 500;
    private const int MaxShares = 2000;
    private const int MaxInnerPages = 100;
    private const int MaxInnerLength = 64 * 1024;

    // It becomes a part of every link, so a long one would multiply the size of the page
    private const int MaxBaseAddress = 2048;

    public static HtmlContents Read(string html)
    {
        var text = new StringBuilder();
        var linkText = new StringBuilder();
        var fullLinkText = new StringBuilder();
        var links = new List<HtmlLink>();
        var title = new StringBuilder();
        var formTargets = new List<string>();
        var shares = new List<string>();
        var frames = new List<HtmlFrame>();
        string? slowRefresh = null;
        List<(string Selector, string Declarations)>? frameStyles = null;
        var inTitle = false;
        var asksForPassword = false;
        var inNoScript = false;
        var hasMoreLinks = false;
        string? refresh = null;
        string? origin = null;
        Uri? baseAddress = null;
        string? openLink = null;
        string? hiddenElement = null;
        var hiddenDepth = 0;
        var hasHiddenText = false;
        var styles = new StringBuilder();
        var inner = new StringBuilder();
        var innerLimit = MaxInnerLength + 2L * html.Length;
        var pages = new Queue<string>();

        void CloseLink()
        {
            if (openLink is not null)
            {
                Add(openLink, linkText.ToString(), hasHiddenText ? fullLinkText.ToString() : null);
                openLink = null;
            }

            linkText.Clear();
            fullLinkText.Clear();
            hiddenElement = null;
            hasHiddenText = false;
        }

        // An address with something invisible in the middle still looks like one
        void TrackHidden(Tag tag)
        {
            if (hiddenElement is null)
            {
                (hiddenElement, hiddenDepth) = tag.IsHidden && !tag.IsAlwaysEmpty ? (tag.Name, 1) : (null, 0);
            }
            else
            {
                hiddenDepth += tag.Name == hiddenElement ? 1 : tag.Name.Length == hiddenElement.Length + 1 && tag.Name[0] == '/' && tag.Name.EndsWith(hiddenElement, StringComparison.Ordinal) ? -1 : 0;
                hiddenElement = hiddenDepth > 0 ? hiddenElement : null;
            }
        }

        // Browsers drop line breaks and tabs inside an address, which attackers use to break up a pattern
        string Resolve(string target)
        {
            var address = BrowserAddress.Normalize(string.Concat(target.Where(ch => !char.IsControl(ch))).Trim());
            return address.Length > 0 && baseAddress is not null && Uri.TryCreate(baseAddress, address, out var resolved) ? resolved.AbsoluteUri : address;
        }

        void Add(string target, string shown, string? all = null)
        {
            if (links.Count >= MaxLinks)
            {
                hasMoreLinks |= !string.IsNullOrWhiteSpace(target);
            }
            else if (Resolve(target) is { Length: > 0 } address)
            {
                links.Add(new HtmlLink(address, Words(shown), all is null ? null : Words(all)));
            }
        }

        FindBaseAddress();

        // A frame can have its page in an attribute, which can have frames again
        pages.Enqueue(html);
        for (var count = 0; pages.TryDequeue(out var page); count++)
        {
            if (count >= MaxInnerPages)
            {
                hasMoreLinks = true;
                break;
            }

            ReadPage(page);
            CloseLink();
        }

        shares.AddRange(NetworkShare.InText().Matches(StyleEscape().Replace(styles.ToString(), ReadStyleEscape)).Select(m => m.Value).Where(a => NetworkShare.IsShare(a, isPage: true)).Take(MaxShares));
        return new HtmlContents(text.ToString(), links, Words(title.ToString()), asksForPassword, formTargets, refresh, shares, inner.ToString(), hasMoreLinks, origin) { SlowRefresh = slowRefresh, Frames = frames };

        // It counts for the whole page, also in front of it, but not in a comment
        void FindBaseAddress()
        {
            const int maxElements = 20;
            var elements = 0;
            for (var at = 0; baseAddress is null && elements < maxElements && (at = html.IndexOf('<', at)) >= 0; at++)
            {
                if (string.CompareOrdinal(html, at, "<!--", 0, 4) == 0 && string.CompareOrdinal(html, at, "<!--[if", 0, 7) != 0)
                {
                    at = html.IndexOf("-->", at + 4, StringComparison.Ordinal) is var end and >= 0 ? end : html.Length - 1;
                }
                else if (string.Compare(html, at, "<base", 0, 5, StringComparison.OrdinalIgnoreCase) == 0)
                {
                    elements++;
                    var tag = Tag.Read(html, at + 1, out _);
                    var address = tag.Name == "base" ? tag["href"] : null;
                    hasMoreLinks |= address?.Length > MaxBaseAddress;
                    baseAddress = address?.Length <= MaxBaseAddress && Uri.TryCreate(BrowserAddress.Normalize(address), UriKind.Absolute, out var absolute) ? absolute : null;
                }
            }
        }

        void ReadPage(string html)
        {
            var styleEnd = 0;
            var preformatted = string.Empty;
            for (var position = 0; position < html.Length;)
            {
                var tagStart = html.IndexOf('<', position);
                var runEnd = tagStart < 0 ? html.Length : tagStart;
                if (runEnd > position)
                {
                    // A line break in the source is a blank on the page, so words on both sides of it are in one sentence
                    var run = Decode(preformatted.Length > 0 ? html[position..runEnd] : LineBreakInSource().Replace(html[position..runEnd], " "));
                    if (inTitle && title.Length < MaxLinkText)
                    {
                        title.Append(run);
                    }
                    else if (openLink is null)
                    {
                        text.Append(run);
                    }
                    else
                    {
                        hasHiddenText |= hiddenElement is not null;
                        linkText.Append(hiddenElement is null && linkText.Length < MaxLinkText ? run : string.Empty);
                        fullLinkText.Append(fullLinkText.Length < MaxLinkText ? run : string.Empty);
                    }
                }

                if (tagStart < 0)
                {
                    break;
                }

                var tag = Tag.Read(html, tagStart + 1, out position);
                if (openLink is not null)
                {
                    TrackHidden(tag);
                    if (tag.Name == "!--" && string.CompareOrdinal(html, position, "[if", 0, 3) != 0 && html.IndexOf("-->", position, Math.Min(MaxLinkText, html.Length - position), StringComparison.Ordinal) is var end and >= 0)
                    {
                        position = end + 3;
                    }
                }

                hasMoreLinks |= shares.Count >= MaxShares;
                shares.AddRange(tag.LoadedAddresses.Where(a => shares.Count < MaxShares && NetworkShare.IsShare(a, isPage: true)));
                styles.Append(tag["style"]).Append('\n');
                foreach (var script in tag.Scripts)
                {
                    inner.Append(script).Append('\n');
                }

                if (tag["srcdoc"] is { Length: > 0 } framed)
                {
                    // Every level contains all of those in it, so together they can be far longer than the page
                    if (inner.Length + framed.Length > innerLimit)
                    {
                        hasMoreLinks = true;
                    }
                    else
                    {
                        pages.Enqueue(framed);
                        inner.Append(framed).Append('\n');
                    }
                }

                if (tag.Name is "button" or "input" && tag["formaction"] is { Length: > 0 } other && formTargets.Count < MaxLinks)
                {
                    // Takes precedence over the address of the form
                    Add(other, string.Empty);
                    formTargets.Add(Resolve(other));
                }

                if (tag.Name == "link" && string.Equals(tag["rel"]?.Trim(), "canonical", StringComparison.OrdinalIgnoreCase))
                {
                    origin ??= tag["href"]?.Trim();
                }
                else if (tag.Name == "meta" && string.Equals(tag["property"]?.Trim(), "og:url", StringComparison.OrdinalIgnoreCase))
                {
                    origin ??= tag["content"]?.Trim();
                }

                switch (tag.Name)
                {
                    case "a" or "area":
                        CloseLink();
                        openLink = tag["href"] ?? tag["xlink:href"];
                        break;
                    case "/a":
                        CloseLink();
                        break;
                    case ['v', ':', ..] when tag["href"] is { } shape:
                        // Outlook draws the buttons of many emails with these
                        Add(shape, string.Empty);
                        break;
                    case "title" or "/title":
                        // Only the first one is the title of the page. Drawings inside the page have titles as well.
                        inTitle = tag.Name == "title" && title.Length == 0;
                        break;
                    case "input":
                        asksForPassword |= tag.IsForPassword;
                        break;
                    case "form":
                        Add(tag["action"] ?? string.Empty, string.Empty);
                        if (tag["action"] is { Length: > 0 } action && formTargets.Count < MaxLinks)
                        {
                            formTargets.Add(Resolve(action));
                        }

                        break;
                    case "iframe" or "script" or "frame" or "embed" or "object":
                        var source = tag[tag.Name == "object" ? "data" : "src"] ?? string.Empty;
                        Add(source, string.Empty);
                        if (tag.Name != "script" && source.Length > 0 && !inNoScript && frames.Count < MaxInnerPages && FrameOf(tag, Resolve(source), frameStyles ??= RulesOf(FrameStylesOf(html))) is { } frame)
                        {
                            frames.Add(frame);
                        }

                        break;
                    case "meta" when !inNoScript && string.Equals(tag["http-equiv"]?.Trim(), "refresh", StringComparison.OrdinalIgnoreCase) && PageInspector.ReadRefresh(tag["content"] ?? string.Empty) is { } next:
                        Add(next.Target, string.Empty);
                        shares.AddRange(NetworkShare.IsShare(next.Target, isPage: true) ? [next.Target] : []);
                        (refresh, slowRefresh) = next.IsSlow ? (refresh, slowRefresh ?? next.Target) : (refresh ?? next.Target, slowRefresh);
                        break;
                    case "meta" when tag["content"] is { } content && content.IndexOf("url=", StringComparison.OrdinalIgnoreCase) is var url and >= 0:
                        var destination = content[(url + 4)..].Trim('\'', '"', ' ');
                        Add(destination, string.Empty);
                        shares.AddRange(NetworkShare.IsShare(destination, isPage: true) ? [destination] : []);
                        break;
                    case "style" when position >= styleEnd:
                        // In a drawing, this element can end right away, so what follows is read like the rest, too
                        styleEnd = html.IndexOf("</style", position, StringComparison.OrdinalIgnoreCase) is var end and >= 0 ? end : html.Length;
                        styles.Append(html, position, styleEnd - position).Append('\n');
                        break;
                    case "pre" or "textarea" or "listing" or "xmp" or "plaintext":
                        // A text field shows other elements in it as they are written
                        preformatted = preformatted.Length > 0 ? preformatted : $"/{tag.Name}";
                        text.Append(openLink is null ? "\n" : string.Empty);
                        break;
                    case "/pre" or "/textarea" or "/listing" or "/xmp":
                        preformatted = tag.Name == preformatted ? string.Empty : preformatted;
                        text.Append(openLink is null ? "\n" : string.Empty);
                        break;
                    case "noscript" or "/noscript":
                        // Only for browsers without scripts, which nobody uses
                        inNoScript = tag.Name == "noscript";
                        break;
                    case "br" or "td" or "/td" or "th" or "/th":
                    case var block when IsBlock(block):
                        (openLink is null ? text : linkText).Append('\n');
                        fullLinkText.Append(openLink is null ? string.Empty : "\n");
                        break;
                }
            }

            // Scripts can write styles as well
            shares.AddRange(StyleAddress().Matches(html).Select(m => m.Groups[1].Value).Where(a => NetworkShare.IsShare(a, isPage: true)).Take(MaxShares));
        }
    }

    [GeneratedRegex(@"(?:\burl\((?>\s*)(?:[""'](?>\s*))?|@import(?>\s+)[""'](?>\s*))([^""')\s]{3,500})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StyleAddress();

    /// <summary>In a style, a backslash is followed by the number of a character or by one that is taken as it is.</summary>
    [GeneratedRegex(@"\\(?:(?<hex>[0-9A-Fa-f]{1,6})[ \t\r\n]?|(?<sign>[^\r\n]))", RegexOptions.CultureInvariant)]
    private static partial Regex StyleEscape();

    private static string ReadStyleEscape(Match escape) =>
        !escape.Groups["hex"].Success ? escape.Groups["sign"].Value
        : int.Parse(escape.Groups["hex"].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture) is var code && Rune.IsValid(code) ? new Rune(code).ToString()
        : string.Empty;

    /// <summary>Browsers do not need the semicolon behind the number of a character.</summary>
    [GeneratedRegex(@"&#(?:[xX][0-9A-Fa-f]{1,7}(?![0-9A-Fa-f;])|[0-9]{1,8}(?![0-9;]))", RegexOptions.CultureInvariant)]
    private static partial Regex UnfinishedNumber();

    /// <summary>The rules in the page that give something the whole size. Most pages have none.</summary>
    private static string FrameStylesOf(string html)
    {
        const int maxLength = 100_000;
        const string name = "<style";
        var styles = new StringBuilder();
        for (var at = html.IndexOf(name, StringComparison.OrdinalIgnoreCase); at >= 0 && styles.Length < maxLength; at = html.IndexOf(name, at, StringComparison.OrdinalIgnoreCase))
        {
            var tagStart = at + 1;
            at += name.Length;
            if (at >= html.Length || (html[at] is not ('>' or '/') && !char.IsWhiteSpace(html[at])))
            {
                continue;
            }

            var styleTag = Tag.Read(html, tagStart, out var start);
            at = html.IndexOf("</style", start, StringComparison.OrdinalIgnoreCase) is var close and >= 0 ? close : html.Length;

            // Skip print-only or conditional-screen style elements (e.g. <style media="print"> or media="screen and (max-width:...)").
            if (!StyleAppliesToScreen(styleTag["media"]))
            {
                continue;
            }

            // Old templates put the rules into a comment, for browsers without styles
            styles.Append(html.AsSpan(start, Math.Min(at - start, maxLength - styles.Length)).ToString().Replace("<!--", " ", StringComparison.Ordinal).Replace("-->", " ", StringComparison.Ordinal)).Append('\n');
        }

        return styles.ToString();
    }

    private static bool StyleAppliesToScreen(string? media)
    {
        if (string.IsNullOrWhiteSpace(media))
        {
            return true;
        }

        foreach (var query in media.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            var normalized = string.Join(' ', query.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).ToLowerInvariant();
            if (normalized is "all" or "screen" or "only all" or "only screen")
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns null for one that nobody sees, such as those that count visitors.</summary>
    /// <param name="styles">What the styles of the page say about its frames.</param>
    private static HtmlFrame? FrameOf(Tag tag, string target, List<(string Selector, string Declarations)> styles)
    {
        const double largeWidth = 800;
        const double largeHeight = 600;
        var style = tag["style"] ?? string.Empty;
        string[] names = [.. (tag["class"] ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries).Take(20).Select(name => $".{name}"), $"#{tag["id"]}", "iframe"];
        var rules = string.Join(';', styles.Where(rule => FrameSelector().Matches(rule.Selector).Any(m => names.Contains(m.Value, StringComparer.OrdinalIgnoreCase))).Select(rule => rule.Declarations));

        // "width: 1px; min-width: 100%" is how pages make a frame fill the screen of an iPhone
        List<string> Sizes(string name) =>
            [.. StyleSize().Matches($"{rules};{style}").Where(m => m.Groups["name"].Value.Equals(name, StringComparison.OrdinalIgnoreCase)).Select(m => m.Groups["size"].Value.Trim()), .. new[] { tag[name]?.Trim() }.OfType<string>()];
        static double Pixels(string size) => double.TryParse(size.AsSpan().TrimEnd("pxPX "), NumberStyles.Float, CultureInfo.InvariantCulture, out var pixels) ? pixels : double.NaN;
        static bool IsFull(string size) => size.StartsWith("100%", StringComparison.Ordinal) || size.StartsWith("100v", StringComparison.OrdinalIgnoreCase) || size.StartsWith("100d", StringComparison.OrdinalIgnoreCase);
        static bool IsTiny(List<string> sizes) => sizes.Exists(size => Pixels(size) <= 2) && !sizes.Exists(IsFull);
        var (width, height) = (Sizes("width"), Sizes("height"));
        return HiddenStyle().IsMatch(style) || tag["hidden"] is not null || IsTiny(width) || IsTiny(height) ? null
            : new HtmlFrame(target, tag.Name == "frame" || (width.Exists(size => IsFull(size) || Pixels(size) >= largeWidth) && height.Exists(size => IsFull(size) || Pixels(size) >= largeHeight)));
    }

    /// <summary>The rules on their own, also those in other rules. Without those for printers.</summary>
    /// <param name="withOtherScreens">Whether to read those that only count on a phone or on a very wide screen.</param>
    private static List<(string Selector, string Declarations)> RulesOf(string styles, bool withOtherScreens = true)
    {
        const int maxDepth = 50;
        var rules = new List<(string, string)>();
        var open = new Stack<(string Selector, StringBuilder Declarations, bool IsSeen)>();
        var text = WithoutTexts(styles);
        var tooDeep = 0;
        void Close()
        {
            var (selector, declarations, isSeen) = open.Pop();
            if (isSeen)
            {
                rules.Add((selector, declarations.ToString()));
            }
        }

        for (var at = 0; at < text.Length;)
        {
            var end = text.AsSpan(at).IndexOfAny('{', '}', ';') is var length and >= 0 ? at + length : text.Length;
            var piece = text[at..end];
            if (end < text.Length && text[end] == '{')
            {
                if (open.Count >= maxDepth)
                {
                    (tooDeep, at) = (tooDeep + 1, end + 1);
                    continue;
                }

                open.Push((piece, new StringBuilder(), (open.Count == 0 || open.Peek().IsSeen) && !ForPrinters().IsMatch(piece) && (withOtherScreens || !IsForOtherScreen(piece))));
            }
            else if (tooDeep > 0)
            {
                tooDeep -= end < text.Length && text[end] == '}' ? 1 : 0;
            }
            else if (open.Count > 0)
            {
                open.Peek().Declarations.Append(piece).Append(';');
                if (end < text.Length && text[end] == '}')
                {
                    Close();
                }
            }

            at = end + 1;
        }

        // A browser closes what is still open
        while (open.Count > 0)
        {
            Close();
        }

        return rules;
    }

    /// <summary>Whether each of the screens in a list is another one. With "not", a rule can count on this one as well.</summary>
    private static bool IsForOtherScreen(string selector) => selector.Split(',').All(screen => ForOtherScreens().IsMatch(screen) && !screen.Contains("not ", StringComparison.OrdinalIgnoreCase));

    [GeneratedRegex(@"\bmax-(?:device-)?width\s{0,5}:\s{0,5}\d{1,3}(?!\d)|\bmin-(?:device-)?width\s{0,5}:\s{0,5}(?:[2-9]\d{3}|\d{5})|\bprefers-color-scheme\s{0,5}:\s{0,5}dark\b|\bprefers-contrast\s{0,5}:\s{0,5}(?:more|less|custom|high|forced)\b|\bforced-colors\s{0,5}:\s{0,5}active\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ForOtherScreens();

    /// <summary>Without comments, and without texts, in which the signs of a comment and brackets mean nothing.</summary>
    private static string WithoutTexts(string styles)
    {
        var result = new StringBuilder(styles.Length);
        for (var at = 0; at < styles.Length; at++)
        {
            var sign = styles[at];
            if (sign == '\\')
            {
                at++;
            }
            else if (sign is '"' or '\'')
            {
                // Ends with the line at the latest
                for (at++; at < styles.Length && styles[at] != sign && styles[at] != '\n'; at++)
                {
                    at += styles[at] == '\\' ? 1 : 0;
                }

                result.Append(' ');
            }
            else if (sign == '/' && at + 1 < styles.Length && styles[at + 1] == '*')
            {
                at = styles.IndexOf("*/", at + 2, StringComparison.Ordinal) is var end and >= 0 ? end + 1 : styles.Length;
                result.Append(' ');
            }
            else
            {
                result.Append(sign);
            }
        }

        return result.ToString();
    }

    [GeneratedRegex(@"^\s*@media\s+(?:only\s+)?print\b[^,]*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ForPrinters();

    [GeneratedRegex(@"(?<![\w\-])(?:min-)?(?<name>width|height)\s{0,20}:\s{0,20}(?<size>[\d.]{1,20}\s{0,5}(?:%|[a-z]{0,4}))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StyleSize();

    [GeneratedRegex(@"[.#]?[\w\-]{1,100}", RegexOptions.CultureInvariant)]
    private static partial Regex FrameSelector();

    [GeneratedRegex(@"display\s{0,20}:\s{0,20}none|visibility\s{0,20}:\s{0,20}hidden", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HiddenStyle();

    [GeneratedRegex(@"[ \t]{0,100}[\r\n][ \t\r\n]{0,1000}", RegexOptions.CultureInvariant)]
    private static partial Regex LineBreakInSource();

    /// <summary>The words of a text on one line, without characters that do not show.</summary>
    private static string Words(string text) =>
        string.Join(' ', string.Concat(ReadableText.InOrder(text).Where(ch => char.GetUnicodeCategory(ch) != UnicodeCategory.Format).Select(ch => EmailParser.IsVisible(ch) ? ch : ' ')).Split(' ', StringSplitOptions.RemoveEmptyEntries));

    /// <summary>Also decodes the names that HTML 5 added for characters of an address, which .NET does not know.</summary>
    internal static string Decode(string value) => !value.Contains('&') ? value : WebUtility.HtmlDecode(UnfinishedNumber().Replace(value, "$0;")
        .Replace("&colon;", ":").Replace("&sol;", "/").Replace("&period;", ".").Replace("&quest;", "?").Replace("&equals;", "=")
        .Replace("&commat;", "@").Replace("&percnt;", "%").Replace("&num;", "#").Replace("&Tab;", "").Replace("&NewLine;", ""));

    [GeneratedRegex(@"\b(?:display ?: ?none|visibility ?: ?hidden|mso-hide ?: ?all|(?:font-size|opacity|max-width|max-height) ?: ?0(?![.\d]*[1-9]))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HidingStyle();

    /// <param name="Name">In lower case, with a leading slash for a closing tag.</param>
    private sealed partial record Tag(string Name, IReadOnlyDictionary<string, string> Attributes)
    {
        private static readonly FrozenSet<string> Wanted = FrozenSet.ToFrozenSet(["href", "src", "background", "xlink:href", "data", "poster", "lowsrc", "dynsrc", "codebase", "archive", "manifest", "srcset", "imagesrcset", "style", "srcdoc", "formaction", "action", "content", "type", "http-equiv", "name", "id", "placeholder", "aria-label", "autocomplete", "hidden", "rel", "property", "bgcolor", "colspan", "width", "height", "class", "color", "media", "x", "y", "d", "points", "fill", "fill-rule", "stroke", "stroke-width"], StringComparer.OrdinalIgnoreCase);

        public string? this[string attribute] => Attributes.GetValueOrDefault(attribute);

        public bool IsAlwaysEmpty => Name is "img" or "br" or "hr" or "input" or "wbr" or "area" or "base" or "col" or "embed" or "link" or "meta" or "param" or "source" or "track";

        public bool IsHidden => Attributes.ContainsKey("hidden") || (this["style"] is { } style && HidingStyle().IsMatch(style));

        /// <summary>What an element does, when it is written with numbers for letters.</summary>
        public List<string> Scripts { get; } = [];

        /// <summary>Also a field that is for a password by its name only. It shows what is entered, or a style hides it.</summary>
        public bool IsForPassword => this["type"]?.Trim().ToLowerInvariant() is var type &&
            (type == "password" || (type is null or "" or "text" or "tel" &&
                (this["autocomplete"]?.Contains("-password", StringComparison.OrdinalIgnoreCase) == true ||
                 PasswordName().IsMatch(this["name"] ?? string.Empty) || PasswordName().IsMatch(this["id"] ?? string.Empty) ||
                 PasswordLabel().IsMatch(this["placeholder"] ?? string.Empty) || PasswordLabel().IsMatch(this["aria-label"] ?? string.Empty))));

        /// <summary>What a browser or a mail client loads without a click.</summary>
        public IEnumerable<string> LoadedAddresses => Attributes.SelectMany(a => a.Key switch
        {
            "href" or "xlink:href" when Name is "a" or "area" => [],
            "href" or "src" or "background" or "xlink:href" or "data" or "poster" or "lowsrc" or "dynsrc" or "codebase" or "archive" or "manifest" => [a.Value],

            // Several pictures for different screens, each with its size
            "srcset" or "imagesrcset" => a.Value.Split(',').Select(picture => picture.TrimStart().Split(' ', 2)[0]),
            _ => (IEnumerable<string>)[]
        });

        /// <summary>Reads a tag by the rules of the HTML standard, because attackers rely on filters that read it differently.</summary>
        public static Tag Read(string html, int start, out int next)
        {
            var attributes = new Dictionary<string, string>(StringComparer.Ordinal);
            var scripts = new List<string>();
            if (string.CompareOrdinal(html, start, "!--", 0, 3) == 0)
            {
                // Outlook shows what is in some comments, so their content is read like the rest
                next = start + 3;
                return new Tag("!--", attributes);
            }

            var position = start;
            bool At(params ReadOnlySpan<char> characters) => position < html.Length && characters.Contains(html[position]);
            bool AtSpace() => position < html.Length && char.IsWhiteSpace(html[position]);
            void SkipSpace()
            {
                while (AtSpace())
                {
                    position++;
                }
            }

            position += At('/') ? 1 : 0;
            while (position < html.Length && !AtSpace() && !At('/', '>'))
            {
                position++;
            }

            var tagName = html[start..position].ToLowerInvariant();
            while (true)
            {
                while (AtSpace() || At('/'))
                {
                    position++;
                }

                if (position >= html.Length || At('>'))
                {
                    next = Math.Min(position + 1, html.Length);
                    var tag = new Tag(tagName, attributes);
                    tag.Scripts.AddRange(scripts);
                    return tag;
                }

                // An equals sign without a name in front of it is the first character of a name
                var nameStart = position++;
                while (position < html.Length && !AtSpace() && !At('/', '>', '='))
                {
                    position++;
                }

                var name = html.AsSpan(nameStart, position - nameStart);
                SkipSpace();
                if (!At('='))
                {
                    if (name.Equals("hidden", StringComparison.OrdinalIgnoreCase))
                    {
                        attributes.TryAdd("hidden", string.Empty);
                    }

                    continue;
                }

                position++;
                SkipSpace();
                int valueStart, valueEnd;
                if (At('"', '\''))
                {
                    valueStart = position + 1;
                    valueEnd = html.IndexOf(html[position], valueStart);
                    valueEnd = valueEnd < 0 ? html.Length : valueEnd;
                    position = Math.Min(valueEnd + 1, html.Length);
                }
                else
                {
                    valueStart = position;
                    while (position < html.Length && !AtSpace() && !At('>'))
                    {
                        position++;
                    }

                    valueEnd = position;
                }

                if (name.Length <= 12 && name.ToString().ToLowerInvariant() is var key && Wanted.Contains(key))
                {
                    attributes.TryAdd(key, Decode(html[valueStart..valueEnd]));
                }

                // "onerror" and the like, and links that are a script
                if (html.AsSpan(valueStart, valueEnd - valueStart).Contains('&') && Decode(html[valueStart..valueEnd]) is var value &&
                    (name.StartsWith("on", StringComparison.OrdinalIgnoreCase) || ScriptAddress().IsMatch(value)))
                {
                    scripts.Add(value);
                }
            }
        }

        [GeneratedRegex(@"^(?:user|login|e?mail|account)?[_\-.]?(?:password|passwd|passwort|passcode|pass|pwd|pword|kennwort|senha|contrase(?:n|\u00F1)a)[0-9]?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
        private static partial Regex PasswordName();

        [GeneratedRegex(@"^\W*(?:(?:enter|type|your|the|e-?mail|account|current|ihr|votre)\s+){0,4}(?:password|passwort|passcode|kennwort|mot de passe|contrase\u00F1a|senha|wachtwoord)\W*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
        private static partial Regex PasswordLabel();

        [GeneratedRegex(@"^\s*(?:java|vb)script:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
        private static partial Regex ScriptAddress();
    }
}
