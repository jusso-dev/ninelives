using System.Collections.Frozen;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <param name="Target">Where the link goes, resolved against the base address of the page.</param>
/// <param name="Text">What the reader sees.</param>
internal sealed record HtmlLink(string Target, string Text);

/// <param name="Text">The text outside links. Link texts are left out, because a deceptive one names an innocent site.</param>
/// <param name="HasMoreLinks">There are more links than are read, or it is not known where they lead.</param>
/// <param name="Shares">Files on other computers that the page loads.</param>
/// <param name="Refresh">Where the page sends its visitor after at most a few seconds.</param>
internal sealed record HtmlContents(
    string Text, IReadOnlyList<HtmlLink> Links, string Title, bool AsksForPassword, IReadOnlyList<string> FormTargets, string? Refresh, IReadOnlyList<string> Shares, bool HasMoreLinks = false);

/// <summary>Reads the links and text of an HTML document in one pass, the way a browser or mail client reads them.</summary>
internal static partial class HtmlReader
{
    private const int MaxLinks = 2000;
    private const int MaxLinkText = 500;
    private const int MaxShares = 2000;

    // It becomes a part of every link, so a long one would multiply the size of the page
    private const int MaxBaseAddress = 2048;

    public static HtmlContents Read(string html)
    {
        var text = new StringBuilder();
        var linkText = new StringBuilder();
        var links = new List<HtmlLink>();
        var title = new StringBuilder();
        var formTargets = new List<string>();
        var shares = new List<string>();
        var inTitle = false;
        var asksForPassword = false;
        var inNoScript = false;
        var hasMoreLinks = false;
        string? refresh = null;
        Uri? baseAddress = null;
        string? openLink = null;
        var styles = new StringBuilder();
        var styleEnd = 0;

        void CloseLink()
        {
            if (openLink is not null)
            {
                Add(openLink, linkText.ToString());
                openLink = null;
            }

            linkText.Clear();
        }

        // Browsers drop line breaks and tabs inside an address, which attackers use to break up a pattern
        string Resolve(string target)
        {
            var address = string.Concat(target.Where(ch => !char.IsControl(ch))).Trim();
            return address.Length > 0 && baseAddress is not null && Uri.TryCreate(baseAddress, address, out var resolved) ? resolved.AbsoluteUri : address;
        }

        void Add(string target, string shown)
        {
            if (links.Count >= MaxLinks)
            {
                hasMoreLinks |= !string.IsNullOrWhiteSpace(target);
            }
            else if (Resolve(target) is { Length: > 0 } address)
            {
                links.Add(new HtmlLink(address, Words(shown)));
            }
        }

        for (var position = 0; position < html.Length;)
        {
            var tagStart = html.IndexOf('<', position);
            var runEnd = tagStart < 0 ? html.Length : tagStart;
            if (runEnd > position)
            {
                var run = Decode(html[position..runEnd]);
                if (inTitle && title.Length < MaxLinkText)
                {
                    title.Append(run);
                }
                else if (openLink is null)
                {
                    text.Append(run);
                }
                else if (linkText.Length < MaxLinkText)
                {
                    linkText.Append(run);
                }
            }

            if (tagStart < 0)
            {
                break;
            }

            var tag = Tag.Read(html, tagStart + 1, out position);
            hasMoreLinks |= shares.Count >= MaxShares;
            shares.AddRange(tag.LoadedAddresses.Where(a => shares.Count < MaxShares && NetworkShare.IsShare(a, isPage: true)));
            styles.Append(tag["style"]).Append('\n');
            switch (tag.Name)
            {
                case "a" or "area":
                    CloseLink();
                    openLink = tag["href"];
                    break;
                case "/a":
                    CloseLink();
                    break;
                case "base" when tag["href"] is { Length: > MaxBaseAddress }:
                    hasMoreLinks = true;
                    break;
                case "base" when Uri.TryCreate(tag["href"], UriKind.Absolute, out var address):
                    baseAddress ??= address;
                    break;
                case "title" or "/title":
                    // Only the first one is the title of the page. Drawings inside the page have titles as well.
                    inTitle = tag.Name == "title" && title.Length == 0;
                    break;
                case "input":
                    asksForPassword |= string.Equals(tag["type"]?.Trim(), "password", StringComparison.OrdinalIgnoreCase);
                    break;
                case "form":
                    Add(tag["action"] ?? string.Empty, string.Empty);
                    if (tag["action"] is { Length: > 0 } action && formTargets.Count < MaxLinks)
                    {
                        formTargets.Add(Resolve(action));
                    }

                    break;
                case "iframe" or "script" or "frame":
                    Add(tag["src"] ?? string.Empty, string.Empty);
                    break;
                case "meta" when tag["content"] is { } content && content.IndexOf("url=", StringComparison.OrdinalIgnoreCase) is var url and >= 0:
                    var destination = content[(url + 4)..].Trim('\'', '"', ' ');
                    Add(destination, string.Empty);
                    shares.AddRange(NetworkShare.IsShare(destination, isPage: true) ? [destination] : []);
                    if (string.Equals(tag["http-equiv"]?.Trim(), "refresh", StringComparison.OrdinalIgnoreCase) && !inNoScript)
                    {
                        refresh ??= PageInspector.ReadRefresh(content);
                    }

                    break;
                case "style" when position >= styleEnd:
                    // In a drawing, this element can end right away, so what follows is read like the rest, too
                    styleEnd = html.IndexOf("</style", position, StringComparison.OrdinalIgnoreCase) is var end and >= 0 ? end : html.Length;
                    styles.Append(html, position, styleEnd - position).Append('\n');
                    break;
                case "noscript" or "/noscript":
                    // Only for browsers without scripts, which nobody uses
                    inNoScript = tag.Name == "noscript";
                    break;
                case "br" or "p" or "/p" or "div" or "/div" or "td" or "/td" or "li" or "tr":
                    (openLink is null ? text : linkText).Append('\n');
                    break;
            }
        }

        // Scripts can write styles as well
        shares.AddRange(StyleAddress().Matches(html).Select(m => m.Groups[1].Value)
            .Concat(NetworkShare.InText().Matches(StyleEscape().Replace(styles.ToString(), ReadStyleEscape)).Select(m => m.Value))
            .Where(a => NetworkShare.IsShare(a, isPage: true)).Take(MaxShares));
        CloseLink();
        return new HtmlContents(text.ToString(), links, Words(title.ToString()), asksForPassword, formTargets, refresh, shares, hasMoreLinks);
    }

    [GeneratedRegex(@"(?:\burl\(\s*[""']?\s*|@import\s+[""']\s*)([^""')\s]{3,500})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StyleAddress();

    /// <summary>In a style, a backslash is followed by the number of a character or by one that is taken as it is.</summary>
    [GeneratedRegex(@"\\(?:(?<hex>[0-9A-Fa-f]{1,6})[ \t\r\n]?|(?<sign>[^\r\n]))", RegexOptions.CultureInvariant)]
    private static partial Regex StyleEscape();

    private static string ReadStyleEscape(Match escape) =>
        !escape.Groups["hex"].Success ? escape.Groups["sign"].Value
        : int.Parse(escape.Groups["hex"].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture) is var code && Rune.IsValid(code) ? new Rune(code).ToString()
        : string.Empty;

    /// <summary>The words of a text on one line, without characters that do not show.</summary>
    private static string Words(string text) =>
        string.Join(' ', string.Concat(text.Select(ch => EmailParser.IsVisible(ch) ? ch : ' ')).Split(' ', StringSplitOptions.RemoveEmptyEntries));

    /// <summary>Also decodes the names that HTML 5 added for characters of an address, which .NET does not know.</summary>
    private static string Decode(string value) => !value.Contains('&') ? value : WebUtility.HtmlDecode(value
        .Replace("&colon;", ":").Replace("&sol;", "/").Replace("&period;", ".").Replace("&quest;", "?").Replace("&equals;", "=")
        .Replace("&commat;", "@").Replace("&percnt;", "%").Replace("&num;", "#").Replace("&Tab;", "").Replace("&NewLine;", ""));

    /// <param name="Name">In lower case, with a leading slash for a closing tag.</param>
    private sealed record Tag(string Name, IReadOnlyDictionary<string, string> Attributes)
    {
        private static readonly FrozenSet<string> Wanted = FrozenSet.ToFrozenSet(["href", "src", "background", "xlink:href", "data", "poster", "lowsrc", "dynsrc", "codebase", "archive", "manifest", "srcset", "imagesrcset", "style", "action", "content", "type", "http-equiv"], StringComparer.OrdinalIgnoreCase);

        public string? this[string attribute] => Attributes.GetValueOrDefault(attribute);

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
                    return new Tag(tagName, attributes);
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
            }
        }
    }
}
