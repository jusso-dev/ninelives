using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// The same for two people who got the same email: text, links, pictures and attachments, apart from the name of the person who
/// has reported it and harmless per-recipient tracking parameters on ordinary links.
/// </summary>
internal static partial class EmailFingerprint
{
    private static readonly HashSet<string> CommonWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "the", "and", "for", "you", "your", "mail", "team", "info", "help", "admin", "support",
        "sales", "billing", "office", "service", "noreply", "security", "payroll", "finance",
        "account", "alert", "alerts", "report", "reports", "phishing", "desk", "user", "staff",
        "group", "ops", "corp", "company", "org", "com", "net", "edu", "gov", "from", "with",
        "this", "that", "have", "not", "are", "was", "all", "new", "one", "out", "use", "can",
        "day", "get", "has", "now", "see", "way", "who",
        "it", "in", "to", "on", "at", "is", "an", "as", "by", "do", "go", "he", "if", "me",
        "my", "no", "of", "ok", "or", "so", "up", "us", "we", "am", "be", "hr", "id", "pr", "qa"
    };

    // Common English word/name homonyms: skipped in general prose so body text stays intact,
    // but still normalized when immediately following a greeting (e.g. "Hello Will,").
    private static readonly HashSet<string> HomonymNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "will", "may", "mark", "bill", "grant", "grace", "rose", "march", "april", "june", "august",
        "hope", "rich", "chase", "cash", "frank", "long", "page", "park", "pat", "art", "rob",
        "don", "sue", "ray", "green", "white", "black", "brown", "gray", "grey", "king", "young",
        "short", "small", "hall", "hill", "wood", "stone", "cook", "price", "bell", "field", "love",
        "west", "east", "north", "south", "sharp", "smart", "strong", "sweet", "wall", "wise"
    };

    /// <param name="reporter">The address of the person who has reported the email. Its sender does not choose who does.</param>
    /// <param name="reporterName">Optional display name of the reporter from the outer report wrapper, never from attacker-controlled headers.</param>
    /// <param name="greetingOnlyDisplayName">When true (e.g. Defender:ProtectedDomains is unset), normalize <paramref name="reporterName"/> only immediately after a greeting word so an unverified external sender cannot scrub arbitrary prose.</param>
    /// <returns>Null for an email that cannot be compared, because something of it was not read or it is very long.</returns>
    public static string? Of(ParsedEmail email, string shown, IReadOnlyList<HtmlLink> links, string? reporter, string? reporterName = null, bool greetingOnlyDisplayName = false)
    {
        const int maxText = 4_000_000;
        if (email.Html.Length + email.PlainText.Length > maxText || email.IsIncomplete || email.IsContradictory || email.HasUnrecognizedEncoding || email.RichText is not null || email.Unread is { Count: > 0 } || email.Attachments.Any(a => a.Message is not null || a.Object is not null))
        {
            return null;
        }

        var names = NamesOf(reporter, greetingOnlyDisplayName ? null : reporterName);
        var greetingNames = GreetingNamesOf(reporter, reporterName, includeSafeDisplayName: greetingOnlyDisplayName);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        void Add(ReadOnlySpan<byte> bytes) => hash.AppendData(SHA256.HashData(bytes));
        string ScrubProse(string prose)
        {
            if (greetingNames is not null)
            {
                prose = greetingNames.Replace(prose, "\u00A4");
            }

            return names is not null ? names.Replace(prose, "\u00A4") : prose;
        }

        // Apply name scrubbing ONLY to non-URL prose so display-name tokens never alter URL destination hosts.
        void AddTextWithLinks(string text)
        {
            var sb = new StringBuilder(text.Length);
            var pos = 0;
            foreach (Match m in Address().Matches(text))
            {
                if (m.Index > pos)
                {
                    sb.Append(ScrubProse(text[pos..m.Index]));
                }

                sb.Append(NormalizeLink(m.Value, reporter));
                pos = m.Index + m.Length;
            }

            if (pos < text.Length)
            {
                sb.Append(ScrubProse(text[pos..]));
            }

            Add(Encoding.UTF8.GetBytes(Blanks().Replace(sb.ToString(), " ")));
        }

        foreach (var text in (string[])[email.Subject, shown, email.PlainText])
        {
            AddTextWithLinks(text);
        }

        foreach (var link in links)
        {
            var normalizedTarget = NormalizeLink(link.Target, reporter);
            Add(Encoding.UTF8.GetBytes(Blanks().Replace(normalizedTarget, " ")));
            AddTextWithLinks(link.FullText ?? link.Text);
        }

        foreach (Match picture in Picture().Matches(email.Html))
        {
            var normalizedPic = NormalizeLink(picture.Groups[1].Value, reporter);
            Add(Encoding.UTF8.GetBytes(Blanks().Replace(normalizedPic, " ")));
        }

        // Hash inline <svg> blocks (nesting- and quote-aware; fails closed with null if overflowed or unclosed) and
        // active HTML elements (<form>, <iframe>, <object>, <embed>, <meta>, <base>) with URL normalization preserved
        // so harmless tracking params still group while SVG/form/iframe smuggling stays distinct.
        if (!TryExtractInlineSvgs(email.Html, out var svgs))
        {
            return null;
        }

        foreach (var visual in svgs)
        {
            Add(Encoding.UTF8.GetBytes(Blanks().Replace(visual, " ")));
        }

        if (!TryExtractActiveHtmlTags(email.Html, out var activeTags))
        {
            return null;
        }

        foreach (var active in activeTags)
        {
            var normalizedTag = Address().Replace(active, m => NormalizeLink(m.Value, reporter));
            Add(Encoding.UTF8.GetBytes(Blanks().Replace(normalizedTag, " ")));
        }

        foreach (var attachment in email.Attachments)
        {
            Add(Encoding.UTF8.GetBytes(Blanks().Replace(ScrubProse(attachment.Name), " ")));
            Add(attachment.Content);
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    /// <summary>
    /// Normalizes a link without ever mutating its destination host with display-name tokens: strips harmless tracking
    /// queries/fragments on ordinary sites via <see cref="PlaceOf"/>, and if the tail is retained only scrubs the exact
    /// reporter email address outside the host/authority.
    /// </summary>
    private static string NormalizeLink(string address, string? reporterAddress)
    {
        var placed = PlaceOf(address, reporterAddress);
        if (reporterAddress is not { Length: > 0 } || !Uri.TryCreate(placed, UriKind.Absolute, out var uri))
        {
            return placed;
        }

        var authorityEnd = uri.GetLeftPart(UriPartial.Authority).Length;
        if (authorityEnd >= placed.Length)
        {
            return placed;
        }

        var rest = placed[authorityEnd..].Replace(reporterAddress, "\u00A4", StringComparison.OrdinalIgnoreCase);
        return string.Concat(placed.AsSpan(0, authorityEnd), rest);
    }

    /// <summary>
    /// Strips harmless per-recipient tracking queries/fragments on ordinary sites so one campaign groups together,
    /// while preserving the full URL whenever the query or fragment carries a redirect target, embedded URL, path, IP, or
    /// domain/file value (preventing open-redirect or fragment smuggling into a harmless group).
    /// </summary>
    private static string PlaceOf(string address, string? reporterAddress)
    {
        // Filters replace links by their own, which name the recipient
        address = LinkWrappers.Unwrap(address);
        if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("http" or "https") ||
            WellKnownDomains.PlaceOf(uri) != uri.SafeHost())
        {
            return address;
        }

        var tail = $"{uri.Query}{uri.Fragment}";
        if (tail.Length > 0 && HasNavigationTarget(tail, reporterAddress))
        {
            return address;
        }

        return uri.GetLeftPart(UriPartial.Path);
    }

    private static bool HasNavigationTarget(string tail, string? reporterAddress)
    {
        // Fail closed on oversized query/fragment tails so padding cannot bypass percent-decoding.
        if (tail.Length > 8192)
        {
            return true;
        }

        static string StripReporterEmail(string value, string? email) => ReplaceCompleteAddress(value, email);

        var current = tail;
        for (var pass = 0; pass < 3; pass++)
        {
            var sanitized = StripReporterEmail(current, reporterAddress);
            var collapsed = ControlSpace().Replace(sanitized, string.Empty);
            if (NavigationParamName().IsMatch(collapsed) || EmbeddedTarget().IsMatch(collapsed) || ContainsEncodedTarget(collapsed, reporterAddress))
            {
                // If an earlier pass only matched because the reporter's own email was percent-encoded (e.g. %40),
                // decode once before deciding so ?u=user%40contoso.example still collapses while real targets stay kept.
                if (pass < 2 && current.Contains('%', StringComparison.Ordinal))
                {
                    var decoded = SafePercentDecode(current);
                    if (!string.Equals(decoded, current, StringComparison.Ordinal))
                    {
                        current = decoded;
                        continue;
                    }
                }

                return true;
            }

            if (!current.Contains('%', StringComparison.Ordinal))
            {
                break;
            }

            var next = SafePercentDecode(current);
            if (string.Equals(next, current, StringComparison.Ordinal))
            {
                break;
            }

            // Fail closed on triple+ percent-encoded tails that keep changing after two decode passes.
            if (pass == 2)
            {
                return true;
            }

            current = next;
        }

        return false;
    }

    private static string SafePercentDecode(string value)
    {
        var sb = new StringBuilder(value.Length);
        var utf8Bytes = new List<byte>();
        void FlushUtf8()
        {
            if (utf8Bytes.Count == 0)
            {
                return;
            }

            foreach (var ch in Encoding.UTF8.GetString([.. utf8Bytes]))
            {
                if (!char.IsControl(ch) || ch is '\t' or '\n' or '\r')
                {
                    sb.Append(ch);
                }
            }

            utf8Bytes.Clear();
        }

        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '%' && i + 2 < value.Length &&
                TryHex(value[i + 1], out var hi) && TryHex(value[i + 2], out var lo))
            {
                utf8Bytes.Add((byte)((hi << 4) | lo));
                i += 2;
                continue;
            }

            FlushUtf8();
            sb.Append(value[i]);
        }

        FlushUtf8();
        return sb.ToString();
    }

    private static bool TryHex(char c, out int value)
    {
        if (c is >= '0' and <= '9') { value = c - '0'; return true; }
        if (c is >= 'a' and <= 'f') { value = c - 'a' + 10; return true; }
        if (c is >= 'A' and <= 'F') { value = c - 'A' + 10; return true; }
        value = 0;
        return false;
    }

    private static Regex? NamesOf(string? address, string? displayName)
    {
        if (address is not { Length: > 0 } && displayName is not { Length: > 0 })
        {
            return null;
        }

        var tokens = new List<string>();
        if (address is { Length: > 0 })
        {
            tokens.Add(address);
            var localPart = address[..Math.Max(0, address.LastIndexOf('@'))];
            foreach (Match m in NameWord().Matches(localPart))
            {
                if (!CommonWords.Contains(m.Value) && !HomonymNames.Contains(m.Value))
                {
                    tokens.Add(m.Value);
                }
            }
        }

        if (displayName is { Length: > 0 })
        {
            var words = NameWord().Matches(displayName).Select(m => m.Value).ToList();
            if (TryGetSafeDisplayPhrase(displayName, words) is { } safePhrase)
            {
                tokens.Add(safePhrase);
            }

            foreach (var word in words)
            {
                if (!CommonWords.Contains(word) && !HomonymNames.Contains(word))
                {
                    tokens.Add(word);
                }
            }
        }

        var parts = tokens
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(p => p.Length)
            .Take(12)
            .ToList();
        return parts.Count == 0
            ? null
            : new Regex($@"(?<![\p{{L}}\p{{N}}])(?:{string.Join('|', parts.Select(Regex.Escape))})(?![\p{{L}}\p{{N}}])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    /// <summary>Normalizes personal/family name homonyms (e.g. "Will", "May") and safe full display names strictly immediately after a greeting word so "Hello Jane Smith,", "Hello Will Jones,", and "Hello Employee 001," produce the same placeholder.</summary>
    private static Regex? GreetingNamesOf(string? address, string? displayName, bool includeSafeDisplayName = false)
    {
        var candidates = new List<string>();
        if (address is { Length: > 0 })
        {
            var localPart = address[..Math.Max(0, address.LastIndexOf('@'))];
            foreach (Match m in NameWord().Matches(localPart))
            {
                if (HomonymNames.Contains(m.Value))
                {
                    candidates.Add(m.Value);
                }
            }
        }

        if (displayName is { Length: > 0 })
        {
            var words = NameWord().Matches(displayName).Select(m => m.Value).ToList();
            // Always normalize a safe full display phrase right after a greeting first so names containing
            // a homonym (e.g. "Hello Will Jones,") collapse to one placeholder just like "Hello Jane Smith,".
            if (TryGetSafeDisplayPhrase(displayName, words) is { } safePhrase)
            {
                candidates.Add(safePhrase);
            }

            if (includeSafeDisplayName)
            {
                foreach (var word in words)
                {
                    if (!CommonWords.Contains(word))
                    {
                        candidates.Add(word);
                    }
                }
            }
            else
            {
                foreach (var word in words)
                {
                    if (HomonymNames.Contains(word))
                    {
                        candidates.Add(word);
                    }
                }
            }
        }

        var homonyms = candidates
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(p => p.Length)
            .Take(8)
            .ToList();
        return homonyms.Count == 0
            ? null
            : new Regex($@"(?<=\b(?:hi|hello|dear|hey|attn|attention|welcome|greetings)[\s,:-]{{1,4}})(?:{string.Join('|', homonyms.Select(Regex.Escape))})(?![\p{{L}}\p{{N}}])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    /// <summary>
    /// Accepts a short personal display name (e.g. "Alice Smith", "Will Jones", "Employee 001", "J. Smith") only when
    /// it contains &lt;= 4 tokens, &lt;= 40 chars, no URL/phone/sentence punctuation, no protected common words
    /// (so "Payroll Operations" / "Security Operations" never strip "Payroll" or "Security"), and at least one
    /// distinctive non-common word.
    /// </summary>
    private static string? TryGetSafeDisplayPhrase(string displayName, IReadOnlyList<string> words)
    {
        var trimmed = displayName.Trim();
        var hasDistinctiveWord = words.Any(w => !CommonWords.Contains(w) && !HomonymNames.Contains(w));
        if (!hasDistinctiveWord || words.Any(CommonWords.Contains) || trimmed.Length is < 4 or > 40)
        {
            return null;
        }

        var parts = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length is 0 or > 4)
        {
            return null;
        }

        // Reject phone numbers, URLs, or sentence punctuation; allow '.' only on a single-letter initial (e.g. "J.").
        foreach (var part in parts)
        {
            if (part.Any(c => !char.IsLetterOrDigit(c) && c is not ('\'' or '.' or '-')))
            {
                return null;
            }

            if (part.Contains('.') && !(part.Length == 2 && char.IsLetter(part[0]) && part[1] == '.'))
            {
                return null;
            }
        }

        // Reject strings with long digit runs (>= 5 consecutive digits, e.g. phone/account numbers).
        var digitRun = 0;
        foreach (var ch in trimmed)
        {
            if (char.IsDigit(ch))
            {
                if (++digitRun >= 5)
                {
                    return null;
                }
            }
            else if (ch != '-')
            {
                digitRun = 0;
            }
        }

        return string.Join(' ', parts);
    }

    private static readonly string[] ActiveTagNames = ["form", "iframe", "object", "embed", "meta", "base"];

    /// <summary>
    /// Extracts top-level inline <c>&lt;svg&gt;...&lt;/svg&gt;</c> blocks with nesting and quote awareness.
    /// Returns <see langword="false"/> (fail-closed <see langword="null"/> fingerprint) if more than 64 top-level SVGs
    /// appear or an SVG block is unclosed/malformed so differing drawings can never collapse into one campaign.
    /// </summary>
    private static bool TryExtractInlineSvgs(string html, out List<string> svgs)
    {
        const int maxSvgs = 64;
        svgs = [];
        var pos = 0;
        while (pos < html.Length)
        {
            var lt = html.IndexOf('<', pos);
            if (lt < 0 || lt + 4 > html.Length)
            {
                break;
            }

            if (!IsSvgOpenTag(html, lt))
            {
                pos = lt + 1;
                continue;
            }

            if (svgs.Count >= maxSvgs)
            {
                return false;
            }

            var blockStart = lt;
            var depth = 0;
            var i = lt;
            while (i < html.Length)
            {
                var nextLt = html.IndexOf('<', i);
                if (nextLt < 0)
                {
                    return false;
                }

                if (IsSvgOpenTag(html, nextLt))
                {
                    var tagEnd = FindTagEnd(html, nextLt + 4, out var selfClosing);
                    if (tagEnd < 0)
                    {
                        return false;
                    }

                    if (!selfClosing)
                    {
                        depth++;
                    }

                    i = tagEnd;
                    if (depth == 0)
                    {
                        svgs.Add(html[blockStart..i]);
                        pos = i;
                        break;
                    }

                    continue;
                }

                if (IsSvgCloseTag(html, nextLt, out var closeEnd))
                {
                    depth--;
                    i = closeEnd;
                    if (depth <= 0)
                    {
                        svgs.Add(html[blockStart..i]);
                        pos = i;
                        break;
                    }

                    continue;
                }

                // Skip any other tag respecting quoted attribute values so "</svg>" inside an attribute is ignored.
                var otherEnd = FindTagEnd(html, nextLt + 1, out _);
                i = otherEnd > nextLt ? otherEnd : nextLt + 1;
            }

            if (depth > 0)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsSvgOpenTag(string html, int lt) =>
        lt + 4 <= html.Length &&
        html.AsSpan(lt, 4).Equals("<svg", StringComparison.OrdinalIgnoreCase) &&
        (lt + 4 == html.Length || html[lt + 4] is ' ' or '\t' or '\r' or '\n' or '\f' or '>' or '/');

    private static bool IsSvgCloseTag(string html, int lt, out int closeEnd)
    {
        closeEnd = -1;
        if (lt + 5 > html.Length || !html.AsSpan(lt, 5).Equals("</svg", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var j = lt + 5;
        while (j < html.Length && html[j] is ' ' or '\t' or '\r' or '\n' or '\f')
        {
            j++;
        }

        if (j < html.Length && html[j] == '>')
        {
            closeEnd = j + 1;
            return true;
        }

        return false;
    }

    private static int FindTagEnd(string html, int start, out bool selfClosing)
    {
        selfClosing = false;
        var quote = '\0';
        var lastNonSpace = '\0';
        for (var i = start; i < html.Length; i++)
        {
            var ch = html[i];
            if (quote != '\0')
            {
                if (ch == quote)
                {
                    quote = '\0';
                }

                continue;
            }

            if (ch is '"' or '\'')
            {
                quote = ch;
                continue;
            }

            if (ch == '>')
            {
                selfClosing = lastNonSpace == '/';
                return i + 1;
            }

            if (!char.IsWhiteSpace(ch))
            {
                lastNonSpace = ch;
            }
        }

        return -1;
    }

    /// <summary>Quote-aware linear scan for active HTML opening tags; returns <see langword="false"/> if more than 128 appear.</summary>
    private static bool TryExtractActiveHtmlTags(string html, out List<string> tags)
    {
        const int maxTags = 128;
        const int maxTagHashLength = 8192;
        tags = [];
        var pos = 0;
        while (pos < html.Length)
        {
            var lt = html.IndexOf('<', pos);
            if (lt < 0 || lt + 2 >= html.Length)
            {
                break;
            }

            var matchedName = MatchActiveTagName(html, lt + 1);
            if (matchedName is null)
            {
                pos = lt + 1;
                continue;
            }

            if (tags.Count >= maxTags)
            {
                return false;
            }

            var tagEnd = FindTagEnd(html, lt + 1 + matchedName.Length, out _);
            var end = tagEnd >= 0 ? tagEnd : html.Length;
            var tagLen = end - lt;
            tags.Add(tagLen <= maxTagHashLength
                ? html[lt..end]
                : $"{html.Substring(lt, maxTagHashLength)}|{tagLen}|{html.Substring(end - Math.Min(512, tagLen), Math.Min(512, tagLen))}");
            pos = end;
        }

        return true;
    }

    private static string? MatchActiveTagName(string html, int offset)
    {
        foreach (var name in ActiveTagNames)
        {
            if (offset + name.Length <= html.Length &&
                html.AsSpan(offset, name.Length).Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                var after = offset + name.Length;
                if (after == html.Length || html[after] is ' ' or '\t' or '\r' or '\n' or '\f' or '>' or '/')
                {
                    return name;
                }
            }
        }

        return null;
    }

    private static bool ContainsEncodedTarget(string text, string? reporterAddress)
    {
        foreach (Match match in Base64Candidate().Matches(text))
        {
            var token = match.Value;
            if (token.Length > 2048)
            {
                return true;
            }

            if (TryDecodeBase64Utf8(token, out var decoded))
            {
                var scrubbed = ReplaceCompleteAddress(decoded, reporterAddress);
                if (EmbeddedTarget().IsMatch(scrubbed))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>Replaces only complete occurrences of <paramref name="reporterAddress"/> so a suffix inside a different address (e.g. "notalice@corp.example") is never stripped.</summary>
    private static string ReplaceCompleteAddress(string text, string? reporterAddress)
    {
        if (reporterAddress is not { Length: > 0 })
        {
            return text;
        }

        return Regex.Replace(
            text,
            $@"(?<![A-Za-z0-9._%+\-]){Regex.Escape(reporterAddress)}(?![A-Za-z0-9.\-])",
            "\u00A4",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    private static bool TryDecodeBase64Utf8(string token, out string decoded)
    {
        decoded = string.Empty;
        var normalized = token.Replace('-', '+').Replace('_', '/');
        var mod = normalized.Length % 4;
        if (mod == 1)
        {
            return false;
        }

        if (mod > 0)
        {
            normalized = normalized.PadRight(normalized.Length + (4 - mod), '=');
        }

        try
        {
            var bytes = Convert.FromBase64String(normalized);
            if (bytes.Length < 6)
            {
                return false;
            }

            decoded = Encoding.UTF8.GetString(bytes);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    [GeneratedRegex(@"\p{L}[\p{L}\p{N}]+", RegexOptions.CultureInvariant)]
    private static partial Regex NameWord();

    [GeneratedRegex(@"[\t\r\n]+", RegexOptions.CultureInvariant)]
    private static partial Regex ControlSpace();

    [GeneratedRegex(@"(?:^|[?&#])(?:url|uri|redir|redirect|redirect_uri|redirect_url|next|continue|return|return_to|returnurl|ret|goto|target|dest|destination|to|link|href|callback|forward|out|page|action|mode|client_id)=", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NavigationParamName();

    [GeneratedRegex(@"[A-Za-z0-9+/_-]{12,}={0,2}", RegexOptions.CultureInvariant)]
    private static partial Regex Base64Candidate();

    [GeneratedRegex(@"(?:://|(?<![A-Za-z0-9])//|[/\\]|(?:^|[?&#=])[\s+]*[A-Za-z][A-Za-z0-9+.-]{1,31}\s*:|\b\d{1,3}(?:\.\d{1,3}){3}\b|\[[0-9A-Fa-f:]{2,}\]|(?<![\p{L}\p{N}])[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.[\p{L}]{2,}(?![\p{L}\p{N}]))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EmbeddedTarget();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex Blanks();

    [GeneratedRegex(@"\bhttps?://[^\s<>""']{1,20000}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Address();

    /// <summary>In the page or on a server. The address of a link can have a parameter with the same name.</summary>
    [GeneratedRegex(@"(?:(?<=[\s""'/])(?:src|background|srcset)\s{0,5}=|\burl\s{0,5}\()\s{0,5}[""']?([^""'\s)>]{1,2000000})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Picture();
}
