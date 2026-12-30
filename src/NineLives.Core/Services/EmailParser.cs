using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <param name="Message">Set for a message inside an Outlook message, which is not stored as a file of its own.</param>
/// <param name="Object">Set for an embedded object, which is not stored as a file of its own either.</param>
internal sealed record EmailAttachment(string Name, byte[] Content, ParsedEmail? Message = null, CompoundFile.Storage? Object = null);

/// <param name="Headers">In order. A server adds its headers above those that the sender wrote.</param>
/// <param name="PlainText">Decoded text parts.</param>
/// <param name="Html">Decoded HTML parts.</param>
/// <param name="IsIncomplete">The email has more parts or levels than are read.</param>
/// <param name="Unread">Names of attachments whose content is somewhere else, or in a form that is not known.</param>
/// <param name="RichText">What the formatted text of an Outlook message does, when it was not made from HTML.</param>
/// <param name="ReminderSound">The file that Outlook plays when the message arrives.</param>
/// <param name="IsContradictory">A part is described in two ways, of which every mail program picks another one.</param>
/// <param name="HasUnrecognizedEncoding">A part or header named a transfer encoding or character set that is not recognised here.</param>
/// <param name="HasDirectionOverride">A header or attachment name contained Unicode bidirectional override/isolate characters used to spoof text direction.</param>
internal sealed record ParsedEmail(
    IReadOnlyList<(string Name, string Value)> Headers,
    string PlainText,
    string Html,
    IReadOnlyList<EmailAttachment> Attachments,
    bool IsIncomplete = false,
    IReadOnlyList<string>? Unread = null,
    OfficeContents? RichText = null,
    string? ReminderSound = null,
    bool IsContradictory = false,
    bool HasUnrecognizedEncoding = false,
    bool HasDirectionOverride = false)
{
    public string Header(string name) =>
        Headers.FirstOrDefault(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Value ?? string.Empty;

    /// <summary>Every line with this name. There should be one, and mail programs differ in which of several they show.</summary>
    public string All(string name, string separator = ", ") => string.Join(separator, Lines(name));

    /// <summary>The subject, or all of them.</summary>
    public string Subject => All("Subject", " / ");

    public IEnumerable<string> Lines(string name)
    {
        const int most = 10;
        return Headers.Where(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(h.Value)).Select(h => h.Value).Distinct(StringComparer.Ordinal).Take(most);
    }
}

/// <summary>
/// Reads an email in the Internet Message Format, as saved by mail clients (.eml). Attackers write these files, so every
/// step is linear in the size of the file, limits bound the nesting, and a malformed part is read as text, not dropped.
/// </summary>
internal static partial class EmailParser
{
    private const int MaxDepth = 8;
    private const int MaxParts = 200;

    // A saved page has a part for each of its pictures
    private const int MaxPartsOfPage = 1000;
    private const int MaxHeaders = 5000;
    private const int MaxHeaderLength = 8192;

    /// <summary>True for text that starts with a header block that only an email has.</summary>
    public static bool LooksLikeEmail(string start)
    {
        var headers = ReadHeaders(start, MailboxFile.StartOf(start), start.Length, out _);
        bool Has(string name) => headers.Any(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        return Has("From") && (Has("Received") || Has("Message-ID") || Has("MIME-Version") || (Has("Subject") && Has("To")));
    }

    /// <summary>
    /// True for a web page in the form of an email. Word finds one behind other headers or text as well, and what is in
    /// front of it can be of any length.
    /// </summary>
    public static bool LooksLikeWebArchive(ReadOnlySpan<byte> content)
    {
        const int maxFront = 256 * 1024;
        var front = Encoding.Latin1.GetString(content[..Math.Min(content.Length, maxFront)]);
        return MimeVersion().IsMatch(front) && MultipartType().IsMatch(front);
    }

    public static ParsedEmail ParseWebArchive(ReadOnlySpan<byte> content)
    {
        var raw = Encoding.Latin1.GetString(content);
        return Parse(raw, MultipartType().Match(raw) is { Success: true } type ? type.Index : 0, MaxPartsOfPage);
    }

    // Latin-1 keeps every byte as one character, so the structure can be read before any character set is known.
    public static ParsedEmail Parse(ReadOnlySpan<byte> content) => Parse(MailboxFile.WithoutSettings(Encoding.Latin1.GetString(content)), 0, MaxParts);

    private static ParsedEmail Parse(string raw, int start, int maxParts)
    {
        // Lines can end in the way of old computers, and nothing in front of the headers does not make them text
        raw = raw.Contains('\r', StringComparison.Ordinal) && !raw.Contains('\n', StringComparison.Ordinal) ? raw.Replace('\r', '\n') : raw;
        start = MailboxFile.StartOf(raw, start);

        var parts = new Parts(maxParts, raw.Length);
        var headers = ReadPart(raw, start, raw.Length, depth: 0, parts);
        var decodedHeaders = headers.Select(h => (h.Name, Raw: DecodeWords(h.Value, parts))).ToList();
        var rawHtml = parts.Html.ToString();
        var visibleHtml = StripHtmlComments(rawHtml);
        var hasDirectionOverride = decodedHeaders.Any(h => CaseExplainer.HasSuspiciousDirectionControl(h.Raw, allowBalancedRtlFormatting: true))
            || parts.Attachments.Any(a => CaseExplainer.HasDirectionOverride(a.Name))
            || CaseExplainer.HasSuspiciousDirectionControl(parts.PlainText.ToString(), allowBalancedRtlFormatting: true)
            || CaseExplainer.HasSuspiciousDirectionControl(visibleHtml, allowBalancedRtlFormatting: true)
            || (visibleHtml.Contains("&#", StringComparison.Ordinal) && CaseExplainer.HasSuspiciousDirectionControl(HtmlReader.Decode(visibleHtml), allowBalancedRtlFormatting: true));
        return new ParsedEmail(
            decodedHeaders.Select(h => (h.Name, OnOneLine(h.Raw))).ToList(),
            parts.PlainText.ToString(), rawHtml, parts.Attachments, parts.Count >= maxParts || parts.IsTooDeep, parts.Unread, IsContradictory: parts.IsContradictory, HasUnrecognizedEncoding: parts.HasUnrecognizedEncoding, HasDirectionOverride: hasDirectionOverride);
    }

    /// <summary>Reads headers that were already decoded to text, as Outlook stores them.</summary>
    internal static List<(string Name, string Value)> ReadHeaderText(string text) => ReadHeaderText(text, out _, out _);

    internal static List<(string Name, string Value)> ReadHeaderText(string text, out bool hasUnrecognizedEncoding) =>
        ReadHeaderText(text, out hasUnrecognizedEncoding, out _);

    internal static List<(string Name, string Value)> ReadHeaderText(string text, out bool hasUnrecognizedEncoding, out bool hasDirectionOverride)
    {
        var unrecognized = false;
        var decoded = ReadHeaders(text, 0, text.Length, out _)
            .Select(h => (h.Name, Raw: h.Value.Contains("=?", StringComparison.Ordinal) ? DecodeWords(h.Value, ref unrecognized) : h.Value))
            .ToList();
        hasUnrecognizedEncoding = unrecognized;
        hasDirectionOverride = decoded.Any(h => CaseExplainer.HasSuspiciousDirectionControl(h.Raw, allowBalancedRtlFormatting: true));
        return decoded.Select(h => (h.Name, OnOneLine(h.Raw))).ToList();
    }

    /// <summary>
    /// Decoding can bring back line breaks and hidden characters, which have no place in a subject or a name. This is what the
    /// reader of the email sees, while preserving orthographic joiners (ZWNJ/ZWJ) and harmless RTL marks (LRM/RLM/ALM) in RTL scripts.
    /// </summary>
    internal static string OnOneLine(string value)
    {
        var ordered = ReadableText.InOrder(value);
        var keepRtlMarks = CaseExplainer.ContainsRtlScript(ordered);
        var sb = new StringBuilder(ordered.Length);
        for (var i = 0; i < ordered.Length; i++)
        {
            var ch = ordered[i];
            if (ch is '\u200C' or '\u200D')
            {
                // Preserve orthographic joiners (e.g. Persian/Urdu ZWNJ in "می‌خواهم") between non-ASCII letters/marks.
                if (i > 0 && i + 1 < ordered.Length && !char.IsAscii(ordered[i - 1]) && !char.IsAscii(ordered[i + 1]))
                {
                    sb.Append(ch);
                }

                continue;
            }

            if (keepRtlMarks && ch is '\u200E' or '\u200F' or '\u061C')
            {
                sb.Append(ch);
                continue;
            }

            if (char.GetUnicodeCategory(ch) == UnicodeCategory.Format)
            {
                continue;
            }

            sb.Append(IsVisible(ch) ? ch : ' ');
        }

        return sb.ToString();
    }

    /// <summary>Removes HTML comments in linear time so hidden RTL letters in comments cannot disguise Latin BiDi spoofing.</summary>
    internal static string StripHtmlComments(string html)
    {
        if (!html.Contains("<!--", StringComparison.Ordinal))
        {
            return html;
        }

        var sb = new StringBuilder(html.Length);
        var pos = 0;
        while (pos < html.Length)
        {
            var start = html.IndexOf("<!--", pos, StringComparison.Ordinal);
            if (start < 0)
            {
                sb.Append(html, pos, html.Length - pos);
                break;
            }

            sb.Append(html, pos, start - pos);
            var end = html.IndexOf("-->", start + 4, StringComparison.Ordinal);
            if (end < 0)
            {
                break;
            }

            pos = end + 3;
        }

        return sb.ToString();
    }

    internal static bool IsVisible(char ch) => !char.IsControl(ch) && char.GetUnicodeCategory(ch) != UnicodeCategory.Format;

    /// <param name="length">The length of the email. With more than one boundary, it can be read more than once.</param>
    private sealed class Parts(int limit, long length)
    {
        private const int MaxReads = 3;
        private const int MaxSearches = 32;
        private long _contentLeft = length * MaxReads;
        private long _searchLeft = length * MaxSearches;

        public bool IsFull => Count >= limit;

        /// <summary>False when the parts together are far longer than the email.</summary>
        public bool TryRead(long content) => Try(ref _contentLeft, content);

        public bool TrySearch(long content) => Try(ref _searchLeft, content);

        private bool Try(ref long left, long content)
        {
            left -= content;
            IsTooDeep |= left < 0;
            return left >= 0;
        }

        public StringBuilder PlainText { get; } = new();
        public StringBuilder Html { get; } = new();
        public List<EmailAttachment> Attachments { get; } = [];
        public int Count { get; set; }
        public bool IsTooDeep { get; set; }
        public bool IsContradictory { get; set; }
        public bool HasUnrecognizedEncoding { get; set; }
        public List<string> Unread { get; } = [];
    }

    /// <param name="isInDigest">Then, a part that does not say what it is is an email (RFC 2046, section 5.1.5).</param>
    private static List<(string Name, string Value)> ReadPart(string raw, int start, int end, int depth, Parts parts, bool isInDigest = false)
    {
        var headers = ReadHeaders(raw, start, end, out var bodyStart);
        parts.Count++;

        List<string> Values(string name) => headers.Where(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Select(h => h.Value).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        string Value(string name) => Values(name).FirstOrDefault() ?? string.Empty;
        var contentTypes = Values("Content-Type");
        var encodings = Values("Content-Transfer-Encoding").Select(EncodingName).Distinct(StringComparer.Ordinal).ToList();
        var contentType = contentTypes.FirstOrDefault(IsMultipart) ?? contentTypes.FirstOrDefault() ?? string.Empty;
        var mediaType = Comment().Replace(contentType, string.Empty).Split(';')[0].Trim(' ', '\t', '"').ToLowerInvariant();
        var disposition = Value("Content-Disposition");

        parts.IsTooDeep |= depth >= MaxDepth || headers.Count >= MaxHeaders || contentType.Length >= MaxHeaderLength;
        parts.IsContradictory |= contentTypes.Count > 1 || encodings.Count > 1 || Values("Content-Disposition").Count > 1;
        parts.HasUnrecognizedEncoding |= encodings.Any(e => !IsKnownTransferEncoding(e));
        var partCharset = Parameter(contentType, "charset");
        if (!string.IsNullOrWhiteSpace(partCharset) && partCharset.Trim().ToLowerInvariant() is not ("utf-7" or "unicode-1-1-utf-7"))
        {
            _ = EncodingOf(partCharset, out var charsetRecognized);
            parts.HasUnrecognizedEncoding |= !charsetRecognized;
        }
        var body = raw.AsSpan(bodyStart, end - bodyStart);
        // The empty line in front of the email is missing now and then. Then its headers look like those of the part.
        var isEmailItself = Values("From").Count > 0;
        if (isInDigest && (contentTypes.Count == 0 || isEmailItself))
        {
            if (parts.TryRead(end - start))
            {
                parts.Attachments.Add(new EmailAttachment("forwarded-message.eml", Encoding.Latin1.GetBytes(raw[(isEmailItself ? start : bodyStart)..end])));
            }

            return headers;
        }

        if (IsMultipart(contentType) && depth < MaxDepth)
        {
            if (ReadMultipart(raw, bodyStart, end, contentType, depth, parts))
            {
                return headers;
            }

            // Not allowed, but some programs decode the parts as a whole; try actual encoded forms even when another header (e.g. 7bit) comes first.
            var looksBase64 = IsBase64(body);
            var candidates = encodings.Where(e => e is "base64" or "quoted-printable")
                .OrderByDescending(e => e == "base64" && looksBase64);
            foreach (var candidate in candidates)
            {
                var decoded = Encoding.Latin1.GetString(Decode(body, candidate));
                if (ReadMultipart(decoded, 0, decoded.Length, contentType, depth, parts))
                {
                    return headers;
                }
            }
        }

        if (!parts.TryRead(end - bodyStart))
        {
            return headers;
        }

        // The content shows which of two descriptions was meant for it
        var encoding = encodings.Count > 1 ? (encodings.Contains("base64", StringComparer.Ordinal) && IsBase64(body) ? "base64" : encodings[0]) : encodings.FirstOrDefault() ?? string.Empty;
        var content = Decode(body, encoding);
        var name = DecodeWords(Parameter(disposition, "filename") ?? Parameter(contentType, "name") ?? string.Empty, parts);
        var isAttachment = disposition.TrimStart().StartsWith("attachment", StringComparison.OrdinalIgnoreCase) || name.Length > 0;

        // The parts of a web archive have an address instead of a name
        var location = Value("Content-Location").Split('?', '#')[0];
        location = location[(location.LastIndexOfAny(['/', '\\']) + 1)..];

        if (mediaType == "message/external-body")
        {
            // Only the address of a file, which some programs load
            parts.Unread.Add(name.Length > 0 ? name : Parameter(contentType, "URL") ?? "a file somewhere else");
            parts.PlainText.Append(Parameter(contentType, "URL")).Append('\n');
        }
        else if (mediaType == "message/rfc822")
        {
            // How people report phishing: the original is forwarded as an attachment
            parts.Attachments.Add(new EmailAttachment(name.Length > 0 ? name : "forwarded-message.eml", content));
        }
        else if (!isAttachment && (mediaType.Length == 0 || mediaType.StartsWith("text/", StringComparison.Ordinal) || mediaType.StartsWith("multipart/", StringComparison.Ordinal)))
        {
            AddText(contentType, mediaType, content, parts);
            if (location.Length > 0 && !IsPage(mediaType))
            {
                // The page that refers to it decides what it is, whatever its type says
                parts.Attachments.Add(new EmailAttachment(location, content));
            }
        }
        else if (content.Length > 0)
        {
            name = name.Length > 0 ? name : location;
            parts.Attachments.Add(new EmailAttachment(name.Length > 0 ? name : "unnamed-attachment", content));
            if (IsPage(mediaType) || mediaType == "text/plain" && !disposition.TrimStart().StartsWith("attachment", StringComparison.OrdinalIgnoreCase))
            {
                // Mail clients show such a part in the message, although it has a name
                AddText(contentType, mediaType, content, parts);
            }
        }

        return headers;
    }

    private static void AddText(string contentType, string mediaType, byte[] content, Parts parts)
    {
        var charset = Parameter(contentType, "charset");
        string text;
        if (charset?.Trim().ToLowerInvariant() is "utf-7" or "unicode-1-1-utf-7")
        {
            text = DecodeUtf7(Encoding.Latin1.GetString(content));
        }
        else
        {
            var resolved = EncodingOf(charset, out var recognized);
            parts.HasUnrecognizedEncoding |= !recognized;
            text = resolved.GetString(content);
        }

        // Its name can be one that is not known here, or a wrong one, and mail programs look at the text as well
        text = StaticArtifactAnalyzer.ReadUtf16(content) ?? text;
        if (IsPage(mediaType))
        {
            parts.Html.Append(text).Append('\n');
            return;
        }

        // The lines of an invitation go on in the next one, in the middle of a link as well
        parts.PlainText.Append(mediaType == "text/calendar" ? InvitationFile.Unfold(text) : text).Append('\n');
        parts.Attachments.AddRange(ReadUuencoded(text));
    }

    private const int MaxUuencoded = 50;

    /// <summary>False when there are more of them than <see cref="ReadUuencoded"/> returns.</summary>
    internal static bool IsWithinLimit(string text) => UuencodedFile().Count(text) <= MaxUuencoded;

    /// <summary>Files from before MIME. Outlook takes them out of the text and shows them as attachments.</summary>
    internal static IEnumerable<EmailAttachment> ReadUuencoded(string text)
    {
        var files = 0;
        var line = 0;
        for (var begin = UuencodedFile().Match(text); begin.Success && files++ < MaxUuencoded; begin = UuencodedFile().Match(text, line))
        {
            var bytes = new List<byte>();
            for (line = begin.Index + begin.Length; line < text.Length;)
            {
                var end = text.IndexOf('\n', line) is var newline and >= 0 ? newline : text.Length;
                var row = text.AsSpan(line, end - line).TrimEnd('\r');
                line = Math.Min(end + 1, text.Length);
                var length = row.IsEmpty ? 0 : (row[0] - ' ') & 63;
                if (length == 0 || row.StartsWith("end"))
                {
                    break;
                }

                for (var i = 1; i < row.Length && length > 0; i += 4)
                {
                    int Digit(int offset, ReadOnlySpan<char> digits) => i + offset < digits.Length ? (digits[i + offset] - ' ') & 63 : 0;
                    var group = Digit(0, row) << 18 | Digit(1, row) << 12 | Digit(2, row) << 6 | Digit(3, row);
                    for (var shift = 16; shift >= 0 && length > 0; shift -= 8, length--)
                    {
                        bytes.Add((byte)(group >> shift));
                    }
                }
            }

            if (bytes.Count > 0)
            {
                yield return new EmailAttachment(begin.Groups[1].Value.Trim(), [.. bytes]);
            }
        }
    }

    /// <summary>.NET refuses this character set, because text in it looks harmless until it is decoded. That is why it is read here.</summary>
    private static string DecodeUtf7(string text) => Utf7Run().Replace(text, match =>
        match.Groups[1].Length == 0 ? "+" : Encoding.BigEndianUnicode.GetString(DecodeBase64(match.Groups[1].Value) is var bytes ? bytes[..(bytes.Length / 2 * 2)] : []));

    /// <summary>Gmail shows the second one instead of the ordinary page, and an Apple Watch the third.</summary>
    private static bool IsPage(string mediaType) => mediaType is "text/html" or "text/x-amp-html" or "text/watch-html";

    private static bool IsMultipart(string contentType) => Comment().Replace(contentType, string.Empty).TrimStart(' ', '\t', '"').StartsWith("multipart/", StringComparison.OrdinalIgnoreCase);

    private static string EncodingName(string value)
    {
        var stripped = Comment().Replace(value, string.Empty).Trim(' ', '\t', '"', '\'');
        if (stripped.Length == 0)
        {
            return string.Empty;
        }

        var token = stripped.Split(';')[0].Trim(' ', '\t', '"', '\'').ToLowerInvariant();
        return token.Length == 0 ? ";" : token;
    }

    private static bool IsBase64(ReadOnlySpan<char> body)
    {
        const int minLength = 16;
        var text = body.Trim();
        foreach (var ch in text)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('+' or '/' or '=' or '\r' or '\n' or ' ' or '\t'))
            {
                return false;
            }
        }

        return text.Length >= minLength;
    }

    /// <summary>Reads the parts with the boundary that is in the header, or with the one that is really used.</summary>
    private static bool ReadMultipart(string raw, int start, int end, string contentType, int depth, Parts parts)
    {
        const int maxBoundaries = 10;
        var isDigest = Comment().Replace(contentType, string.Empty).TrimStart(' ', '\t', '"').StartsWith("multipart/digest", StringComparison.OrdinalIgnoreCase);
        var boundaries = HeaderParameter().Matches(contentType).Where(m => m.Groups["name"].Value.Equals("boundary", StringComparison.OrdinalIgnoreCase))
            .Select(m => m.Groups["quoted"].Success ? m.Groups["quoted"].Value : m.Groups["bare"].Value).Append(Parameter(contentType, "boundary") ?? string.Empty).Where(b => b.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        var used = boundaries.Take(maxBoundaries).Count(boundary => ReadMultipart(raw, start, end, boundary, isExact: true, depth, parts, isDigest));
        parts.IsContradictory |= used > 1 || boundaries.Count > maxBoundaries;
        return used > 0 || (UsedBoundary().Match(raw, start, end - start) is { Success: true } line && ReadMultipart(raw, start, end, line.Groups[1].Value, isExact: false, depth, parts, isDigest));
    }

    /// <param name="isExact">False when the boundary was guessed.</param>
    private static bool ReadMultipart(string raw, int start, int end, string boundary, bool isExact, int depth, Parts parts, bool isDigest)
    {
        parts.IsContradictory |= !isExact;
        if (!parts.TrySearch(end - start))
        {
            return false;
        }

        var isRead = false;
        var delimiter = "--" + boundary;
        var partStart = -1;
        for (var line = start; line < end;)
        {
            var found = raw.IndexOf(delimiter, line, end - line, StringComparison.Ordinal);
            if (found < 0)
            {
                break;
            }

            var next = found + delimiter.Length;
            line = next;
            if ((found > start && raw[found - 1] != '\n') || (next < end && raw[next] is not ('\r' or '\n' or '-' or ' ' or '\t')))
            {
                continue;
            }

            if (partStart >= 0 && !parts.IsFull)
            {
                // The line break before the boundary belongs to the boundary. Keeping it would change the attachment's hash.
                var partEnd = found - (found > partStart ? 1 : 0);
                partEnd -= partEnd > partStart && raw[partEnd - 1] == '\r' ? 1 : 0;
                ReadPart(raw, partStart, partEnd, depth + 1, parts, isDigest);
            }

            isRead |= partStart >= 0;
            if (next + 1 < end && raw[next] == '-' && raw[next + 1] == '-')
            {
                // The end, but not every program stops here when there are more parts
                partStart = -1;
                continue;
            }

            var newline = raw.IndexOf('\n', next, end - next);
            partStart = newline < 0 ? end : newline + 1;
            line = partStart;
        }

        // The closing line is missing when a message was cut off. What is there still counts.
        if (partStart >= 0 && partStart < end && !parts.IsFull)
        {
            ReadPart(raw, partStart, end, depth + 1, parts, isDigest);
        }

        return isRead || partStart >= 0;
    }

    /// <summary>Old programs put a space in front of the colon, and mail programs still read that. In a text, it is a sentence.</summary>
    private static bool IsWellKnown(ReadOnlySpan<char> name)
    {
        foreach (var known in (ReadOnlySpan<string>)["MIME-Version", "From", "Sender", "Reply-To", "To", "Cc", "Subject", "Date"])
        {
            if (name.Equals(known, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return name.StartsWith("Content-", StringComparison.OrdinalIgnoreCase);
    }

    private static List<(string Name, string Value)> ReadHeaders(string raw, int start, int end, out int bodyStart)
    {
        var headers = new List<(string Name, string Value)>();
        var position = start;
        while (position < end)
        {
            var newline = raw.IndexOf('\n', position, end - position);
            var lineEnd = newline < 0 ? end : newline;
            var line = raw.AsSpan(position, lineEnd - position).TrimEnd('\r');
            var next = newline < 0 ? end : newline + 1;
            if (line.IsEmpty)
            {
                bodyStart = next;
                return headers;
            }

            var colon = line.IndexOf(':');
            if (line[0] is ' ' or '\t')
            {
                if (headers.Count > 0 && MaxHeaderLength - headers[^1].Value.Length is > 1 and var room)
                {
                    var more = line.Trim();
                    headers[^1] = (headers[^1].Name, $"{headers[^1].Value} {more[..Math.Min(more.Length, room - 1)]}");
                }
            }
            else if (colon > 0 && line[..colon].TrimEnd(" \t") is var name && !name.ContainsAny(' ', '\t') && (name.Length == colon || headers.Count > 0 || IsWellKnown(name)))
            {
                if (headers.Count < MaxHeaders)
                {
                    // What a server marks is without a space. Otherwise it is something that the sender has written, and nothing else reads it.
                    headers.Add(((IsWellKnown(name) ? name : line[..colon]).ToString(), line[(colon + 1)..Math.Min(line.Length, MaxHeaderLength)].Trim().ToString()));
                }
            }
            else
            {
                // Not a header, so this part has none
                bodyStart = position;
                return headers;
            }

            position = next;
        }

        bodyStart = end;
        return headers;
    }

    /// <summary>Reads <c>name=value</c> from a header, including quoted, encoded and split values (RFC 2231).</summary>
    internal static string? Parameter(string header, string name)
    {
        var plain = new SortedDictionary<int, string>();
        foreach (Match match in HeaderParameter().Matches(header))
        {
            var key = match.Groups["name"].Value;
            if (!key.StartsWith(name, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var value = match.Groups["quoted"].Success
                ? match.Groups["quoted"].Value.Replace("\\\"", "\"").Replace("\\\\", "\\")
                : match.Groups["bare"].Value;
            var suffix = key[name.Length..];
            if (suffix.EndsWith('*'))
            {
                var encoded = value.LastIndexOf('\'') is var quote and >= 0 ? value[(quote + 1)..] : value;
                value = Uri.UnescapeDataString(encoded);
                suffix = suffix[..^1];
            }

            if (suffix.Length == 0)
            {
                plain[0] = value;
            }
            else if (suffix[0] == '*' && int.TryParse(suffix.AsSpan(1), NumberStyles.None, CultureInfo.InvariantCulture, out var index))
            {
                plain[index] = value;
            }
        }

        return plain.Count > 0 ? string.Concat(plain.Values) : null;
    }

    private static byte[] Decode(ReadOnlySpan<char> body, string transferEncoding)
    {
        return transferEncoding switch
        {
            "base64" => DecodeBase64(body),
            "quoted-printable" => DecodeQuotedPrintable(body, underscoreIsSpace: false),
            "x-uuencode" or "uuencode" or "x-uue" or "uue" when ReadUuencoded(body.ToString()).FirstOrDefault() is { } file => file.Content,
            _ => Encoding.Latin1.GetBytes(body.ToArray())
        };
    }

    private static readonly SearchValues<char> Base64Chars = SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");

    private static bool IsKnownTransferEncoding(string encoding) =>
        encoding is "" or "7bit" or "7-bit" or "8bit" or "8-bit" or "binary" or "none" or "base64" or "quoted-printable" or "x-uuencode" or "uuencode" or "x-uue" or "uue";

    /// <summary>Ignores everything that is not Base64, as mail clients do. A strict decoder would miss what they show.</summary>
    private static byte[] DecodeBase64(ReadOnlySpan<char> body)
    {
        // Padding in the middle ends one piece, and the next one begins anew
        if (body.IndexOf('=') is var padding and >= 0 && body[padding..].ContainsAny(Base64Chars))
        {
            var rest = body[padding..].TrimStart("=\r\n\t ");
            var bytes = new List<byte>(DecodeBase64(body[..padding]));
            while (!rest.IsEmpty)
            {
                var end = rest.IndexOf('=') is var next and >= 0 ? next : rest.Length;
                bytes.AddRange(DecodeBase64(rest[..end]));
                rest = rest[end..].TrimStart("=\r\n\t ");
            }

            return [.. bytes];
        }

        var digits = new char[body.Length + 3];
        var length = 0;
        foreach (var ch in body)
        {
            if (char.IsAsciiLetterOrDigit(ch) || ch is '+' or '/')
            {
                digits[length++] = ch;
            }
        }

        // Digits left over at the end of a message that was cut off. Filled up with zeros, which are removed again.
        var missing = (4 - (length % 4)) % 4;
        for (var i = 0; i < missing; i++)
        {
            digits[length++] = 'A';
        }

        return Convert.FromBase64CharArray(digits, 0, length)[..^missing];
    }

    private static byte[] DecodeQuotedPrintable(ReadOnlySpan<char> body, bool underscoreIsSpace)
    {
        const int maxBlanks = 100;
        var bytes = new byte[body.Length];
        var length = 0;
        for (var i = 0; i < body.Length; i++)
        {
            if (body[i] == '=' && i + 2 < body.Length && char.IsAsciiHexDigit(body[i + 1]) && char.IsAsciiHexDigit(body[i + 2]))
            {
                bytes[length++] = byte.Parse(body.Slice(i + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                i += 2;
            }
            else if (body[i] == '=' && !underscoreIsSpace && body[(i + 1)..Math.Min(body.Length, i + maxBlanks)].IndexOfAnyExcept(' ', '\t') is var blanks and >= 0 && body[i + 1 + blanks] is '\r' or '\n')
            {
                // A line that was only broken to keep it short. Servers can add blanks to its end.
                i += 1 + blanks;
                i += body[i] == '\r' && i + 1 < body.Length && body[i + 1] == '\n' ? 1 : 0;
            }
            else
            {
                bytes[length++] = underscoreIsSpace && body[i] == '_' ? (byte)' ' : (byte)body[i];
            }
        }

        return bytes[..length];
    }

    /// <summary>Decodes words such as <c>=?utf-8?B?...?=</c> in a header (RFC 2047).</summary>
    internal static string DecodeWords(string header)
    {
        var ignored = false;
        return DecodeWords(header, ref ignored);
    }

    private static string DecodeWords(string header, Parts parts)
    {
        var unrecognized = parts.HasUnrecognizedEncoding;
        var decoded = DecodeWords(header, ref unrecognized);
        parts.HasUnrecognizedEncoding = unrecognized;
        return decoded;
    }

    private static string DecodeWords(string header, ref bool hasUnrecognizedEncoding)
    {
        if (!header.Contains("=?", StringComparison.Ordinal))
        {
            // Modern servers send UTF-8 in headers as it is
            return header.Any(ch => ch > 0x7F) ? Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(header)) : header;
        }

        var unrecognized = hasUnrecognizedEncoding;
        var decoded = EncodedWord().Replace(BetweenEncodedWords().Replace(header, "$1"), match =>
        {
            var text = match.Groups["text"].ValueSpan;
            var bytes = match.Groups["kind"].Value is "B" or "b" ? DecodeBase64(text) : DecodeQuotedPrintable(text, underscoreIsSpace: true);
            var resolved = EncodingOf(match.Groups["charset"].Value.Split('*')[0], out var recognized);
            unrecognized |= !recognized;
            return resolved.GetString(bytes);
        });
        hasUnrecognizedEncoding = unrecognized;
        return decoded;
    }

    internal static Encoding EncodingOf(string? charset) => EncodingOf(charset, out _);

    private static Encoding EncodingOf(string? charset, out bool recognized)
    {
        var name = charset?.Trim() ?? string.Empty;
        if (name.Length == 0 || name.Equals("us-ascii", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("ascii", StringComparison.OrdinalIgnoreCase) || name.Equals("utf8", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("utf_8", StringComparison.OrdinalIgnoreCase) || name.Equals("default", StringComparison.OrdinalIgnoreCase))
        {
            recognized = true;
            return Encoding.UTF8;
        }

        if (name.Equals("latin1", StringComparison.OrdinalIgnoreCase) || name.Equals("latin-1", StringComparison.OrdinalIgnoreCase))
        {
            recognized = true;
            return Encoding.Latin1;
        }

        // Normalize common real-world mail client charset aliases not built into .NET's GetEncoding table
        var normalized = NormalizeCharsetAlias(name.ToLowerInvariant());

        try
        {
            var encoding = CodePagesEncodingProvider.Instance.GetEncoding(normalized) ?? Encoding.GetEncoding(normalized);
            recognized = true;
            return encoding;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            recognized = false;
            return Encoding.Latin1;
        }
    }

    private static string NormalizeCharsetAlias(string lower) => lower switch
    {
        "x-mac-roman" or "macroman" => "macintosh",
        "x-windows-949" or "cp949" => "ks_c_5601-1987",
        "cp932" or "ms932" => "shift_jis",
        "cp936" => "gb2312",
        "cp950" or "big-5" => "big5",
        "euc_jp" => "euc-jp",
        "euc_kr" => "euc-kr",
        "latin2" or "latin-2" => "iso-8859-2",
        "latin3" or "latin-3" => "iso-8859-3",
        "latin4" or "latin-4" => "iso-8859-4",
        "latin5" or "latin-5" => "iso-8859-9",
        "latin7" or "latin-7" => "iso-8859-13",
        "latin9" or "latin-9" => "iso-8859-15",
        var n when n.StartsWith("cp125", StringComparison.Ordinal) && n.Length == 6 && n[5] is >= '0' and <= '8' => $"windows-125{n[5]}",
        var n when n.StartsWith("win-125", StringComparison.Ordinal) && n.Length == 8 && n[7] is >= '0' and <= '8' => $"windows-125{n[7]}",
        var n when n.StartsWith("win125", StringComparison.Ordinal) && n.Length == 7 && n[6] is >= '0' and <= '8' => $"windows-125{n[6]}",
        var n when n.StartsWith("windows125", StringComparison.Ordinal) && n.Length == 11 && n[10] is >= '0' and <= '8' => $"windows-125{n[10]}",
        var n when n.StartsWith("iso8859-", StringComparison.Ordinal) && n.Length is >= 9 and <= 10 => $"iso-8859-{n[8..]}",
        var n when n.StartsWith("iso_8859-", StringComparison.Ordinal) && n.Length is >= 10 and <= 11 => $"iso-8859-{n[9..]}",
        var n when n.StartsWith("iso_8859_", StringComparison.Ordinal) && n.Length is >= 10 and <= 11 => $"iso-8859-{n[9..]}",
        _ => lower
    };

    [GeneratedRegex(@"(?:^|;)\s*(?<name>[A-Za-z][A-Za-z0-9*\-]*)\s*=\s*(?:""(?<quoted>(?:[^""\\]|\\.)*)""?|(?<bare>[^;""\s]*))", RegexOptions.CultureInvariant)]
    private static partial Regex HeaderParameter();

    /// <summary>Explanations in brackets, which are allowed nearly everywhere.</summary>
    [GeneratedRegex(@"\([^()]{0,500}\)", RegexOptions.CultureInvariant)]
    private static partial Regex Comment();

    /// <summary>The first line that begins a part, with a header behind it.</summary>
    [GeneratedRegex(@"^--([^\r\n]{0,200}?)[ \t]*\r?\nContent-[A-Za-z\-]{2,40}[ \t]*:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex UsedBoundary();

    [GeneratedRegex(@"^MIME-Version[ \t]*:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex MimeVersion();

    [GeneratedRegex(@"^Content-Type[ \t]*:[ \t]*(?:\r?\n[ \t]+)?multipart/", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex MultipartType();

    [GeneratedRegex(@"^begin [0-7]{3,4} ([^\r\n]{1,200})\r?\n", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex UuencodedFile();

    [GeneratedRegex(@"\+([A-Za-z0-9+/]*)-?", RegexOptions.CultureInvariant)]
    private static partial Regex Utf7Run();

    [GeneratedRegex(@"=\?(?<charset>[^?\s]+)\?(?<kind>[bBqQ])\?(?<text>[^?]*)\?=", RegexOptions.CultureInvariant)]
    private static partial Regex EncodedWord();

    // White space between two encoded words is not part of the text
    [GeneratedRegex(@"(\?=)\s+(?==\?)", RegexOptions.CultureInvariant)]
    private static partial Regex BetweenEncodedWords();
}
