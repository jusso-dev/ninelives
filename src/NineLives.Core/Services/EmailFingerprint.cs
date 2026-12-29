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

    /// <param name="reporter">The address of the person who has reported the email. Its sender does not choose who does.</param>
    /// <param name="reporterName">Optional display name of the reporter from the outer report wrapper, never from attacker-controlled headers.</param>
    /// <returns>Null for an email that cannot be compared, because something of it was not read or it is very long.</returns>
    public static string? Of(ParsedEmail email, string shown, IReadOnlyList<HtmlLink> links, string? reporter, string? reporterName = null)
    {
        const int maxText = 4_000_000;
        if (email.Html.Length + email.PlainText.Length > maxText || email.IsIncomplete || email.IsContradictory || email.RichText is not null || email.Unread is { Count: > 0 } || email.Attachments.Any(a => a.Message is not null || a.Object is not null))
        {
            return null;
        }

        var names = NamesOf(reporter, reporterName);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        void Add(ReadOnlySpan<byte> bytes) => hash.AppendData(SHA256.HashData(bytes));
        void AddText(string text) => Add(Encoding.UTF8.GetBytes(Blanks().Replace(names?.Replace(text, "\u00A4") ?? text, " ")));
        foreach (var text in (string[])[email.Subject, shown, email.PlainText])
        {
            AddText(Address().Replace(text, m => PlaceOf(m.Value, reporter)));
        }

        foreach (var link in links)
        {
            AddText($"{PlaceOf(link.Target, reporter)} {Address().Replace(link.FullText ?? link.Text, m => PlaceOf(m.Value, reporter))}");
        }

        foreach (Match picture in Picture().Matches(email.Html))
        {
            AddText(PlaceOf(picture.Groups[1].Value, reporter));
        }

        foreach (var attachment in email.Attachments)
        {
            AddText(attachment.Name);
            Add(attachment.Content);
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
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

        static string StripReporterEmail(string value, string? email) =>
            email is { Length: > 0 } ? value.Replace(email, "\u00A4", StringComparison.OrdinalIgnoreCase) : value;

        var current = tail;
        for (var pass = 0; pass < 3; pass++)
        {
            var sanitized = StripReporterEmail(current, reporterAddress);
            var collapsed = ControlSpace().Replace(sanitized, string.Empty);
            if (EmbeddedTarget().IsMatch(collapsed))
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
                if (!CommonWords.Contains(m.Value))
                {
                    tokens.Add(m.Value);
                }
            }
        }

        if (displayName is { Length: > 0 })
        {
            foreach (Match m in NameWord().Matches(displayName))
            {
                if (!CommonWords.Contains(m.Value))
                {
                    tokens.Add(m.Value);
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

    [GeneratedRegex(@"\p{L}[\p{L}\p{N}]+", RegexOptions.CultureInvariant)]
    private static partial Regex NameWord();

    [GeneratedRegex(@"[\t\r\n]+", RegexOptions.CultureInvariant)]
    private static partial Regex ControlSpace();

    [GeneratedRegex(@"(?:://|(?<![A-Za-z0-9])//|[/\\]|\b(?:https?|javascript|data|vbscript|file|ftp|mailto)\s*:|\b\d{1,3}(?:\.\d{1,3}){3}\b|\[[0-9A-Fa-f:]{2,}\]|(?<![\p{L}\p{N}])[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.[\p{L}]{2,}(?![\p{L}\p{N}]))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EmbeddedTarget();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex Blanks();

    [GeneratedRegex(@"\bhttps?://[^\s<>""']{1,20000}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Address();

    /// <summary>In the page or on a server. The address of a link can have a parameter with the same name.</summary>
    [GeneratedRegex(@"(?:(?<=[\s""'/])(?:src|background|srcset)\s{0,5}=|\burl\s{0,5}\()\s{0,5}[""']?([^""'\s)>]{1,2000000})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Picture();
}
