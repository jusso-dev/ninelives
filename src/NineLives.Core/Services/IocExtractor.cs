using System.Collections.Frozen;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

public sealed partial class IocExtractor : IIocExtractor
{
    /// <summary>For each type, so that thousands of invented hashes cannot push out an address.</summary>
    public const int MaxPerType = 5000;

    private static readonly FrozenSet<string> ValidTlds = FrozenSet.ToFrozenSet(
    [
        // Generic & infrastructure TLDs
        "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "name", "pro",
        "aero", "coop", "museum", "jobs", "mobi", "tel", "travel", "xxx", "arpa",
        // Popular modern gTLDs
        "io", "co", "ai", "app", "dev", "cloud", "tech", "online", "site", "store",
        "shop", "blog", "news", "media", "digital", "network", "systems", "solutions",
        "services", "security", "cyber", "email", "mail", "page", "link", "click",
        "work", "support", "help", "center", "zone", "world", "global", "group",
        "team", "company", "agency", "studio", "design", "live", "life", "fun",
        "club", "vip", "top", "xyz", "icu", "buzz", "monster", "rest", "bar", "cam",
        "loan", "win", "bid", "trade", "stream", "download", "racing", "science",
        "party", "date", "faith", "review", "country", "kim", "men", "accountant",
        "zip", "mov", "foo", "nexus", "phd", "prof", "esq", "dad", "boo", "day",
        "rsvp", "ing", "meme", "finance", "bank", "pay", "money", "fund", "capital",
        "exchange", "market", "ventures", "holdings", "legal", "law", "health", "care",
        "clinic", "host", "hosting", "domains", "website", "space", "press", "today",
        "one", "plus", "red", "blue", "black", "pink", "gold", "run", "fit", "bio",
        "eco", "earth", "city", "town", "house", "home", "land", "estate", "rent",
        "sale", "deals", "discount", "coupons", "promo", "free", "gift", "cards",
        // Cheap gTLDs that are common in phishing campaigns
        "sbs", "cfd", "cyou", "bond", "lol", "quest", "skin", "hair", "makeup", "beauty", "autos", "boats", "homes",
        "pics", "mom", "surf", "gdn", "wang", "ink", "wiki", "pub", "best", "ltd", "llc", "inc", "asia", "ren", "cash",
        // Country-code TLDs (ccTLDs)
        "ac", "ad", "ae", "af", "ag", "al", "am", "ao", "ar", "as", "at", "au", "az",
        "ba", "bb", "bd", "be", "bf", "bg", "bh", "bi", "bj", "bm", "bn", "bo", "br",
        "bs", "bt", "bw", "by", "bz", "ca", "cc", "cd", "cf", "cg", "ch", "ci", "ck",
        "cl", "cm", "cn", "cr", "cu", "cv", "cw", "cx", "cy", "cz", "de", "dj", "dk",
        "dm", "do", "dz", "ec", "ee", "eg", "er", "es", "et", "eu", "fi", "fj", "fk",
        "fm", "fo", "fr", "ga", "gb", "gd", "ge", "gf", "gg", "gh", "gi", "gl", "gm",
        "gn", "gp", "gq", "gr", "gs", "gt", "gu", "gw", "gy", "hk", "hm", "hn", "hr",
        "ht", "hu", "id", "ie", "il", "im", "in", "iq", "ir", "is", "it", "je", "jm",
        "jo", "jp", "ke", "kg", "kh", "ki", "km", "kn", "kp", "kr", "kw", "ky", "kz",
        "la", "lb", "lc", "li", "lk", "lr", "ls", "lt", "lu", "lv", "ly", "ma", "mc",
        "md", "me", "mg", "mh", "mk", "ml", "mm", "mn", "mo", "mp", "mq", "mr", "ms",
        "mt", "mu", "mv", "mw", "mx", "my", "mz", "na", "nc", "ne", "nf", "ng", "ni",
        "nl", "no", "np", "nr", "nu", "nz", "om", "pa", "pe", "pf", "pg", "ph", "pk",
        "pl", "pm", "pn", "pr", "ps", "pt", "pw", "py", "qa", "re", "ro", "rs", "ru",
        "rw", "sa", "sb", "sc", "sd", "se", "sg", "sh", "si", "sk", "sl", "sm", "sn",
        "so", "sr", "ss", "st", "su", "sv", "sx", "sy", "sz", "tc", "td", "tf", "tg",
        "th", "tj", "tk", "tl", "tm", "tn", "to", "tr", "tt", "tv", "tw", "tz", "ua",
        "ug", "uk", "us", "uy", "uz", "va", "vc", "ve", "vg", "vi", "vn", "vu", "wf",
        "ws", "ye", "yt", "za", "zm", "zw"
    ], StringComparer.OrdinalIgnoreCase);

    // Extensions that are valid TLDs in URLs (.zip, .mov, .sh, .pl, .py, .rs, .md, .cc, .ai, .io, .ms, .so, .id, .la, .am, .as, .at, .in, .is, .it, .to, .do)
    // Exclude common file extensions from bare-text domain extraction when they clearly appear as filenames.
    private static readonly FrozenSet<string> AmbiguousFileExtensions = FrozenSet.ToFrozenSet(
    [
        "sh", "pl", "py", "rs", "md", "so", "ms", "ps", "as", "am"
    ], StringComparer.OrdinalIgnoreCase);

    private static readonly char[] TrailingUrlTrimChars = ['.', ',', ';', ':', ')', ']', '}', '\'', '"', '!', '?', '>'];

    public string Refang(string indicator)
    {
        if (string.IsNullOrEmpty(indicator))
        {
            return string.Empty;
        }

        var result = RefangColonRegex().Replace(indicator, ":");
        result = RefangHttpsRegex().Replace(result, "https://");
        result = RefangHttpRegex().Replace(result, "http://");
        result = RefangFtpRegex().Replace(result, "ftp://");
        result = RefangDotRegex().Replace(result, ".");
        result = RefangAtRegex().Replace(result, "@");
        return result;
    }

    public string Defang(string indicator)
    {
        if (string.IsNullOrEmpty(indicator))
        {
            return string.Empty;
        }

        var result = DefangHttpsRegex().Replace(indicator, "hxxps://");
        result = DefangHttpRegex().Replace(result, "hxxp://");
        result = DefangAtRegex().Replace(result, "[@]");
        result = DefangDotRegex().Replace(result, "[.]");
        return result;
    }

    /// <summary>Unlike <c>Matches</c>, does not keep every match in memory. A small file can contain millions.</summary>
    private static IEnumerable<Match> Each(Regex pattern, string text)
    {
        for (var match = pattern.Match(text); match.Success; match = match.NextMatch())
        {
            yield return match;
        }
    }

    public IReadOnlyList<ExtractedIoc> Extract(string? rawText, bool isProgramCode = false)
    {
        if (string.IsNullOrWhiteSpace(rawText))
        {
            return [];
        }

        var refanged = Refang(rawText);
        var results = new List<ExtractedIoc>();
        var seen = new HashSet<(IocType Type, string Value)>();
        var counts = new Dictionary<IocType, int>();

        void AddIoc(IocType type, string normalizedValue)
        {
            if (string.IsNullOrWhiteSpace(normalizedValue))
            {
                return;
            }

            if (counts.GetValueOrDefault(type) < MaxPerType && seen.Add((type, normalizedValue)))
            {
                counts[type] = counts.GetValueOrDefault(type) + 1;
                results.Add(new ExtractedIoc(type, normalizedValue, Defang(normalizedValue)));
            }
        }

        // 1. CVEs
        foreach (var match in Each(CveRegex(), refanged))
        {
            AddIoc(IocType.Cve, match.Value.ToUpperInvariant());
        }

        // 2. Cryptographic hashes (SHA-256, SHA-1, MD5)
        foreach (var match in Each(Sha256Regex(), refanged))
        {
            AddIoc(IocType.Sha256, match.Value.ToLowerInvariant());
        }

        foreach (var match in Each(Sha1Regex(), refanged))
        {
            AddIoc(IocType.Sha1, match.Value.ToLowerInvariant());
        }

        foreach (var match in Each(Md5Regex(), refanged))
        {
            AddIoc(IocType.Md5, match.Value.ToLowerInvariant());
        }

        // 3. URLs (mask matched URLs before bare domain extraction so URL paths don't create false domains)
        var maskedForBareDomains = UrlRegex().Replace(refanged, match =>
        {
            var cleaned = TrimTrailingUrlPunctuation(match.Value);
            if (LinkWrappers.Unwrap(cleaned) is var original && original != cleaned)
            {
                // The original address was encoded, so it has not been held to the rules for an address in text yet
                cleaned = TrimTrailingUrlPunctuation(UrlRegex().Match(original).Value);
            }

            if (Uri.TryCreate(cleaned, UriKind.Absolute, out var uri) &&
                (uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
                 uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) &&
                !string.IsNullOrWhiteSpace(uri.Host))
            {
                AddIoc(IocType.Url, cleaned);

                var host = uri.DnsSafeHost.TrimEnd('.');
                if (IPAddress.TryParse(host, out var hostIp))
                {
                    AddIoc(IocType.IpAddress, hostIp.ToString());
                }
                else if (IsValidDomain(host, allowAmbiguousFileExtensions: true))
                {
                    AddIoc(IocType.Domain, host.ToLowerInvariant());
                }

                return new string(' ', match.Length);
            }

            return match.Value;
        });

        // 4. Emails (mask matched emails before bare domain extraction)
        maskedForBareDomains = EmailRegex().Replace(maskedForBareDomains, match =>
        {
            var email = match.Value.ToLowerInvariant();
            var atIndex = email.LastIndexOf('@');
            if (atIndex > 0 && atIndex < email.Length - 1)
            {
                var domain = email[(atIndex + 1)..];
                if (IsValidDomain(domain, allowAmbiguousFileExtensions: false))
                {
                    AddIoc(IocType.Email, email);
                    AddIoc(IocType.Domain, domain);
                    return new string(' ', match.Length);
                }
            }

            return match.Value;
        });

        // 5. IPv4 addresses
        foreach (var match in Each(Ipv4Regex(), refanged))
        {
            if (IPAddress.TryParse(match.Value, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                AddIoc(IocType.IpAddress, ip.ToString());
            }
        }

        // 6. IPv6 addresses
        foreach (var match in Each(Ipv6Regex(), refanged))
        {
            var candidate = match.Value.Trim('[', ']');
            if (candidate.Contains(':') &&
                IPAddress.TryParse(candidate, out var ip) &&
                ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                AddIoc(IocType.IpAddress, ip.ToString());
            }
        }

        // 7. Standalone Domains
        foreach (var match in Each(DomainRegex(), maskedForBareDomains))
        {
            var domain = match.Value.TrimEnd('.').ToLowerInvariant();
            if (isProgramCode && !IsWrittenAsData(maskedForBareDomains, match))
            {
                continue;
            }

            if (IsValidDomain(domain, allowAmbiguousFileExtensions: false))
            {
                AddIoc(IocType.Domain, domain);
            }
        }

        return results;
    }

    /// <summary>In quotes, as the whole text of an element, or followed by a path or a port.</summary>
    private static bool IsWrittenAsData(string text, Match match)
    {
        var after = match.Index + match.Length;
        var before = match.Index > 0 ? text[match.Index - 1] : ' ';
        return before is '"' or '\'' or '`' ||
               (before == '>' && after < text.Length && text[after] == '<') ||
               (after < text.Length && text[after] == '/') ||
               (after + 1 < text.Length && text[after] == ':' && char.IsAsciiDigit(text[after + 1]));
    }

    private static string TrimTrailingUrlPunctuation(string candidate)
    {
        var value = candidate;
        while (value.Length > 0 && TrailingUrlTrimChars.Contains(value[^1]))
        {
            // Preserve balanced closing parentheses inside URLs (e.g., Wikipedia links)
            if (value[^1] == ')' && value.Count(c => c == '(') >= value.Count(c => c == ')'))
            {
                break;
            }

            value = value[..^1];
        }

        return value;
    }

    private static bool IsValidDomain(string candidate, bool allowAmbiguousFileExtensions)
    {
        if (string.IsNullOrWhiteSpace(candidate) || candidate.Length > 253)
        {
            return false;
        }

        var dotIndex = candidate.LastIndexOf('.');
        if (dotIndex <= 0 || dotIndex == candidate.Length - 1)
        {
            return false;
        }

        var tld = candidate[(dotIndex + 1)..];
        if (!ValidTlds.Contains(tld))
        {
            return false;
        }

        if (!allowAmbiguousFileExtensions && AmbiguousFileExtensions.Contains(tld))
        {
            return false;
        }

        // Reject IPv4 strings accidentally matched as domains
        if (IPAddress.TryParse(candidate, out _))
        {
            return false;
        }

        var labels = candidate.Split('.');
        if (labels.Length < 2)
        {
            return false;
        }

        foreach (var label in labels)
        {
            if (label.Length is 0 or > 63)
            {
                return false;
            }

            if (label[0] == '-' || label[^1] == '-')
            {
                return false;
            }
        }

        return true;
    }

    [GeneratedRegex(@"\[:\]", RegexOptions.CultureInvariant)]
    private static partial Regex RefangColonRegex();

    [GeneratedRegex(@"hxxps://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RefangHttpsRegex();

    [GeneratedRegex(@"hxxp://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RefangHttpRegex();

    [GeneratedRegex(@"fxp://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RefangFtpRegex();

    [GeneratedRegex(@"\[\.\]|\(\.\)|\{\.\}", RegexOptions.CultureInvariant)]
    private static partial Regex RefangDotRegex();

    [GeneratedRegex(@"\[@\]|\(@\)|\{@\}", RegexOptions.CultureInvariant)]
    private static partial Regex RefangAtRegex();

    [GeneratedRegex(@"https://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DefangHttpsRegex();

    [GeneratedRegex(@"http://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DefangHttpRegex();

    [GeneratedRegex(@"(?<!\[)@(?!\])", RegexOptions.CultureInvariant)]
    private static partial Regex DefangAtRegex();

    [GeneratedRegex(@"(?<!\[)\.(?!\])", RegexOptions.CultureInvariant)]
    private static partial Regex DefangDotRegex();

    [GeneratedRegex(@"\bCVE-(?:1999|20\d{2})-\d{4,7}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CveRegex();

    [GeneratedRegex(@"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])", RegexOptions.CultureInvariant)]
    private static partial Regex Sha256Regex();

    [GeneratedRegex(@"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])", RegexOptions.CultureInvariant)]
    private static partial Regex Sha1Regex();

    [GeneratedRegex(@"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])", RegexOptions.CultureInvariant)]
    private static partial Regex Md5Regex();

    [GeneratedRegex(@"https?://[^\s<>""'`\)\]\},;]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UrlRegex();

    // Starting only at the beginning of a run, and stopping at the 64-character limit of RFC 5321, keeps this linear.
    // Without both, a long dotted string without an "@" is rescanned from every position.
    [GeneratedRegex(@"(?<![a-zA-Z0-9._%+\-])[a-zA-Z0-9._%+\-]{1,64}@(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b", RegexOptions.CultureInvariant)]
    private static partial Regex EmailRegex();

    [GeneratedRegex(@"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv4Regex();

    [GeneratedRegex(@"(?<![0-9a-zA-Z:])(?:(?:(?:::(?:ffff(?::0{1,4})?:)?)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}|:(?::[0-9a-fA-F]{1,4}){1,7})(?![0-9a-zA-Z:])", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv6Regex();

    [GeneratedRegex(@"(?<![a-zA-Z0-9\-_@./])(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}(?![a-zA-Z0-9\-_])", RegexOptions.CultureInvariant)]
    private static partial Regex DomainRegex();
}
