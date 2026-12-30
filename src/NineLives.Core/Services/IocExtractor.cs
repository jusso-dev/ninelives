using System.Buffers;
using System.Collections.Frozen;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

public sealed partial class IocExtractor : IIocExtractor
{
    /// <summary>How often a site that passes its visitors on can lead to another one.</summary>
    private const int MaxLayers = 3;

    // Common in a text, where many of the others are also the end of a file name or the first word of a sentence
    private static readonly FrozenSet<string> ValidTlds = FrozenSet.ToFrozenSet(
    [
        // Generic & infrastructure TLDs
        "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "name", "pro",
        "aero", "coop", "museum", "jobs", "mobi", "tel", "travel", "xxx", "arpa", "onion",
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
        "sh", "pl", "py", "rs", "md", "so", "ms", "ps", "as", "am", "zip", "mov", "one"
    ], StringComparer.OrdinalIgnoreCase);

    // What one of the ways to make an address harmless begins with. Most texts have none of them.
    private static readonly SearchValues<string> DefangedSigns = SearchValues.Create(
        ["[.", "(.", "{.", ".]", "[:", "[/", "[@", "(@", "{@", "[dot", "(dot", "{dot", "[at", "(at", "{at", "xp:", "xps:", "*p:", "*ps:", "xtp:", "xtps:", " ttp", "meow:", " DOT ", "*.", "\u3002", "\uFF0E", "\uFF61", ":\\\\", ":\\/\\/", "[ .", "[ dot"],
        StringComparison.OrdinalIgnoreCase);

    private static readonly char[] TrailingUrlTrimChars = ['.', ',', ';', ':', ')', ']', '}', '\'', '"', '!', '?', '>'];

    public string Refang(string indicator)
    {
        if (string.IsNullOrEmpty(indicator))
        {
            return string.Empty;
        }

        // The first two letters can also be missing at the beginning
        if (indicator.AsSpan().IndexOfAny(DefangedSigns) < 0 && !indicator.StartsWith("ttp", StringComparison.OrdinalIgnoreCase))
        {
            return indicator;
        }

        var result = BracketedSign().Replace(indicator, match => match.Groups["sign"].Value.ToLowerInvariant() switch
        {
            "." or "dot" => ".",
            "@" or "at" => "@",
            var other => other
        });

        // In capitals, these are ordinary words, so the rest must not be in capitals as well
        result = SpelledOutEmail().Replace(result, match => match.Value.Any(char.IsAsciiLetterLower) ? $"{match.Groups[1].Value}@{match.Groups[2].Value.Replace(" DOT ", ".", StringComparison.Ordinal)}" : match.Value);
        result = DefangedProtocol().Replace(result, match => match.Value[0] is 'f' or 'F' ? "ftp" : $"http{match.Groups[1].Value.ToLowerInvariant()}");
        result = TurnedSlashes().Replace(result, match => match.Value.Replace('\\', '/'));
        result = result.Contains(@":\/\/", StringComparison.Ordinal) ? result.Replace(@"\/", "/", StringComparison.Ordinal) : result;

        // "Write to ann@contoso.com DOT IS CLOSED" does not go on with the address
        result = HostWithOtherDots().Replace(result, host => host.Value[0] == '@' && host.Value.Contains(" DOT ", StringComparison.Ordinal) && host.Value.Contains('.', StringComparison.Ordinal) ? host.Value : OtherDot().Replace(host.Value, "."));
        return AnyHost().Replace(result, string.Empty);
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

    public string CompleteLink(string link)
    {
        var refanged = Refang(CaseExplainer.WithoutInvisibleForIdentifier(link).Trim());
        var completed = HostInFront().IsMatch(refanged) ? $"https://{refanged}" : refanged;
        return LinkWrappers.Unwrap(completed);
    }

    public IReadOnlyList<ExtractedIoc> Extract(string? rawText, bool isProgramCode = false, bool isMessage = false)
    {
        if (string.IsNullOrWhiteSpace(rawText))
        {
            return [];
        }

        // In an attribute of a page or in XML, the sign that ends an address is written with a name, and so is one in its query
        var refanged = QuotationMark().Replace(Ampersand().Replace(Refang(rawText), "&"), "\"");
        if (isMessage)
        {
            // "www." is a sign of a link for every program, and a path behind the name for some of them
            refanged = LinkWithoutProtocol().Replace(refanged, link => IsValidDomain(link.Groups["host"].Value, isAddress: link.Value.StartsWith("www.", StringComparison.OrdinalIgnoreCase)) ? $"https://{link.Value}" : link.Value);
        }

        var results = new List<ExtractedIoc>();
        var seen = new HashSet<(IocType Type, string Value)>();
        var counts = new Dictionary<IocType, int>();

        void AddIoc(IocType type, string normalizedValue)
        {
            if (string.IsNullOrWhiteSpace(normalizedValue))
            {
                return;
            }

            if (counts.GetValueOrDefault(type) < IndicatorLimits.MaxPerType && seen.Add((type, normalizedValue)))
            {
                counts[type] = counts.GetValueOrDefault(type) + 1;
                results.Add(new ExtractedIoc(type, normalizedValue, Defang(normalizedValue)));
            }
        }

        void AddIp(IPAddress ip)
        {
            // These are the same on every computer
            if (!IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any) && !ip.Equals(IPAddress.Broadcast))
            {
                AddIoc(IocType.IpAddress, ip.ToString());
            }
        }

        bool AddUrl(string url, int layer = 0)
        {
            url = CaseExplainer.WithoutInvisibleForIdentifier(url).Trim();
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || string.IsNullOrWhiteSpace(uri.Host))
            {
                return false;
            }

            // In certificates, the next byte is often one that looks like a zero ("contoso.com0"), and no site has a name like that
            var host = uri.SafeHost().TrimEnd('.');
            var lastLabel = host[(host.LastIndexOf('.') + 1)..];
            if (lastLabel.Length != host.Length && lastLabel.Any(char.IsAsciiDigit) && lastLabel.Any(char.IsAsciiLetter) && !lastLabel.StartsWith("xn--", StringComparison.OrdinalIgnoreCase) && !IPAddress.TryParse(host, out _))
            {
                return false;
            }

            AddIoc(IocType.Url, url);
            if (layer < MaxLayers && LinkWrappers.Destination(uri) is var destination && destination != uri && UrlRegex().Match(destination.OriginalString) is { Success: true } passedOn)
            {
                // The well-known site in front only passes its visitor on
                AddUrl(TrimTrailingUrlPunctuation(passedOn.Value), layer + 1);
            }

            if (IPAddress.TryParse(host, out var hostIp))
            {
                AddIp(hostIp);
            }
            else if (IsValidDomain(host, isAddress: true))
            {
                AddIoc(IocType.Domain, host.ToLowerInvariant());
            }

            return true;
        }

        // An address can pass its visitor on to another one, whose signs are not always encoded. A text can be nothing but such
        // addresses, so there is an end to it.
        void AddPassedOn(string url)
        {
            const int most = 2;
            const int behindScheme = 8;
            var at = Math.Min(url.Length, behindScheme);
            for (var count = 0; count < most && url.IndexOf("http", at, StringComparison.OrdinalIgnoreCase) is var next and >= 0;)
            {
                at = next + 1;
                if (url[next - 1] is '&' or '=' && url.AsSpan(next + 4).StartsWith("://") | url.AsSpan(next + 4).StartsWith("s://", StringComparison.OrdinalIgnoreCase))
                {
                    var end = url.IndexOf('&', next) is var sign and >= 0 ? sign : url.Length;
                    AddUrl(TrimTrailingUrlPunctuation(url[next..end]), MaxLayers - 1);
                    (at, count) = (end, count + 1);
                }
            }
        }

        // 1. CVEs
        if (refanged.Contains("CVE-", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var match in Each(CveRegex(), refanged))
            {
                AddIoc(IocType.Cve, match.Value.ToUpperInvariant());
            }
        }

        // 2. Cryptographic hashes (SHA-256, SHA-1, MD5) via a single linear O(N) scan so multi-megabyte
        // runs of hex characters (e.g. 4 MB of 'A') never trigger millions of regex lookbehind checks.
        ExtractHexHashes(refanged, counts, AddIoc);

        // 3. URLs (mask matched URLs before bare domain extraction so URL paths don't create false domains)
        var hasScheme = refanged.Contains("://", StringComparison.Ordinal);
        var maskedForBareDomains = hasScheme ? UrlRegex().Replace(refanged, match =>
        {
            var cleaned = TrimTrailingUrlPunctuation(match.Value);

            // In JSON and in scripts, the quotation mark behind an address has such a sign in front of it
            var behind = match.Index + match.Length;
            cleaned = cleaned.EndsWith('\\') && behind < refanged.Length && refanged[behind] is '"' or '\'' ? TrimTrailingUrlPunctuation(cleaned.TrimEnd('\\')) : cleaned;
            if (cleaned.Contains('\\', StringComparison.Ordinal))
            {
                // Queries and patterns write a dot like this. Anything else is a sign of the text around the address, such as "\n".
                cleaned = cleaned.Replace(@"\.", ".", StringComparison.Ordinal);
                cleaned = SignOfTheText().Match(cleaned) is { Success: true } sign ? cleaned[..sign.Index] : cleaned.Replace('\\', '/');
            }

            cleaned = EndInCertificate().Replace(cleaned, string.Empty);
            if (LinkWrappers.Unwrap(cleaned) is var original && original != cleaned)
            {
                // The original address was encoded, so it has not been held to the rules for an address in text yet
                cleaned = TrimTrailingUrlPunctuation(UrlRegex().Match(original).Value);
            }

            var isAddress = AddUrl(cleaned);
            AddPassedOn(cleaned);
            return isAddress ? new string(' ', match.Length) : match.Value;
        }) : refanged;

        if (hasScheme)
        {
            foreach (var match in Each(OtherProtocolRegex(), refanged))
            {
                var host = match.Groups[1].Value;
                if (IPAddress.TryParse(host, out var hostIp))
                {
                    AddIp(hostIp);
                }
                else if (IsValidDomain(host, isAddress: true))
                {
                    AddIoc(IocType.Domain, host.ToLowerInvariant());
                }
            }
        }

        // Addresses that are a part of another one, to which it redirects its visitors
        if (refanged.Contains('%', StringComparison.Ordinal))
        {
            foreach (var match in Each(EncodedUrlRegex(), refanged))
            {
                var plain = match.Value;
                for (var layer = 0; layer < 3 && !plain.Contains("://", StringComparison.Ordinal); layer++)
                {
                    plain = Uri.UnescapeDataString(plain);
                }

                AddUrl(TrimTrailingUrlPunctuation(UrlRegex().Match(plain).Value));
            }
        }

        // 4. Emails (mask matched emails before bare domain extraction)
        if (maskedForBareDomains.Contains('@', StringComparison.Ordinal))
        {
            var textWithEmails = maskedForBareDomains;
            maskedForBareDomains = EmailRegex().Replace(maskedForBareDomains, match =>
            {
                if (IsPartOfPath(textWithEmails, match.Index))
                {
                    return match.Value;
                }

                var email = match.Value.ToLowerInvariant();
                var atIndex = email.LastIndexOf('@');
                if (atIndex > 0 && atIndex < email.Length - 1)
                {
                    var domain = email[(atIndex + 1)..];
                    if (IsValidDomain(domain, isAddress: false))
                    {
                        AddIoc(IocType.Email, email);
                        AddIoc(IocType.Domain, domain);
                        return new string(' ', match.Length);
                    }
                }

                return match.Value;
            });
        }

        // 5. IPv4 addresses
        var hasDot = refanged.Contains('.', StringComparison.Ordinal);
        if (hasDot)
        {
            foreach (var match in Each(Ipv4Regex(), refanged))
            {
                if (IPAddress.TryParse(match.Value, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    AddIp(ip);
                }
            }
        }

        // 6. IPv6 addresses
        if (refanged.Contains(':', StringComparison.Ordinal))
        {
            foreach (var match in Each(Ipv6Regex(), refanged))
            {
                var candidate = match.Value.Trim('[', ']');
                if (candidate.Contains(':') &&
                    IPAddress.TryParse(candidate, out var ip) &&
                    ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    AddIp(ip);
                }
            }
        }

        // 7. Standalone Domains
        if (maskedForBareDomains.Contains('.', StringComparison.Ordinal))
        {
            foreach (var match in Each(DomainRegex(), maskedForBareDomains))
            {
                var domain = match.Value.TrimEnd('.').ToLowerInvariant();
                if (isProgramCode && !IsWrittenAsData(maskedForBareDomains, match))
                {
                    continue;
                }

                if (IsValidDomain(domain, isAddress: false))
                {
                    AddIoc(IocType.Domain, domain);
                }
            }
        }

        // 8. Whoever makes a name harmless says that it is one, even if it could be the name of a file
        foreach (var match in ReferenceEquals(refanged, rawText) || isProgramCode ? [] : Each(DefangedDomainRegex(), rawText))
        {
            var domain = Refang(match.Value).TrimEnd('.').ToLowerInvariant();
            if (match.Value.AsSpan().ContainsAny('[', '(', '{') && IsValidDomain(domain, isAddress: true))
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
        var length = candidate.Length;
        var unbalanced = candidate.Count(c => c == ')') - candidate.Count(c => c == '(');
        while (length > 0 && TrailingUrlTrimChars.Contains(candidate[length - 1]))
        {
            // Preserve balanced closing parentheses inside URLs (e.g., Wikipedia links)
            if (candidate[length - 1] == ')' && unbalanced-- <= 0)
            {
                break;
            }

            length--;
        }

        return candidate[..length];
    }

    /// <param name="isAddress">True for the host of an address, which can neither be the name of a file nor two words of a text.</param>
    private static bool IsValidDomain(string candidate, bool isAddress)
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
        if (isAddress ? !TopLevelDomains.Contains(tld)
            : !ValidTlds.Contains(tld) || AmbiguousFileExtensions.Contains(tld))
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

    [GeneratedRegex(@"^[\w-]{1,63}(?:\.[\w-]{1,63}){1,20}\.?(?::[0-9]{1,5})?(?:[/?#]\S*)?$", RegexOptions.CultureInvariant)]
    private static partial Regex HostInFront();

    /// <summary>The name of a site at the beginning of a word, when it starts with "www." or a path follows.</summary>
    [GeneratedRegex(@"(?<![A-Za-z0-9_\u00C0-\u024F@/\\.:=%&?#+~-])(?<host>[Ww]{3}\.(?:[A-Za-z0-9\u00C0-\u024F-]{1,63}\.){1,8}[A-Za-z]{2,24}|(?:[A-Za-z0-9\u00C0-\u024F-]{1,63}\.){1,8}[a-z]{2,24}(?=(?::[0-9]{2,5})?/[\w?#%~-]))(?![\w.@-]{0,64}@|[A-Za-z0-9\u00C0-\u024F-])", RegexOptions.CultureInvariant)]
    private static partial Regex LinkWithoutProtocol();

    /// <summary>"[.]", "(dot)", "[://]" and "[at]", also with blanks around it.</summary>
    [GeneratedRegex(@"(?<=\w) ?[\[({] ?(?<sign>\.|dot|@|at) ?[\])}] ?(?=\w)|[\[({](?<sign>\.|://|:|/|@)[\])}]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BracketedSign();

    /// <summary>In capitals only, because these are ordinary words.</summary>
    [GeneratedRegex(@"\b([\w.+\-]{1,64}) AT ([\w\-]{1,63}(?: DOT [\w\-]{1,63}){1,10})\b", RegexOptions.CultureInvariant)]
    private static partial Regex SpelledOutEmail();

    /// <summary>Other forms of a dot, only behind a protocol or an "@". Elsewhere, these are the ends of sentences and remarks in brackets.</summary>
    [GeneratedRegex(@"(?:://|@)[\w\-.\[\]\u3002\uFF0E\uFF61]{1,200}(?: DOT [\w\-.\[\]\u3002\uFF0E\uFF61]{1,63}){0,10}", RegexOptions.CultureInvariant)]
    private static partial Regex HostWithOtherDots();

    [GeneratedRegex(@" DOT |[\u3002\uFF0E\uFF61]|\[\.|\.\]", RegexOptions.CultureInvariant)]
    private static partial Regex OtherDot();

    [GeneratedRegex(@"(?<![A-Za-z])(?:(?:h(?:[x*]{2}|t[x*]|[x*]t)p|ttp|meow)(s?)|f[x*]p)(?=:[\\/]{2})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DefangedProtocol();

    [GeneratedRegex(@"\bhttps?:\\{2}(?=[A-Za-z0-9])[^\s<>""'`]{1,2000}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TurnedSlashes();

    /// <summary>"*.contoso.com" stands for all of its hosts.</summary>
    [GeneratedRegex(@"(?<![\w.*])\*\.(?=[A-Za-z0-9\-]{1,63}\.[A-Za-z0-9])", RegexOptions.CultureInvariant)]
    private static partial Regex AnyHost();

    /// <summary>A name with at least one dot in brackets.</summary>
    [GeneratedRegex(@"(?<![\w\-@./\])}])(?=[\w\-.]{0,253}[\[({])[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}(?:\.|[\[({](?:\.|dot)[\])}])){1,20}[A-Za-z]{2,24}(?![\w\-@])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DefangedDomainRegex();

    /// <summary>Also when it was written like this twice.</summary>
    [GeneratedRegex(@"&(?:(?:amp|#0{0,8}38|#x0{0,8}26);)+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Ampersand();

    [GeneratedRegex(@"&(?:quot|apos|lt|gt|#34|#39|#x22|#x27);", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex QuotationMark();

    [GeneratedRegex(@"https://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DefangHttpsRegex();

    [GeneratedRegex(@"http://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DefangHttpRegex();

    [GeneratedRegex(@"(?<!\[)@(?!\])", RegexOptions.CultureInvariant)]
    private static partial Regex DefangAtRegex();

    [GeneratedRegex(@"(?<!\[)\.(?!\])", RegexOptions.CultureInvariant)]
    private static partial Regex DefangDotRegex();

    private static void ExtractHexHashes(string text, IReadOnlyDictionary<IocType, int> counts, Action<IocType, string> addIoc)
    {
        var span = text.AsSpan();
        var i = 0;
        while (i < span.Length)
        {
            if (!char.IsAsciiHexDigit(span[i]))
            {
                i++;
                continue;
            }

            var start = i;
            while (i < span.Length && char.IsAsciiHexDigit(span[i]))
            {
                i++;
            }

            var len = i - start;
            if (len == 64 && counts.GetValueOrDefault(IocType.Sha256) < IndicatorLimits.MaxPerType)
            {
                addIoc(IocType.Sha256, text.Substring(start, 64).ToLowerInvariant());
            }
            else if (len == 40 && counts.GetValueOrDefault(IocType.Sha1) < IndicatorLimits.MaxPerType)
            {
                addIoc(IocType.Sha1, text.Substring(start, 40).ToLowerInvariant());
            }
            else if (len == 32 && counts.GetValueOrDefault(IocType.Md5) < IndicatorLimits.MaxPerType)
            {
                addIoc(IocType.Md5, text.Substring(start, 32).ToLowerInvariant());
            }
        }
    }

    [GeneratedRegex(@"\bCVE-(?:1999|20\d{2})-\d{4,7}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CveRegex();

    /// <summary>
    /// Brackets only belong to an address in pairs. A bar can separate it from the next one, which can also follow without
    /// anything between them. As a part of the address, the next one is behind a slash or a sign of a query.
    /// </summary>
    // Proofpoint lists the signs that it has replaced behind a semicolon, where other links end
    [GeneratedRegex(@"https?://urldefense\.(?:com|us|proofpoint\.com)/v3/__[^\s<>""'`]{1,2000}?__;[\w=\-]{0,1000}![\w!$~*\-]{0,500}|https?://(?:[^\s<>""'`()\]\},;|h]|h(?!ttps?://)|(?<=[^A-Za-z0-9.])h|\([^\s<>""'`()]{0,200}\)|\(|\|(?!https?:))+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UrlRegex();

    /// <summary>Behind a backslash, these stand for something else in JSON, in scripts and in invitations.</summary>
    [GeneratedRegex(@"\\(?:[nNrt0""'\\,;]|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2})", RegexOptions.CultureInvariant)]
    private static partial Regex SignOfTheText();

    /// <summary>The next byte behind an address in a certificate looks like a zero.</summary>
    [GeneratedRegex(@"(?<=\.(?:crl|crt|cer|p7c))0\S{0,2}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EndInCertificate();

    [GeneratedRegex(@"\b(?:s?ftps?|wss?|smb|ldaps?|tcp|udp|tls|ssh|telnet|rdp|irc|socks[45]?)://(?:[^\s/@<>""']{1,100}@)?([a-zA-Z0-9](?:[a-zA-Z0-9\-.]{0,250}[a-zA-Z0-9])?)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OtherProtocolRegex();

    [GeneratedRegex(@"\bhttps?%(?:25){0,2}3A(?:%(?:25){0,2}2F){2}[^\s<>""'`()\]\},;&|]{4,2000}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EncodedUrlRegex();

    /// <summary>What is behind a slash can belong to a link, or to the number of a message in angle brackets.</summary>
    private static bool IsPartOfPath(string text, int index)
    {
        const int longest = 500;
        if (index == 0 || text[index - 1] != '/')
        {
            return false;
        }

        var before = text.AsSpan(Math.Max(0, index - longest)..index);
        before = before[(before.LastIndexOfAny(" \t\r\n\"") + 1)..];
        if (before.EndsWith("://"))
        {
            // What is in front of the "@" is no address, and what is behind it is the site
            return false;
        }

        return before.LastIndexOf('<') > before.LastIndexOf('>') || before.Contains("://", StringComparison.Ordinal);
    }

    // Starting only at the beginning of a run, and stopping at the 64-character limit of RFC 5321, keeps this linear.
    // Without both, a long dotted string without an "@" is rescanned from every position.
    // A few letters and stars in front of it are what is left of a hidden address.
    [GeneratedRegex(@"(?<![a-zA-Z0-9._%+\-]|[\w*]\*)(?:[a-zA-Z0-9._%+\-]{1,64}=(?:[a-zA-Z0-9\-]{1,63}\.){1,5}[a-zA-Z]{2,24}|[a-zA-Z0-9._%+\-]{1,64})@(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b", RegexOptions.CultureInvariant)]
    private static partial Regex EmailRegex();

    [GeneratedRegex(@"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv4Regex();

    [GeneratedRegex(@"(?<![0-9a-zA-Z:])(?:(?:(?:::(?:ffff(?::0{1,4})?:)?)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}|:(?::[0-9a-fA-F]{1,4}){1,7})(?![0-9a-zA-Z:])", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv6Regex();

    // One backslash in front is that of a path, and two are those of a server
    [GeneratedRegex(@"(?<![a-zA-Z0-9\-_@./%])(?<!(?<!\\)\\)(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}(?![a-zA-Z0-9\-_])", RegexOptions.CultureInvariant)]
    private static partial Regex DomainRegex();
}
