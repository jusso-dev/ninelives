using System.Collections.Frozen;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>How a host or path refers to a brand that does not own the site.</summary>
internal enum BrandMatch
{
    None,
    /// <summary>The path mentions the brand. Weak on its own: integration and news pages do this too.</summary>
    Path,
    /// <summary>The host name differs from the brand in one letter, as after a typing error.</summary>
    Typo,
    /// <summary>The host name contains the brand.</summary>
    Host,
    /// <summary>The host name imitates the brand with look-alike characters, which has no innocent explanation.</summary>
    Lookalike
}

/// <param name="IsOrdinaryWord">Also a surname or an everyday word, so it says nothing in the name of a person.</param>
/// <param name="National">Under these endings, the name belongs to the brand as well.</param>
/// <param name="Domain">Set for the name of the organisation, which is this domain without its ending.</param>
internal sealed record Brand(string Name, IReadOnlyCollection<string> OwnDomains, bool MatchInsideWords = false, bool IsOrdinaryWord = false, IReadOnlySet<string>? National = null, string? Domain = null);

/// <param name="Points">What it adds to the risk of an address.</param>
internal sealed record BrandFinding(BrandMatch Match, string Brand, int Points, bool IsOwn)
{
    public static readonly BrandFinding None = new(BrandMatch.None, string.Empty, 0, false);
}

/// <summary>Finds brand names in host names and paths of sites that the brand does not own.</summary>
internal static partial class BrandImpersonation
{
    // Shorter ones differ from too many other words in one letter
    private const int MinTypoLength = 6;
    private const int MinOwnLength = 4;

    // Between two dots
    private const int MaxLabelLength = 63;

    // Real words and companies
    private static readonly string[] NoTypos = ["citric", "citrin", "goggle", "googie", "googly", "googles", "amazons", "amazone", "outlooks", "papal", "paypay", "iclouds", "i-cloud"];

    // Libraries have a "drop-box"
    private const string AlsoAThing = "dropbox";

    // What attackers put next to a brand, often without a hyphen
    private static readonly string[] BaitWords =
    [
        "account", "accounts", "alert", "alerts", "auth", "bank", "billing", "care", "confirm", "customer", "delivery", "email", "help", "hr", "id", "login", "logon", "mail", "my", "online", "password", "pay", "payment", "payments", "portal",
        "recovery", "refund", "reset", "secure", "security", "service", "services", "signin", "sso", "support", "team", "tracking", "update", "verify", "web"
    ];

    // Customers of Microsoft have their names in front of this one, and anyone can be a customer
    public const string TenantEnding = ".onmicrosoft.com";

    // Short names such as "chase" or "entra" occur inside ordinary words ("purchase", "central"), so they only count
    // as a whole word. Long, invented names also count inside one, as in "securemicrosoftlogin".
    private static readonly string[] MicrosoftDomains =
    [
        "microsoft.com", "microsoftonline.com", "microsoftonline-p.com", "microsoft365.com", "microsoftstream.com", "microsoftazuread-sso.com", "microsoftedge.com", "microsoftusercontent.com", "microsoftapp.net",
        "live.com", "office.com", "office.net", "office365.com", "outlook.com", "onedrive.com", "sharepoint.com", "sharepointonline.com", "windows.net", "windows.com", "azure.com", "azure.net", "azureedge.net", "bing.com", "msn.com",
        "visualstudio.com", "microsoftonline.us", "office365.us", "sharepoint.us", "microsoftonline.cn", "sharepoint.cn"
    ];

    private static readonly string[] NationalEndings =
    [
        "ae", "at", "be", "ca", "ch", "cn", "com.ar", "com.au", "com.br", "com.cn", "com.hk", "com.mx", "com.sg", "com.tr", "com.tw", "co.id", "co.il", "co.in", "co.jp", "co.kr", "co.nz", "co.th", "co.uk", "co.za", "cz", "de", "dk", "es",
        "eu", "fi", "fr", "gr", "hu", "ie", "in", "it", "jp", "lu", "nl", "no", "pl", "pt", "ro", "sa", "se", "sg", "sk", "uk"
    ];

    private static readonly FrozenSet<string> NationalEndingSet = NationalEndings.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    internal static bool IsNationalEnding(string ending) => NationalEndingSet.Contains(ending);

    // Who has a name in a country was read from the name servers in December 2026. Some belong to somebody else, or to nobody.
    private static readonly Brand[] Brands =
    [
        new("microsoft", MicrosoftDomains, MatchInsideWords: true, National: EverywhereBut("")),
        new("office365", MicrosoftDomains, MatchInsideWords: true, National: EverywhereBut("cn com.cn com.tr co.jp co.kr co.th co.uk fr ie jp sa uk")),
        new("sharepoint", MicrosoftDomains, MatchInsideWords: true, National: In("com.cn com.hk eu fr jp")),
        new("onedrive", MicrosoftDomains, MatchInsideWords: true, National: EverywhereBut("cn com.ar com.tr co.in co.jp co.nz co.th fi gr lu nl no pt sa uk")),
        new("outlook", MicrosoftDomains, IsOrdinaryWord: true, National: EverywhereBut("ae ca ch cn com.cn com.hk com.sg com.tw co.in co.jp co.kr co.uk co.za es fi gr nl no pl se uk")),
        new("entra", MicrosoftDomains, IsOrdinaryWord: true),
        new("okta", ["okta.com", "okta-emea.com", "okta-gov.com"], National: EverywhereBut("ca cn com.au com.br com.cn com.sg com.tr com.tw co.id co.in co.jp co.kr co.nz co.th dk eu fr gr hu jp sa sk uk")),
        new("google", ["google.com", "googleapis.com", "googleusercontent.com", "google-analytics.com", "googlepay.com", "googlemail.com", "golang.org"], National: EverywhereBut("")),
        new("gmail", ["google.com", "gmail.com", "googlemail.com"], National: EverywhereBut("be ch cn com.ar com.au com.cn com.sg com.tw co.jp co.nz co.uk co.za cz es eu hu in it jp pl sk uk")),
        new("apple", ["apple.com", "icloud.com", "cdn-apple.com", "apple-dns.net", "apple-mapkit.com", "appleaccount.com", "appleid.com", "applecare.com", "apple.news"], IsOrdinaryWord: true, National: EverywhereBut("com.ar com.hk co.id co.il gr lu")),
        new("icloud", ["icloud.com", "apple.com", "icloud-content.com"], National: In("ch com.cn de es eu fi fr hu ie jp nl pt ro se sk uk")),
        new("amazon", ["amazon.com", "amazonaws.com", "media-amazon.com", "ssl-images-amazon.com", "amazon-adsystem.com", "amazonpay.com", "amazon.jobs", "amazonwebservices.com", "amazonwebservices.eu", "amazonwebservices.com.cn", "amazon.com.be", "amazon.eg"], National: EverywhereBut("be")),
        new("paypal", ["paypal.com", "paypalobjects.com", "paypal.me", "paypal-communication.com", "paypal-community.com", "paypal-corp.com"], MatchInsideWords: true, National: EverywhereBut("cn gr sk")),
        new("docusign", ["docusign.com", "docusign.net"], MatchInsideWords: true, National: EverywhereBut("cn com.ar com.cn com.hk com.tr co.id co.in co.jp co.kr co.th eu hu ie sa sk")),
        new("dropbox", ["dropbox.com", "dropboxusercontent.com", "dropboxstatic.com", "dropboxapi.com", "dropboxforum.com", "dropbox-dns.com"], MatchInsideWords: true, National: In("ae at ch com.hk com.tr com.tw co.id co.in co.jp co.kr co.th co.uk de es eu fr gr hu ie jp lu pt se uk")),
        new("adobe", ["adobe.com", "adobe.io", "adobelogin.com", "adobesign.com", "echosign.com"], National: EverywhereBut("ae cn com.cn com.tw co.id co.il co.th hu jp sa sk")),
        new("citrix", ["citrix.com", "citrixonline.com"], National: EverywhereBut("ae at ch cn com.ar com.cn com.hk co.id co.th cz eu gr hu pl pt sa sk uk")),
        new("linkedin", ["linkedin.com"], MatchInsideWords: true, National: EverywhereBut("com.cn com.sg com.tw co.il co.in co.kr co.za eu gr hu ro sa sk")),
        new("netflix", ["netflix.com", "netflix.net"], MatchInsideWords: true, National: EverywhereBut("co.th sa")),
        new("chase", ["chase.com", "chasebank.com", "chasepay.com"], IsOrdinaryWord: true, National: In("ca ch com.ar com.au com.br com.hk com.mx com.sg co.in co.jp co.uk de es eu fi fr it lu no pt se sg sk uk")),
        new("wellsfargo", ["wellsfargo.com"], MatchInsideWords: true, National: EverywhereBut("cn com.ar co.id co.jp co.kr co.th co.uk cz fi gr hu no sa se sk uk")),
        new("dhl", ["dhl.com"], National: EverywhereBut("cn com.ar com.cn sa")),
        new("fedex", ["fedex.com"], National: EverywhereBut("cn com.ar com.mx com.tr co.kr co.za cz es fi no sa sk uk")),
        new("usps", ["usps.com", "usps.gov"])
    ];

    private static FrozenSet<string> In(string endings) => endings.Split(' ').ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static FrozenSet<string> EverywhereBut(string endings) => NationalEndings.Except(endings.Split(' ')).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The known brands and the names of the organisation. Attackers register "contoso-login.com" or "c0ntoso.com" for the
    /// people who work there.
    /// </summary>
    public static IReadOnlyList<Brand> WithNamesOf(IReadOnlyCollection<string> ownDomains) =>
    [
        .. ownDomains.Select(domain => PhishingInspector.GetRegistrableDomain(domain.Trim().Trim('.'))).Where(domain => !WellKnownDomains.Contains(domain)).Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(domain => (Domain: domain, Name: domain.Split('.')[0])).Where(own => own.Name.Length >= MinOwnLength)
            .Select(own => new Brand(own.Name, [.. ownDomains, own.Domain, own.Name + TenantEnding], MatchInsideWords: own.Name.Length > MinTypoLength || !own.Name.All(char.IsAsciiLetter), Domain: own.Domain)),
        .. Brands
    ];

    /// <summary>True for two sites of one company, such as "paypal.me" and "paypal.com".</summary>
    public static bool HaveSameBrand(string site, string other) => Brands.Any(brand => IsOwnedBy(brand, site) && IsOwnedBy(brand, other));

    public static bool IsOfKnownBrand(string registrableDomain) => Brands.Any(brand => IsOwnedBy(brand, registrableDomain));

    /// <summary>Finds a brand in the display name of a sender whose address does not belong to it.</summary>
    public static string? FindInDisplayName(string displayName, string registrableDomain) => FindInDisplayName(displayName, registrableDomain, Brands);

    /// <summary>The same for the name of the organisation, which services that write for it use as well.</summary>
    /// <param name="brands">From <see cref="WithNamesOf"/>.</param>
    public static string? FindOwnInDisplayName(string displayName, string registrableDomain, IEnumerable<Brand> brands) =>
        FindInDisplayName(displayName, registrableDomain, brands.Where(brand => brand.Domain is not null));

    private static string? FindInDisplayName(string displayName, string registrableDomain, IEnumerable<Brand> brands)
    {
        // Nobody sees more of it. A bar is as good as an "l" there, and "Micro-soft" is not a name of its own.
        const int maxName = 500;
        var name = ReadableText.Of(displayName[..Math.Min(displayName.Length, maxName)]).ToLowerInvariant();
        var plain = ToAsciiLookalike(name).Replace('|', 'l');
        var joined = NameSeparator().Replace(plain, string.Empty);
        var (nameWords, plainWords, joinedWords) = (Words(name), Words(plain), Words(joined));
        return brands.FirstOrDefault(brand =>
            !brand.IsOrdinaryWord &&
            !IsOwnedBy(brand, registrableDomain) &&
            (Mentions(brand, name, nameWords) || Mentions(brand, plain, plainWords) || (brand.Name.Length >= MinTypoLength && brand.Name != AlsoAThing && joinedWords.Contains(brand.Name)) || IsSameHeight(brand, plainWords)))?.Name;
    }

    /// <summary>The text with ordinary letters for those that only look like them.</summary>
    public static string ReadLetters(string text) => ToAsciiLookalike(ReadableText.Of(text).ToLowerInvariant());

    [GeneratedRegex(@"(?<=\p{L})[\-._](?=\p{L})", RegexOptions.CultureInvariant)]
    private static partial Regex NameSeparator();

    /// <param name="brands">With the names of the organisation, or only the known ones.</param>
    public static BrandFinding Find(string unicodeHost, string registrableDomain, string path, IReadOnlyList<Brand>? brands = null)
    {
        var host = unicodeHost.ToLowerInvariant();
        if (host == TenantEnding[1..])
        {
            return BrandFinding.None;
        }

        host = host.EndsWith(TenantEnding, StringComparison.Ordinal) ? host[..^TenantEnding.Length] : host;
        var hostWords = Words(host);
        var lookalikeHost = ToAsciiLookalike(host);
        var lookalikeWords = Words(lookalikeHost);
        var pathWords = Words(path.ToLowerInvariant());

        // Under the name of the organisation, "contoso.vendor.com" is its page at a company that it works with
        var registered = registrableDomain.EndsWith(TenantEnding, StringComparison.OrdinalIgnoreCase) ? host[(host.LastIndexOf('.') + 1)..] : host[^Math.Min(host.Length, registrableDomain.Length)..].Split('.')[0];
        var registeredWords = Words(registered);

        // A name with a hyphen is one name
        var lookalikeName = ToAsciiLookalike(registered);
        var nameWords = Words(lookalikeName);
        nameWords.Add(lookalikeName);
        var allWords = lookalikeWords.Union(nameWords).ToHashSet(StringComparer.Ordinal);
        if (IsOfAuthority(registrableDomain))
        {
            // Nobody gets a name there to imitate another one
            nameWords.Clear();
            allWords.Clear();
        }

        var isAtProvider = WellKnownDomains.Contains(registrableDomain) && !PublicSuffixes.IsOfHoster(registrableDomain);

        // "windows.net" is Microsoft's, but anyone can get "microsoft-login.blob.core.windows.net"
        var isOfCustomer = WellKnownDomains.IsSiteOfCustomer(host);
        var best = BrandFinding.None;
        foreach (var brand in brands ?? Brands)
        {
            var isOwn = brand.Domain is not null;
            if ((IsOwnedBy(brand, registrableDomain) && (isOwn || !isOfCustomer)) || (isOwn && isAtProvider))
            {
                continue;
            }

            var (match, points) = Mentions(brand, isOwn ? registered : host, isOwn ? registeredWords : hostWords) ? (BrandMatch.Host, isOwn ? 20 : 30)
                : isOwn ? Mentions(brand, lookalikeName, nameWords) || IsSameHeight(brand, nameWords) ? (BrandMatch.Lookalike, 45)
                    : IsTypo(brand, nameWords) ? (BrandMatch.Typo, 20)
                    : Mentions(brand, lookalikeHost, lookalikeWords) ? (BrandMatch.Path, 10)
                    : (BrandMatch.None, 0)
                : (lookalikeHost != host && Mentions(brand, lookalikeHost, lookalikeWords)) || IsSameHeight(brand, allWords) ? (BrandMatch.Lookalike, 45)
                : IsTypo(brand, allWords) ? (BrandMatch.Typo, 20)
                : pathWords.Contains(brand.Name) ? (BrandMatch.Path, 10)
                : (BrandMatch.None, 0);
            if (points > best.Points)
            {
                best = new BrandFinding(match, brand.Domain ?? brand.Name, points, isOwn);
            }
        }

        return best;
    }

    private static bool IsOwnedBy(Brand brand, string registrableDomain) =>
        WellKnownDomains.IsWithin(registrableDomain, brand.OwnDomains) ||
        (brand.National is { } national && registrableDomain.IndexOf('.') is var dot and > 0 && registrableDomain.AsSpan(0, dot).Equals(brand.Name, StringComparison.OrdinalIgnoreCase) && national.Contains(registrableDomain[(dot + 1)..]));

    /// <summary>True for a public body or a university, such as "example.edu" and "example.gov.uk".</summary>
    private static bool IsOfAuthority(string registrableDomain) =>
        registrableDomain.Split('.') is { Length: > 1 } parts && (parts[^1] is "gov" or "edu" or "mil" || (parts.Length > 2 && parts[^1].Length == 2 && parts[^2] is "gov" or "edu" or "mil" or "ac"));

    /// <summary>"I" and "l" are the same stroke in many fonts, as in "paypaI" and "linkedln". Short names would become others.</summary>
    private static bool IsSameHeight(Brand brand, HashSet<string> words) =>
        brand.Name.Length >= MinTypoLength && !brand.IsOrdinaryWord && words.Any(word => word.Length == brand.Name.Length && word != brand.Name && !NoTypos.Contains(word, StringComparer.Ordinal) && word.Replace('i', 'l') == brand.Name.Replace('i', 'l'));

    private static bool IsTypo(Brand brand, HashSet<string> words) =>
        brand.Name.Length >= MinTypoLength && words.Any(word =>
            word.StartsWith(brand.Name[0]) && !NoTypos.Contains(word, StringComparer.Ordinal) && IsOneEditAway(word, brand.Name));

    /// <summary>One letter more, less or different, or two that have changed places.</summary>
    private static bool IsOneEditAway(string word, string name)
    {
        if (Math.Abs(word.Length - name.Length) > 1 || word == name)
        {
            return false;
        }

        var start = word.AsSpan().CommonPrefixLength(name);
        if (word.Length == name.Length)
        {
            return word.AsSpan(start + 1).SequenceEqual(name.AsSpan(start + 1)) ||
                (start + 1 < word.Length && word[start] == name[start + 1] && word[start + 1] == name[start] && word.AsSpan(start + 2).SequenceEqual(name.AsSpan(start + 2)));
        }

        return word.Length > name.Length ? word.AsSpan(start + 1).SequenceEqual(name.AsSpan(start)) : word.AsSpan(start).SequenceEqual(name.AsSpan(start + 1));
    }

    private static bool Mentions(Brand brand, string text, HashSet<string> words) =>
        words.Contains(brand.Name) || (brand.MatchInsideWords ? text.Contains(brand.Name, StringComparison.Ordinal)
            : words.Any(word => word.Length <= MaxLabelLength && word.IndexOf(brand.Name, StringComparison.Ordinal) is var at and >= 0 && IsBait(word.AsSpan(0, at)) && IsBait(word.AsSpan(at + brand.Name.Length))));

    /// <summary>True for "secure" and "loginhelp", and for nothing at all.</summary>
    private static bool IsBait(ReadOnlySpan<char> text)
    {
        // Whether the text up to there is made of these words
        Span<bool> isMade = stackalloc bool[MaxLabelLength + 1];
        isMade.Clear();
        isMade[0] = true;
        for (var end = 1; end <= text.Length; end++)
        {
            foreach (var word in BaitWords)
            {
                isMade[end] |= end >= word.Length && isMade[end - word.Length] && text[..end].EndsWith(word, StringComparison.Ordinal);
            }
        }

        return isMade[text.Length];
    }

    /// <summary>Splits on everything except letters, so "microsoft-365.login" gives "microsoft" and "login".</summary>
    private static HashSet<string> Words(string text)
    {
        var words = new HashSet<string>(StringComparer.Ordinal);
        var start = -1;
        for (var i = 0; i <= text.Length; i++)
        {
            if (i < text.Length && char.IsLetter(text[i]))
            {
                start = start < 0 ? i : start;
            }
            else if (start >= 0)
            {
                words.Add(text[start..i]);
                start = -1;
            }
        }

        return words;
    }

    /// <summary>
    /// Replaces characters that look like Latin letters: accents, common Cyrillic and Greek letters, digits used as
    /// letters, and "rn" and "vv", which read as "m" and "w" in many fonts.
    /// </summary>
    private static string ToAsciiLookalike(string host)
    {
        var text = new StringBuilder(host.Length);
        foreach (var ch in host)
        {
            // Accents are listed because the shipped binary has no Unicode normalisation (InvariantGlobalization)
            text.Append(ch switch
            {
                'а' or 'α' or 'ɑ' or 'à' or 'á' or 'â' or 'ã' or 'ä' or 'å' or 'ā' or 'ă' or 'ą' or 'ạ' or 'ả' => 'a',
                'с' or 'ϲ' or 'ç' or 'ć' or 'č' or 'ċ' => 'c',
                'ԁ' or 'ď' or 'đ' or 'ḍ' => 'd',
                'е' or 'ε' or '3' or 'è' or 'é' or 'ê' or 'ë' or 'ē' or 'ė' or 'ę' or 'ě' or 'ẹ' => 'e',
                'ğ' or 'ġ' or 'ģ' => 'g',
                'һ' or 'ħ' or 'ḥ' => 'h',
                'і' or 'ι' or 'ı' or 'ì' or 'í' or 'î' or 'ï' or 'ī' or 'į' or 'ị' => 'i',
                'ј' => 'j',
                'к' or 'κ' or 'ķ' or 'ḳ' => 'k',
                'ӏ' or 'ⅼ' or '1' or 'ł' or 'ļ' or 'ḷ' => 'l',
                'м' or 'ṃ' => 'm',
                'п' or 'ո' or 'ñ' or 'ń' or 'ň' or 'ņ' or 'ṇ' => 'n',
                'о' or 'ο' or 'օ' or '0' or 'ò' or 'ó' or 'ô' or 'õ' or 'ö' or 'ø' or 'ō' or 'ő' or 'ọ' => 'o',
                'р' or 'ρ' => 'p',
                'ŕ' or 'ř' or 'ṛ' => 'r',
                'ѕ' or '5' or 'ś' or 'š' or 'ş' or 'ș' or 'ṣ' => 's',
                'т' or 'τ' or 'ť' or 'ţ' or 'ț' or 'ṭ' => 't',
                'υ' or 'ս' or 'ù' or 'ú' or 'û' or 'ü' or 'ū' or 'ů' or 'ű' or 'ų' or 'ụ' => 'u',
                'ѵ' or 'ν' => 'v',
                'ԝ' => 'w',
                'х' or 'χ' => 'x',
                'у' or 'γ' or 'ý' or 'ÿ' => 'y',
                'ź' or 'ż' or 'ž' => 'z',

                // Vietnamese, in alphabetical order
                (>= '\u1EA0' and <= '\u1EB7') => 'a',
                (>= '\u1EB8' and <= '\u1EC7') => 'e',
                (>= '\u1EC8' and <= '\u1ECB') => 'i',
                (>= '\u1ECC' and <= '\u1EE3') or '\u01A1' => 'o',
                (>= '\u1EE4' and <= '\u1EF1') or '\u01B0' => 'u',
                (>= '\u1EF2' and <= '\u1EF9') => 'y',
                _ => ch
            });
        }

        return text.Replace("rn", "m").Replace("vv", "w").ToString();
    }
}
