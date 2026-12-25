using System.Text;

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
/// <param name="Domain">Set for the name of the organisation, which is this domain without its ending.</param>
internal sealed record Brand(string Name, IReadOnlyCollection<string> OwnDomains, bool MatchInsideWords = false, bool IsOrdinaryWord = false, string? Domain = null);

/// <param name="Points">What it adds to the risk of an address.</param>
internal sealed record BrandFinding(BrandMatch Match, string Brand, int Points, bool IsOwn)
{
    public static readonly BrandFinding None = new(BrandMatch.None, string.Empty, 0, false);
}

/// <summary>Finds brand names in host names and paths of sites that the brand does not own.</summary>
internal static class BrandImpersonation
{
    // Shorter ones differ from too many other words in one letter
    private const int MinTypoLength = 6;
    private const int MinOwnLength = 4;

    // Real words and companies
    private static readonly string[] NoTypos = ["citric", "goggle", "googly", "googles", "amazons", "amazone", "outlooks", "paypay", "iclouds"];

    // Short names such as "chase" or "entra" occur inside ordinary words ("purchase", "central"), so they only count
    // as a whole word. Long, invented names also count inside one, as in "securemicrosoftlogin".
    private static readonly string[] MicrosoftDomains =
    [
        "microsoft.com", "microsoftonline.com", "microsoftonline-p.com", "onmicrosoft.com", "microsoft365.com", "microsoftstream.com", "microsoftazuread-sso.com", "microsoftedge.com", "microsoftusercontent.com", "microsoftapp.net",
        "live.com", "office.com", "office.net", "office365.com", "outlook.com", "onedrive.com", "sharepoint.com", "sharepointonline.com", "windows.net", "windows.com", "azure.com", "azure.net", "azureedge.net", "bing.com", "msn.com",
        "visualstudio.com", "microsoftonline.us", "office365.us", "sharepoint.us", "microsoftonline.cn", "sharepoint.cn"
    ];

    private static readonly Brand[] Brands =
    [
        new("microsoft", MicrosoftDomains, MatchInsideWords: true),
        new("office365", MicrosoftDomains, MatchInsideWords: true),
        new("sharepoint", MicrosoftDomains, MatchInsideWords: true),
        new("onedrive", MicrosoftDomains, MatchInsideWords: true),
        new("outlook", MicrosoftDomains, IsOrdinaryWord: true),
        new("entra", MicrosoftDomains, IsOrdinaryWord: true),
        new("okta", ["okta.com", "okta-emea.com", "okta-gov.com"]),
        new("google", ["google.com", "googleapis.com", "googleusercontent.com", "google-analytics.com", "golang.org"]),
        new("gmail", ["google.com", "gmail.com"]),
        new("apple", ["apple.com", "icloud.com", "cdn-apple.com", "apple-dns.net", "apple-mapkit.com", "apple.news"], IsOrdinaryWord: true),
        new("icloud", ["icloud.com", "apple.com", "icloud-content.com"]),
        new("amazon", ["amazon.com", "amazonaws.com", "media-amazon.com", "ssl-images-amazon.com", "amazon-adsystem.com", "amazon.jobs"]),
        new("paypal", ["paypal.com", "paypalobjects.com", "paypal.me", "paypal-communication.com", "paypal-community.com", "paypal-corp.com"], MatchInsideWords: true),
        new("docusign", ["docusign.com", "docusign.net"], MatchInsideWords: true),
        new("dropbox", ["dropbox.com", "dropboxusercontent.com", "dropboxstatic.com", "dropboxapi.com", "dropboxforum.com", "dropbox-dns.com"], MatchInsideWords: true),
        new("adobe", ["adobe.com", "adobe.io"]),
        new("citrix", ["citrix.com"]),
        new("linkedin", ["linkedin.com"], MatchInsideWords: true),
        new("netflix", ["netflix.com", "netflix.net"], MatchInsideWords: true),
        new("chase", ["chase.com"], IsOrdinaryWord: true),
        new("wellsfargo", ["wellsfargo.com"], MatchInsideWords: true),
        new("dhl", ["dhl.com"]),
        new("fedex", ["fedex.com"]),
        new("usps", ["usps.com", "usps.gov"])
    ];

    // Where companies of this size have their own name, unlike under endings that anyone can get for little or no money
    private static readonly string[] NationalEndings =
    [
        "ae", "at", "be", "ca", "ch", "cn", "com.ar", "com.au", "com.br", "com.cn", "com.hk", "com.mx", "com.sg", "com.tr", "com.tw", "co.id", "co.il", "co.in", "co.jp", "co.kr", "co.nz", "co.th", "co.uk", "co.za", "cz", "de", "dk", "es",
        "eu", "fi", "fr", "gr", "hu", "ie", "in", "it", "jp", "lu", "nl", "no", "pl", "pt", "ro", "sa", "se", "sg", "sk", "uk"
    ];

    /// <summary>
    /// The known brands and the names of the organisation. Attackers register "contoso-login.com" or "c0ntoso.com" for the
    /// people who work there.
    /// </summary>
    public static IReadOnlyList<Brand> WithNamesOf(IReadOnlyCollection<string> ownDomains) =>
    [
        .. ownDomains.Select(domain => PhishingInspector.GetRegistrableDomain(domain.Trim().Trim('.'))).Where(domain => !WellKnownDomains.Contains(domain)).Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(domain => (Domain: domain, Name: domain.Split('.')[0])).Where(own => own.Name.Length >= MinOwnLength)
            .Select(own => new Brand(own.Name, ownDomains, MatchInsideWords: own.Name.Length > MinTypoLength || !own.Name.All(char.IsAsciiLetter), Domain: own.Domain)),
        .. Brands
    ];

    /// <summary>Finds a brand in the display name of a sender whose address does not belong to it.</summary>
    public static string? FindInDisplayName(string displayName, string registrableDomain)
    {
        var name = displayName.ToLowerInvariant();
        var plain = ToAsciiLookalike(name);
        return Brands.FirstOrDefault(brand =>
            !brand.IsOrdinaryWord &&
            !IsOwnedBy(brand, registrableDomain) &&
            (Mentions(brand, name, Words(name)) || Mentions(brand, plain, Words(plain))))?.Name;
    }

    /// <param name="brands">With the names of the organisation, or only the known ones.</param>
    public static BrandFinding Find(string unicodeHost, string registrableDomain, string path, IReadOnlyList<Brand>? brands = null)
    {
        var host = unicodeHost.ToLowerInvariant();
        var hostWords = Words(host);
        var lookalikeHost = ToAsciiLookalike(host);
        var lookalikeWords = Words(lookalikeHost);

        // A name with a hyphen is one name
        lookalikeWords.UnionWith(lookalikeHost.Split('.').Where(label => label.Contains('-', StringComparison.Ordinal)));
        var sameHeight = lookalikeWords.Select(SameHeight).ToHashSet(StringComparer.Ordinal);
        var pathWords = Words(path.ToLowerInvariant());

        // Under the name of the organisation, "contoso.vendor.com" is its page at a company that it works with
        var registered = host[^Math.Min(host.Length, registrableDomain.Length)..].Split('.')[0];
        var registeredWords = Words(registered);
        var isHosted = WellKnownDomains.Contains(registrableDomain);
        var best = BrandFinding.None;
        foreach (var brand in brands ?? Brands)
        {
            var isOwn = brand.Domain is not null;
            if (IsOwnedBy(brand, registrableDomain) || (isOwn && isHosted))
            {
                continue;
            }

            var (match, points) = Mentions(brand, isOwn ? registered : host, isOwn ? registeredWords : hostWords) ? (BrandMatch.Host, isOwn ? 20 : 30)
                : (lookalikeHost != host && Mentions(brand, lookalikeHost, lookalikeWords)) || (!brand.IsOrdinaryWord && !hostWords.Contains(brand.Name) && sameHeight.Contains(SameHeight(brand.Name))) ? (BrandMatch.Lookalike, 45)
                : IsTypo(brand, lookalikeWords) ? (BrandMatch.Typo, isOwn ? 30 : 20)
                : pathWords.Contains(brand.Name) || (isOwn && Mentions(brand, host, hostWords)) ? (BrandMatch.Path, 10)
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
        (brand.Domain is null && registrableDomain.IndexOf('.') is var dot and > 0 && registrableDomain.AsSpan(0, dot).Equals(brand.Name, StringComparison.OrdinalIgnoreCase) && NationalEndings.Contains(registrableDomain[(dot + 1)..], StringComparer.OrdinalIgnoreCase));

    /// <summary>"I" and "l" are the same stroke in many fonts, as in "paypaI" and "linkedln".</summary>
    private static string SameHeight(string word) => word.Replace('i', 'l');

    private static bool IsTypo(Brand brand, HashSet<string> words) =>
        brand.Name.Length >= MinTypoLength && words.Any(word => word[0] == brand.Name[0] && !NoTypos.Contains(word, StringComparer.Ordinal) && IsOneEditAway(word, brand.Name));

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
        words.Contains(brand.Name) || (brand.MatchInsideWords && text.Contains(brand.Name, StringComparison.Ordinal));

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
                _ => ch
            });
        }

        return text.Replace("rn", "m").Replace("vv", "w").ToString();
    }
}
