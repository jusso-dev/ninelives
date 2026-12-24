using System.Text;

namespace NineLives.Core.Services;

/// <summary>How a host or path refers to a brand that does not own the site.</summary>
internal enum BrandMatch
{
    None,
    /// <summary>The path mentions the brand. Weak on its own: integration and news pages do this too.</summary>
    Path,
    /// <summary>The host name contains the brand.</summary>
    Host,
    /// <summary>The host name imitates the brand with look-alike characters, which has no innocent explanation.</summary>
    Lookalike
}

/// <summary>Finds brand names in host names and paths of sites that the brand does not own.</summary>
internal static class BrandImpersonation
{
    /// <param name="IsOrdinaryWord">Also a surname or an everyday word, so it says nothing in the name of a person.</param>
    private sealed record Brand(string Name, string[] OwnDomains, bool MatchInsideWords = false, bool IsOrdinaryWord = false);

    // Short names such as "chase" or "entra" occur inside ordinary words ("purchase", "central"), so they only count
    // as a whole word. Long, invented names also count inside one, as in "securemicrosoftlogin".
    private static readonly Brand[] Brands =
    [
        new("microsoft", ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "windows.net", "azure.com"], MatchInsideWords: true),
        new("office365", ["microsoft.com", "office365.com", "office.com"], MatchInsideWords: true),
        new("sharepoint", ["sharepoint.com", "microsoft.com"], MatchInsideWords: true),
        new("onedrive", ["onedrive.com", "live.com", "microsoft.com"], MatchInsideWords: true),
        new("outlook", ["outlook.com", "live.com", "microsoft.com", "office.com", "office365.com"], IsOrdinaryWord: true),
        new("entra", ["microsoft.com", "microsoftonline.com"], IsOrdinaryWord: true),
        new("okta", ["okta.com"]),
        new("google", ["google.com", "googleapis.com", "googleusercontent.com"]),
        new("gmail", ["google.com", "gmail.com"]),
        new("apple", ["apple.com", "icloud.com"], IsOrdinaryWord: true),
        new("icloud", ["icloud.com", "apple.com"]),
        new("amazon", ["amazon.com", "amazonaws.com", "amazon.co.uk", "amazon.de", "amazon.com.au", "amazon.co.jp"]),
        new("paypal", ["paypal.com", "paypalobjects.com"], MatchInsideWords: true),
        new("docusign", ["docusign.com", "docusign.net"], MatchInsideWords: true),
        new("dropbox", ["dropbox.com"], MatchInsideWords: true),
        new("adobe", ["adobe.com"]),
        new("citrix", ["citrix.com"]),
        new("linkedin", ["linkedin.com"], MatchInsideWords: true),
        new("netflix", ["netflix.com"], MatchInsideWords: true),
        new("chase", ["chase.com"], IsOrdinaryWord: true),
        new("wellsfargo", ["wellsfargo.com"], MatchInsideWords: true),
        new("dhl", ["dhl.com", "dhl.de"]),
        new("fedex", ["fedex.com"]),
        new("usps", ["usps.com"])
    ];

    /// <summary>Finds a brand in the display name of a sender whose address does not belong to it.</summary>
    public static string? FindInDisplayName(string displayName, string registrableDomain)
    {
        var name = displayName.ToLowerInvariant();
        var plain = ToAsciiLookalike(name);
        return Brands.FirstOrDefault(brand =>
            !brand.IsOrdinaryWord &&
            !brand.OwnDomains.Contains(registrableDomain, StringComparer.OrdinalIgnoreCase) &&
            (Mentions(brand, name, Words(name)) || Mentions(brand, plain, Words(plain))))?.Name;
    }

    public static (BrandMatch Match, string Brand) Find(string unicodeHost, string registrableDomain, string path)
    {
        var host = unicodeHost.ToLowerInvariant();
        var hostWords = Words(host);
        var lookalikeHost = ToAsciiLookalike(host);
        var lookalikeWords = Words(lookalikeHost);
        var pathWords = Words(path.ToLowerInvariant());
        (BrandMatch Match, string Brand) best = (BrandMatch.None, string.Empty);

        foreach (var brand in Brands)
        {
            if (brand.OwnDomains.Contains(registrableDomain, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            var match = Mentions(brand, host, hostWords) ? BrandMatch.Host
                : lookalikeHost != host && Mentions(brand, lookalikeHost, lookalikeWords) ? BrandMatch.Lookalike
                : pathWords.Contains(brand.Name) ? BrandMatch.Path
                : BrandMatch.None;
            if (match > best.Match)
            {
                best = (match, brand.Name);
            }
        }

        return best;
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
