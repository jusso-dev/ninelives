using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Reads the address of a link as browsers do. They accept any number of slashes behind the protocol, also backslashes and
/// none at all, and letters and dots in other forms, which filters that look for "https://contoso.com" do not find.
/// </summary>
internal static partial class BrowserAddress
{
    public static string Normalize(string address)
    {
        // Without a protocol, it is the one of the page. A file or an email has none, so it was made for the web.
        if (Protocol().Match(address) is not { Success: true } protocol)
        {
            return address.StartsWith("//", StringComparison.Ordinal) && address.Length > 2 && address[2] is not ('/' or '\\') ? Normalize($"https:{address}") : address;
        }

        var rest = address[protocol.Length..];
        var end = rest.AsSpan().IndexOfAny('/', '\\') is var slash && rest.AsSpan().IndexOfAny('?', '#') is var query && slash >= 0 && query >= 0 ? Math.Min(slash, query) : Math.Max(slash, query);
        var authority = end < 0 ? rest : rest[..end];
        rest = end < 0 ? string.Empty : rest[end..];
        var path = rest.AsSpan().IndexOfAny('?', '#') is var mark and >= 0 ? rest[..mark] : rest;
        var host = authority.LastIndexOf('@') + 1;
        return $"{protocol.Groups[1].Value}://{authority[..host]}{ReadHost(authority[host..])}{path.Replace('\\', '/')}{rest[path.Length..]}";
    }

    /// <summary>Turns letters that only look different into ordinary ones and drops signs that nobody sees (UTS 46).</summary>
    private static string ReadHost(string host)
    {
        if (host.Contains('%', StringComparison.Ordinal))
        {
            host = Uri.UnescapeDataString(host);
        }

        if (Ascii.IsValid(host))
        {
            return host;
        }

        const string letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        var hasJoinedLetters = host.AsSpan().ContainsAnyInRange('\u0600', '\u0DFF');
        var plain = new StringBuilder(host.Length);
        foreach (var rune in host.EnumerateRunes())
        {
            _ = rune.Value switch
            {
                0x3002 or 0xFF61 => plain.Append('.'),
                0xAD or 0x34F or (>= 0x180B and <= 0x180F) or 0x200B or 0x2060 or 0x2064 or (>= 0xFE00 and <= 0xFE0F) or 0xFEFF => plain,

                // These two are a part of names in Persian and in Indian languages
                0x200C or 0x200D when !hasJoinedLetters => plain,

                // Wide, in a circle, and in the alphabets for formulas, each of which has capitals first
                >= 0xFF01 and <= 0xFF5E => plain.Append((char)(rune.Value - 0xFEE0)),
                >= 0x24B6 and <= 0x24E9 => plain.Append(letters[rune.Value - 0x24B6]),
                >= 0x1D400 and <= 0x1D6A3 => plain.Append(letters[(rune.Value - 0x1D400) % letters.Length]),
                >= 0x1D7CE and <= 0x1D7FF => plain.Append((char)('0' + (rune.Value - 0x1D7CE) % 10)),
                _ => plain.Append(rune.ToString())
            };
        }

        return plain.ToString();
    }

    [GeneratedRegex(@"^(https?|wss?):[\\/]*(?=[^\\/])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Protocol();
}
