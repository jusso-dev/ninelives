using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// The same for two people who got the same email: text, links, pictures and attachments, apart from the name of the person who
/// has reported it and the end of a link to an ordinary site.
/// </summary>
internal static partial class EmailFingerprint
{
    /// <param name="reporter">The address of the person who has reported the email. Its sender does not choose who does.</param>
    /// <returns>Null for an email that cannot be compared, because something of it was not read or it is very long.</returns>
    public static string? Of(ParsedEmail email, string shown, IReadOnlyList<HtmlLink> links, string? reporter)
    {
        const int maxText = 4_000_000;
        if (email.Html.Length + email.PlainText.Length > maxText || email.IsIncomplete || email.IsContradictory || email.RichText is not null || email.Unread is { Count: > 0 } || email.Attachments.Any(a => a.Message is not null || a.Object is not null))
        {
            return null;
        }

        var names = NamesOf(reporter);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        void Add(ReadOnlySpan<byte> bytes) => hash.AppendData(SHA256.HashData(bytes));
        void AddText(string text) => Add(Encoding.UTF8.GetBytes(Blanks().Replace(names?.Replace(text, "\u00A4") ?? text, " ")));
        foreach (var text in (string[])[email.Header("Subject"), shown, email.PlainText])
        {
            AddText(Address().Replace(text, m => PlaceOf(m.Value)));
        }

        foreach (var link in links)
        {
            AddText($"{PlaceOf(link.Target)} {Address().Replace(link.FullText ?? link.Text, m => PlaceOf(m.Value))}");
        }

        foreach (Match picture in Picture().Matches(email.Html))
        {
            AddText(PlaceOf(picture.Groups[1].Value));
        }

        foreach (var attachment in email.Attachments)
        {
            AddText(attachment.Name);
            Add(attachment.Content);
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    /// <summary>The end of a link is different for each recipient. At a large platform, it can also say whose page it is.</summary>
    private static string PlaceOf(string address)
    {
        // Filters replace links by their own, which name the recipient
        address = LinkWrappers.Unwrap(address);
        return Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" && WellKnownDomains.PlaceOf(uri) == uri.SafeHost() ? uri.GetLeftPart(UriPartial.Path) : address;
    }

    private static Regex? NamesOf(string? address)
    {
        if (address is not { Length: > 0 })
        {
            return null;
        }

        var parts = NameWord().Matches(address[..Math.Max(0, address.LastIndexOf('@'))]).Select(m => m.Value).Append(address).OrderByDescending(p => p.Length);
        return new Regex($@"(?<![\p{{L}}\p{{N}}])(?:{string.Join('|', parts.Select(Regex.Escape))})(?![\p{{L}}\p{{N}}])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    [GeneratedRegex(@"\p{L}{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex NameWord();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex Blanks();

    [GeneratedRegex(@"\bhttps?://[^\s<>""']{1,20000}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Address();

    /// <summary>In the page or on a server. The address of a link can have a parameter with the same name.</summary>
    [GeneratedRegex(@"(?:(?<=[\s""'/])(?:src|background|srcset)\s{0,5}=|\burl\s{0,5}\()\s{0,5}[""']?([^""'\s)>]{1,2000000})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Picture();
}
