using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// Tells whether two people got the same email. Everything that is in it counts, also what its reader does not see, apart from
/// the name of the recipient and what is behind the question mark of a link. The sender decides about all of that, so whoever
/// relies on it still has to open the links of each email.
/// </summary>
internal static partial class EmailFingerprint
{
    private const char Recipient = '\u00A4';

    /// <returns>Null for an email that cannot be compared, because something of it was not read or it is very long.</returns>
    public static string? Of(ParsedEmail email, string authentication, IEnumerable<string> ruleIds)
    {
        const int maxText = 4_000_000;
        if (email.Html.Length + email.PlainText.Length > maxText || email.IsIncomplete || email.IsContradictory || email.Unread is { Count: > 0 } || email.Attachments.Any(a => a.Message is not null || a.Object is not null))
        {
            return null;
        }

        var names = NamesOf(email.Header("To"));
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        void Add(string text) => hash.AppendData(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
        foreach (var text in (string[])[email.Header("From"), email.Header("Reply-To"), authentication, string.Join(' ', ruleIds.Order(StringComparer.Ordinal))])
        {
            Add(text);
        }

        foreach (var text in (string[])[email.Header("Subject"), email.Html, email.PlainText, email.RichText?.Text ?? string.Empty, email.RichText?.Listing ?? string.Empty])
        {
            var plain = LinkWithQuery().Replace(text, m => Uri.TryCreate(m.Groups[1].Value, UriKind.Absolute, out var link) && WellKnownDomains.PlaceOf(link) == link.SafeHost() ? $"{m.Groups[1].Value}?" : m.Value);
            Add(names?.Replace(plain, Recipient.ToString()) ?? plain);
        }

        foreach (var attachment in email.Attachments)
        {
            Add(attachment.Name);
            hash.AppendData(SHA256.HashData(attachment.Content));
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    /// <summary>
    /// The address of the recipient, and the words of the name that are in it. The sender writes both, so another word, or a
    /// number, is no name.
    /// </summary>
    private static Regex? NamesOf(string header)
    {
        const int maxWords = 8;
        if (RecipientAddress().Match(header) is not { Success: true } address)
        {
            return null;
        }

        var parts = NameWord().Matches(address.Groups["name"].Value).Select(m => m.Value).Take(maxWords);
        return new Regex($@"(?<![\p{{L}}\p{{N}}])(?:{string.Join('|', parts.Append(address.Value).OrderByDescending(p => p.Length).Select(Regex.Escape))})(?![\p{{L}}\p{{N}}])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    [GeneratedRegex(@"(?<name>[\w.+-]{1,64})@[\w.-]{1,253}", RegexOptions.CultureInvariant)]
    private static partial Regex RecipientAddress();

    [GeneratedRegex(@"\p{L}{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex NameWord();

    [GeneratedRegex(@"(\bhttps?://[^\s""'<>?#]{1,2000})[?#][^\s""'<>]*", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LinkWithQuery();
}
