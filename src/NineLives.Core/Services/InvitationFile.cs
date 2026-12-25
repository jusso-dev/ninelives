using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>Reads invitations (iCalendar), whose sounds and attachments are loaded without a click.</summary>
internal static partial class InvitationFile
{
    private const int MaxListed = 20;

    // Only shown. Calendars make links of the addresses in them.
    private static readonly string[] Texts = ["SUMMARY", "DESCRIPTION", "COMMENT", "LOCATION", "CONTACT", "CATEGORIES", "RESOURCES", "X-WR-CALNAME", "X-WR-CALDESC"];

    /// <summary>Long lines are folded, which cuts addresses in two.</summary>
    public static string Unfold(string text) => FoldedLine().Replace(text, string.Empty);

    /// <param name="Shown">What its reader sees, and the page that some programs show instead.</param>
    /// <param name="Rest">What programs work with.</param>
    public readonly record struct Parts(string Shown, string Rest);

    public static Parts Split(string text)
    {
        var (shown, page, rest) = (new StringBuilder(), new StringBuilder(), new StringBuilder());
        foreach (var line in Unfold(text).Split('\n').Select(l => l.TrimEnd()))
        {
            var plain = Escaped().Replace(line, m => m.Groups[1].Value is "n" or "N" ? "\n" : m.Groups[1].Value);
            var isPage = HtmlValue().IsMatch(line);
            var name = NameOf(line);
            if (isPage || Texts.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                (isPage ? page : shown).Append(plain.AsSpan(plain.IndexOf(':') + 1)).Append('\n');
                continue;
            }

            rest.Append(line).Append('\n').Append(plain).Append('\n');
        }

        // What a click on a link in it starts is no text
        var contents = HtmlReader.Read(page.ToString());
        return new Parts(shown.Append(contents.Text).ToString(), rest.AppendJoin('\n', contents.Links.Select(l => l.Target)).ToString());
    }

    public static OfficeContents Read(string text, AnalysisBudget budget)
    {
        var loaded = new List<string>();
        var linked = new List<string>();
        var page = new StringBuilder();
        var startsProgram = false;
        foreach (var line in Unfold(text).Split('\n').Select(l => l.TrimEnd()))
        {
            var name = NameOf(line);

            // The older form of an alarm that starts a program has a name of its own
            startsProgram |= name.Equals("PALARM", StringComparison.OrdinalIgnoreCase) ||
                (name.Equals("ACTION", StringComparison.OrdinalIgnoreCase) && line.AsSpan(NameAndParameters().Match(line).Length).Trim().Equals("PROCEDURE", StringComparison.OrdinalIgnoreCase));

            // In a text, a backslash is written twice. In an address it is not, but not every program knows that.
            var plain = Escaped().Replace(line, m => m.Groups[1].Value is "n" or "N" ? "\n" : m.Groups[1].Value);
            if (HtmlValue().IsMatch(line))
            {
                page.Append(line).Append('\n').Append(plain).Append('\n');
                continue;
            }

            if (Texts.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                // The place of a meeting can be nothing but an address, and a parameter can have the address of another form of the text
                linked.AddRange(SharesIn(plain).Concat(SharesIn(line).Where(a => line.Equals($"LOCATION:{a}", StringComparison.OrdinalIgnoreCase)))
                    .Concat(NetworkShare.InText().Matches(line).Where(m => line.AsSpan(0, m.Index).TrimEnd().EndsWith("=\"", StringComparison.Ordinal)).Select(m => m.Value)));
            }
            else
            {
                loaded.AddRange(SharesIn(line).Concat(SharesIn(plain)));
            }
        }

        var contents = HtmlReader.Read(page.ToString());
        loaded.AddRange(contents.Shares.Where(a => NetworkShare.IsShare(a, isPage: true)));
        linked.AddRange(contents.Links.Select(l => l.Target).Where(a => NetworkShare.IsShare(a, isPage: true)));

        var listing = new StringBuilder();
        var opensShare = NetworkShare.Add(loaded, budget.OwnDomains, listing);
        foreach (var address in linked.Where(a => NetworkShare.IsExternal(a, budget.OwnDomains)).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxListed))
        {
            listing.Append(OfficeText.LinkedAddress).Append(ArchiveInspector.Printable(address)).Append('\n');
        }

        return OfficeContents.None with
        {
            Listing = listing.ToString(),
            Gap = opensShare ? WindowsFile.OnAnotherComputer : null,
            Evasion = startsProgram ? "An alarm in the invitation starts a program or opens a file. Ordinary invitations only show a message or play a sound." : null
        };
    }

    private static IEnumerable<string> SharesIn(string text) => NetworkShare.InText().Matches(text).Select(m => m.Value);

    private static string NameOf(string line) => line.AsSpan(0, line.AsSpan().IndexOfAny(';', ':') is var end and >= 0 ? end : line.Length).Trim().ToString();

    /// <summary>Everything in front of the value. A parameter can have a colon between quotes.</summary>
    [GeneratedRegex(@"^(?>(?:[^:""]|""[^""]*"")*):", RegexOptions.CultureInvariant)]
    private static partial Regex NameAndParameters();

    [GeneratedRegex(@"\r?\n[ \t]", RegexOptions.CultureInvariant)]
    private static partial Regex FoldedLine();

    [GeneratedRegex(@"\\([\\,;:""nN])", RegexOptions.CultureInvariant)]
    private static partial Regex Escaped();

    /// <summary>The description as a page, which Outlook shows instead of the text.</summary>
    [GeneratedRegex(@"^\s*(?:X-ALT-DESC|STYLED-DESCRIPTION)\b|^[^:]*;\s*FMTTYPE\s*=\s*""?text/html", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HtmlValue();
}
