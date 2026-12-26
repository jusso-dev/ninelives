using System.Text.RegularExpressions;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// What to tell the person who has reported something. People who hear nothing stop reporting. It has nothing internal in
/// it, such as notes, other mailboxes or the names of analysts, and whoever sends it can change it first.
/// </summary>
/// <param name="To">The address of the reporter. Null when nobody proved that the report is from there.</param>
public sealed partial record ReporterReply(string? To, string Subject, string Text)
{
    public static ReporterReply For(InvestigationCase investigationCase)
    {
        ArgumentNullException.ThrowIfNull(investigationCase);
        var c = investigationCase;
        var to = c.Reporter is { IsConfirmed: true } reporter ? Address().Matches(reporter.Name).LastOrDefault()?.Value : null;
        var name = NameOf(c);
        var copies = to is null ? [] : (c.EmailCopies?.Copies ?? []).Where(e => e.IsCertain && e.RemovedAtUtc is not null && e.Recipient.Equals(to, StringComparison.OrdinalIgnoreCase)).ToList();

        // Only what Defender has accepted, and what no later search has found there again
        var isRemoved = copies.Count > 0 && copies.TrueForAll(e => e.IsRemoved && e.IsRemovalUnconfirmed is not true && e.StillThereAtUtc is null);
        var isGone = copies.Exists(e => e.IsRemoved);
        var isReturned = copies.Count > 0 && copies.TrueForAll(e => e.ReturnedAtUtc is not null);
        const string tell = "Have you opened a link or a file in it, or entered a password? Then tell us right away, also when you are not sure.";
        string[] paragraphs = c.Resolution?.Classification switch
        {
            CaseClassification.TruePositive =>
            [
                "We have checked it, and it is dangerous.",
                isRemoved ? "We have removed it from your mailbox. If you still see it, please do not open anything in it." : "Please do not open anything in it, do not answer, and delete it.",
                tell
            ],
            CaseClassification.BenignPositive => ["We have checked it. It looks suspicious, but we know where it comes from, and it is not dangerous.", Kept(isGone, isReturned)],
            CaseClassification.FalsePositive => ["We have checked it, and it is not dangerous.", $"{Kept(isGone, isReturned)} Please go on reporting what looks wrong to you. One report too many is better than one too few."],
            CaseClassification.Undetermined =>
            [
                "We have checked it, but we could not find out for certain whether it is dangerous.",
                "Please do not open anything in it. If you expect something like this, call the sender under a number that you already have.",
                tell
            ],
            _ => ["We are checking it now. Please do not open anything in it until you hear from us.", tell]
        };

        return new ReporterReply(to, $"Your report: {name ?? c.CaseId}", string.Join("\n\n",
        [
            "Hello,",
            $"Thank you for reporting {(name is null ? "this to us" : $"\u201C{name}\u201D")}. {paragraphs[0]}",
            .. paragraphs.Skip(1),
            $"The number of your report is {c.CaseId}."
        ]));
    }

    private static string Kept(bool isGone, bool isReturned) =>
        isGone ? "It is not in your mailbox at the moment, because we had it removed. Tell us if you need it."
        : isReturned ? "We had removed it from your mailbox. It is there again, and you can use it as usual."
        : "You can use it as usual.";

    /// <summary>The subject of the email or the name of the file. The title of a case can say more than its reporter should read.</summary>
    private static string? NameOf(InvestigationCase c)
    {
        const int maxLength = 120;
        var emails = c.ArtifactAnalyses.Where(a => a.Email is not null).ToList();
        var report = emails is [{ Email.IsReport: true } first, ..] ? first : null;
        var email = (report is null ? null : emails.Find(a => a != report && a.ContainedIn == report.FileName)) ?? emails.FirstOrDefault();
        var name = CaseExplainer.DefangText(ArchiveInspector.Printable((email is null ? c.ArtifactAnalyses.FirstOrDefault()?.FileName : email.Email!.Subject) ?? string.Empty)).Trim();
        return name.Length == 0 ? null : name.Length > maxLength ? $"{name[..maxLength]}…" : name;
    }

    [GeneratedRegex(@"[\w.+\-']{1,128}@[\w.\-]{1,253}", RegexOptions.CultureInvariant)]
    private static partial Regex Address();
}
