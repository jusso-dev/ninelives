using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// What to tell the person who has reported something. People who hear nothing stop reporting. It has nothing internal in
/// it, such as notes, titles, other mailboxes or the names of analysts, and whoever sends it can change it first. Only the
/// person who wrote something with the report gets those words to read again.
/// </summary>
/// <param name="To">The address of the reporter. Null when nobody proved that the report is from there.</param>
public sealed record ReporterReply(string? To, string Subject, string Text)
{
    /// <summary>Who has already answered, so that nobody hears two different things.</summary>
    public ReporterAnswer? Answered { get; init; }

    public static ReporterReply For(InvestigationCase investigationCase)
    {
        ArgumentNullException.ThrowIfNull(investigationCase);
        var c = investigationCase;
        var to = c.Reporter is { IsConfirmed: true } reporter ? reporter.Address : null;
        var name = ReportedEmails.SubjectOf(c);
        var tell = to is not null && Quote(c.Reporter!.Message) is { } words
            ? $"You wrote to us: \u201C{words}\u201D. If you have entered a password, change it now, everywhere you use it. If you have opened a link or a file in it and have not told us yet, tell us right away."
            : "Have you opened a link or a file in it, or entered a password? Then tell us right away, also when you are not sure.";
        string[] paragraphs = c.Resolution?.Classification switch
        {
            CaseClassification.TruePositive =>
            [
                "We have checked it, and it is dangerous.",
                IsGoneFrom(to, c) ? "We have removed it from your mailbox. If you still see it, please do not open anything in it." : "Please do not open anything in it, do not answer, and delete it.",
                tell
            ],
            CaseClassification.BenignPositive => ["We have checked it. It looks suspicious, but we know where it comes from, and it is not dangerous.", HowToGoOn(to, c)],
            CaseClassification.FalsePositive => ["We have checked it, and it is not dangerous.", $"{HowToGoOn(to, c)} Please go on reporting what looks wrong to you. One report too many is better than one too few."],
            CaseClassification.Undetermined =>
            [
                "We have checked it, but we could not find out for certain whether it is dangerous.",
                "Please do not open anything in it. If you expect something like this, call the sender under a number that you already have.",
                tell
            ],
            _ => ["We are checking it now. Please do not open anything in it until you hear from us.", tell]
        };

        var isChangedAfterAnswer = c.Resolution is { } resolution &&
            HasPriorAnsweredDifferentDecision(c.Activity, resolution);
        var subject = isChangedAfterAnswer
            ? $"Update on your report: {name ?? c.CaseId}"
            : $"Your report: {name ?? c.CaseId}";
        var opening = isChangedAfterAnswer
            ? $"We took a second look at {(name is null ? "what you reported" : $"\u201C{name}\u201D")} after our earlier message, and our finding has changed. {paragraphs[0]}"
            : $"Thank you for reporting {(name is null ? "this to us" : $"\u201C{name}\u201D")}. {paragraphs[0]}";

        return new ReporterReply(to, subject, string.Join("\n\n",
        [
            "Hello,",
            opening,
            .. paragraphs.Skip(1),
            $"The number of your report is {c.CaseId}."
        ]))
        { Answered = c.ReporterAnswer };
    }

    /// <summary>
    /// True when the reporter had already been answered under an earlier closing decision whose classification differed
    /// from the current <paramref name="resolution"/> (and that earlier answered mark was not undone). Each answer stays
    /// tied to the classification in effect when it was given, so later unanswered closes do not overwrite what the reporter
    /// was told.
    /// </summary>
    private static bool HasPriorAnsweredDifferentDecision(IReadOnlyList<CaseActivity>? activity, CaseResolution resolution)
    {
        if (activity is null)
        {
            return false;
        }

        const string closedPrefix = "Closed as ";
        var currentClosedSummary = $"{closedPrefix}{resolution.Classification}";
        string? activeClosedSummary = null;
        string? lastAnsweredClosedSummary = null;
        DateTimeOffset? pendingSamePatchAnswerAt = null;

        foreach (var entry in activity)
        {
            // Entries created by the current closing PATCH share resolution.ClosedAtUtc; stop before them so
            // marking isReporterAnswered=true in the same closing PATCH is not mistaken for an earlier answer.
            if (entry.AtUtc >= resolution.ClosedAtUtc)
            {
                break;
            }

            if (entry.Summary.StartsWith(closedPrefix, StringComparison.Ordinal))
            {
                activeClosedSummary = entry.Summary;
                if (pendingSamePatchAnswerAt == entry.AtUtc)
                {
                    lastAnsweredClosedSummary = activeClosedSummary;
                }

                pendingSamePatchAnswerAt = null;
            }
            else if (entry.Summary == "Reopened the case")
            {
                activeClosedSummary = null;
                pendingSamePatchAnswerAt = null;
            }
            else if (entry.Summary == "Answered the reporter")
            {
                if (activeClosedSummary is not null)
                {
                    lastAnsweredClosedSummary = activeClosedSummary;
                    pendingSamePatchAnswerAt = null;
                }
                else
                {
                    // A single PATCH that closes and marks answered logs "Answered the reporter" immediately before
                    // "Closed as ..." with the same timestamp; bind it to that close if it follows at entry.AtUtc.
                    pendingSamePatchAnswerAt = entry.AtUtc;
                }
            }
            else if (entry.Summary == "Took back that the reporter was answered")
            {
                lastAnsweredClosedSummary = null;
                pendingSamePatchAnswerAt = null;
            }
        }

        return lastAnsweredClosedSummary is not null &&
               !lastAnsweredClosedSummary.Equals(currentClosedSummary, StringComparison.Ordinal);
    }

    /// <summary>On one line, short, and without a link that works, because a reply is an email as well.</summary>
    private static string? Quote(string? message)
    {
        const int maxLength = 200;
        var words = string.Join(' ', CaseExplainer.DefangText(CaseExplainer.WithoutInvisible(message ?? string.Empty)).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        if (words.Length <= maxLength)
        {
            return words.TrimEnd('.') is { Length: > 0 } said ? said : null;
        }

        var end = words.LastIndexOf(' ', maxLength);
        return $"{words[..(end > 0 ? end : maxLength)]}…";
    }

    private static List<EmailCopy> CopiesOf(string? person, InvestigationCase c) =>
        person is null ? [] : (c.EmailCopies?.Copies ?? []).Where(e => e.IsCertain && e.Recipient.Equals(person, StringComparison.OrdinalIgnoreCase)).ToList();

    /// <summary>Only when Defender has accepted it for each copy that the person had, and no later search has found one there again.</summary>
    private static bool IsGoneFrom(string? person, InvestigationCase c)
    {
        var copies = CopiesOf(person, c);
        return copies.Exists(e => e.IsRemoved) && copies.TrueForAll(e => !e.IsInMailboxNow && e.IsRemovalUnconfirmed is not true);
    }

    /// <summary>"As usual" is only true when nothing was removed or blocked for anybody, because the list can know a person under another address.</summary>
    private static string HowToGoOn(string? person, InvestigationCase c)
    {
        var copies = c.EmailCopies?.Copies ?? [];
        var isTouched = copies.Any(e => e.IsRemoved || (!e.IsInMailbox && e.ReturnedAtUtc is null)) || (c.DefenderBlocks ?? []).Any(b => b.Succeeded && b.RemovedAtUtc is null);
        var isBack = CopiesOf(person, c) is { Count: > 0 } own && own.TrueForAll(e => e.ReturnedAtUtc is not null);
        return $"{(isBack ? "We had removed it from your mailbox and have put it back. " : string.Empty)}{(isTouched ? "If it is missing from your mailbox, or something in it does not open, tell us." : "You can use it as usual.")}";
    }
}
