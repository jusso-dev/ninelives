using NineLives.Core.Models;
using NineLives.Core.Services;

namespace NineLives.Orchestrator.Workflow;

/// <summary>
/// Finds the cases in which other people have reported the same email. This is only an offer to close them together: each of
/// them stays a case of its own with its own verdict, because the sender decides how much two emails look alike.
/// </summary>
public static class SameEmail
{
    private const string Title = "Reported email: ";
    private const int MaxTitleLength = 500;

    public static string TitleOf(EmailSummary email, string fileName)
    {
        ArgumentNullException.ThrowIfNull(email);
        return $"{Title}{(email.Subject.Length is 0 || email.Subject.Length + Title.Length > MaxTitleLength ? fileName : email.Subject)}";
    }

    /// <summary>True for the title of a reported email. Many different incidents of Sentinel have the same title, but these name the email.</summary>
    public static bool IsTitle(string title)
    {
        ArgumentNullException.ThrowIfNull(title);
        return title.StartsWith(Title, StringComparison.Ordinal);
    }

    public static bool IsAbout(InvestigationCase investigationCase) => OriginalOf(investigationCase)?.Email?.Fingerprint is not null;

    /// <summary>
    /// True when nobody has worked on the other case or has written something with the report, and the email is the same with the
    /// same sender, checks, rules and verdict.
    /// </summary>
    public static bool CanBeClosedWith(InvestigationCase one, InvestigationCase other)
    {
        ArgumentNullException.ThrowIfNull(one);
        ArgumentNullException.ThrowIfNull(other);
        return other is { Status: CaseStatus.Open, AssignedTo: null, Chambers.Count: 0, Exposure: null, EmailCopies: null, DefenderBlocks: null, Activity: null or { Count: <= 1 } } && one.Verdict == other.Verdict &&
               HasSameEmail(one, other) && (ReportOf(other) is not { } report || StaticArtifactAnalyzer.WordsOfReporter(report, OriginalOf(other)!.Email!) is null);
    }

    /// <summary>
    /// True when everything that this case is about is in the other one as well, so that a decision about the other one says
    /// something about this one. A link, a file, a sender or a subject can be copied from a harmless email into a bad one.
    /// </summary>
    public static bool HasSameEvidence(InvestigationCase one, InvestigationCase other)
    {
        ArgumentNullException.ThrowIfNull(one);
        ArgumentNullException.ThrowIfNull(other);
        if (OriginalOf(one) is not null)
        {
            return HasSameEmail(one, other);
        }

        var files = one.ArtifactAnalyses.Where(a => a.ContainedIn is null).Select(a => a.Sha256).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var indicators = one.ExtractedIocs.Select(i => i.Value).ToHashSet(IndicatorComparer.Instance);
        return files.Count + indicators.Count > 0 && files.IsSubsetOf(other.ArtifactAnalyses.Select(a => a.Sha256)) && indicators.IsSubsetOf(other.ExtractedIocs.Select(i => i.Value));
    }

    private static bool HasSameEmail(InvestigationCase one, InvestigationCase other) =>
        OriginalOf(one) is { Email: { Fingerprint: { } fingerprint } email } first && OriginalOf(other) is { Email: { } second } last && fingerprint == second.Fingerprint &&
        first.Verdict == last.Verdict && (email.From, email.ReplyTo, email.Authentication) == (second.From, second.ReplyTo, second.Authentication) &&
        first.MatchedRules.Select(r => r.RuleId).ToHashSet().SetEquals(last.MatchedRules.Select(r => r.RuleId));

    /// <summary>Who has sent the report that has the email in it. Anyone can write to a mailbox with the name of a colleague.</summary>
    public static string? ReporterOf(InvestigationCase investigationCase)
    {
        ArgumentNullException.ThrowIfNull(investigationCase);
        return ReportOf(investigationCase) is { } report ? $"{report.From}{(report.IsFromColleague is true ? string.Empty : StaticArtifactAnalyzer.NotConfirmed)}" : null;
    }

    private static EmailSummary? ReportOf(InvestigationCase investigationCase) => investigationCase.ArtifactAnalyses is [{ Email: { IsReport: true } report }, ..] ? report : null;

    /// <summary>The email in a report, or the one that was uploaded.</summary>
    private static StaticArtifactAnalysisResult? OriginalOf(InvestigationCase investigationCase) =>
        ReportOf(investigationCase) is null ? investigationCase.ArtifactAnalyses is [{ Email: not null } email, ..] ? email : null
        : investigationCase.ArtifactAnalyses.Skip(1).FirstOrDefault(a => a.Email is not null && a.ContainedIn == investigationCase.ArtifactAnalyses[0].FileName);
}
