using System.Security.Cryptography;
using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;

namespace NineLives.Orchestrator.Workflow;

/// <summary>
/// Finds the cases in which other people have reported the same email. Each report stays a case of its own with its own
/// verdict and reporter reply, while identical untouched (or jointly handed-over) reports can be grouped in the queue and
/// handled or closed together.
/// </summary>
public static class SameEmail
{
    public const string Title = "Reported email: ";
    private const int MaxTitleLength = 500;

    public static string TitleOf(EmailSummary email, string fileName)
    {
        ArgumentNullException.ThrowIfNull(email);
        return $"{Title}{(email.Subject.Length is 0 || email.Subject.Length + Title.Length > MaxTitleLength ? fileName : email.Subject)}";
    }

    public static bool IsAbout(InvestigationCase investigationCase) => OriginalOf(investigationCase)?.Email?.Fingerprint is not null;

    /// <summary>
    /// Deterministic 32-hex-char campaign key covering the whole email fingerprint, sender, Reply-To, authentication,
    /// matched rules, static verdict, and case-level verdict. Any report that differs in any of these gets a different key.
    /// </summary>
    public static string? CampaignKeyOf(InvestigationCase investigationCase)
    {
        ArgumentNullException.ThrowIfNull(investigationCase);
        if (KeyOf(investigationCase) is not { } key)
        {
            return null;
        }

        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        static void AppendPart(IncrementalHash h, string? value)
        {
            if (value is null)
            {
                h.AppendData("N:"u8);
                return;
            }

            var bytes = Encoding.UTF8.GetBytes(value);
            h.AppendData(Encoding.ASCII.GetBytes($"S{bytes.Length}:"));
            h.AppendData(bytes);
        }

        AppendPart(hasher, key.Fingerprint);
        AppendPart(hasher, key.Verdict.ToString());
        AppendPart(hasher, investigationCase.Verdict.ToString());
        AppendPart(hasher, key.From);
        AppendPart(hasher, key.ReplyTo);
        AppendPart(hasher, key.Authentication);
        AppendPart(hasher, key.Rules);
        var hash = hasher.GetCurrentHash();
        return Convert.ToHexStringLower(hash.AsSpan(0, 16));
    }

    /// <summary>
    /// True when nobody has worked on the other case individually (or it was handed over together with <paramref name="one"/>
    /// to the same assignee with the same handover note), nobody has written something with the report, and the email is the
    /// same with the same sender, checks, rules and verdict.
    /// </summary>
    public static bool CanBeClosedWith(InvestigationCase one, InvestigationCase other)
    {
        ArgumentNullException.ThrowIfNull(one);
        ArgumentNullException.ThrowIfNull(other);
        if (other is not { Status: CaseStatus.Open, Chambers.Count: 0, Exposure: null, EmailCopies: null, DefenderBlocks: null, ReporterAnswer: null } ||
            one.Verdict != other.Verdict ||
            !HasSameEmail(one, other) ||
            (ReportOf(other) is { } report && StaticArtifactAnalyzer.WordsOfReporter(report, OriginalOf(other)!.Email!) is not null))
        {
            return false;
        }

        if (other.AssignedTo is null && HasOnlyInitialReportActivity(other))
        {
            return other.FirstLookUtc is null && other.ReopenCount is null or 0;
        }

        return other.FirstLookUtc is null &&
               other.ReopenCount is null or 0 &&
               string.Equals(one.AssignedTo, other.AssignedTo, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(one.Severity, other.Severity, StringComparison.Ordinal) &&
               HasOnlyMatchingHandoverActivity(one, other);
    }

    private static bool IsInitialReportEntry(InvestigationCase c, CaseActivity entry, int index) =>
        index == 0 &&
        c.Reporter is not null &&
        entry.Summary.StartsWith("Reported by ", StringComparison.Ordinal) &&
        entry.Comment is null;

    private static bool HasOnlyInitialReportActivity(InvestigationCase c) =>
        c.Activity is null or { Count: 0 } ||
        (c.Activity.Count == 1 && IsInitialReportEntry(c, c.Activity[0], 0));

    private static bool HasOnlyMatchingHandoverActivity(InvestigationCase one, InvestigationCase other)
    {
        var entries = other.Activity ?? [];
        for (var i = 0; i < entries.Count; i++)
        {
            if (IsInitialReportEntry(other, entries[i], i))
            {
                continue;
            }

            var summary = entries[i].Summary;
            var isHandover = summary.StartsWith("Assigned to ", StringComparison.Ordinal) ||
                             summary == "Cleared the assignee" ||
                             summary == CaseActivity.HandoverNoteSummary;
            if (!isHandover)
            {
                return false;
            }
        }

        return string.Equals(LatestHandoverNoteOf(one), LatestHandoverNoteOf(other), StringComparison.Ordinal);
    }

    /// <summary>Returns the latest shared shift-handover note so individual analyst notes or closing findings on the primary case never mask it.</summary>
    public static string? LatestHandoverNoteOf(InvestigationCase c) =>
        (c.Activity ?? []).LastOrDefault(a =>
            a.Comment is not null &&
            a.Summary == CaseActivity.HandoverNoteSummary)?.Comment;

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
        if (files.Count + indicators.Count == 0 ||
            !files.IsSubsetOf(other.ArtifactAnalyses.Select(a => a.Sha256)) ||
            !indicators.IsSubsetOf(other.ExtractedIocs.Select(i => i.Value)))
        {
            return false;
        }

        // For non-email cases with narrative text (e.g. Manual or Sentinel vishing/BEC reports, even when accompanied
        // by a benign attachment), do not inherit a closed verdict solely because they share an incidental URL or file
        // unless the surrounding narrative text also matches. Pure file-upload cases carry only the synthetic upload
        // metadata in RawInput while their evidence is already verified by SHA-256.
        if (files.Count > 0 && one.Source == InvestigationCase.UploadSource)
        {
            return true;
        }

        var oneNarrative = ResidualNarrative(one);
        if (oneNarrative.Length == 0)
        {
            return true;
        }

        return string.Equals(oneNarrative, ResidualNarrative(other), StringComparison.OrdinalIgnoreCase);
    }

    private static readonly IocExtractor NarrativeRefanger = new();

    private static string ResidualNarrative(InvestigationCase investigationCase)
    {
        if (string.IsNullOrWhiteSpace(investigationCase.RawInput))
        {
            return string.Empty;
        }

        // Normalize supported defanged IOC spellings (e.g. partner(dot)com, hxxps://partner[.]com) before stripping indicators
        // so equivalent indicator-only manual cases continue to match.
        var text = NarrativeRefanger.Refang(investigationCase.RawInput);
        foreach (var indicator in investigationCase.ExtractedIocs.OrderByDescending(i => i.Value.Length))
        {
            if (indicator.Value.Length > 0)
            {
                text = text.Replace(indicator.Value, " ", StringComparison.OrdinalIgnoreCase);
            }

            if (indicator.DefangedValue.Length > 0 && !indicator.DefangedValue.Equals(indicator.Value, StringComparison.OrdinalIgnoreCase))
            {
                text = text.Replace(indicator.DefangedValue, " ", StringComparison.OrdinalIgnoreCase);
            }
        }

        var sb = new StringBuilder(text.Length);
        var inSpace = true;
        foreach (var ch in text)
        {
            if (char.IsLetterOrDigit(ch))
            {
                sb.Append(char.ToLowerInvariant(ch));
                inSpace = false;
            }
            else if (!inSpace)
            {
                sb.Append(' ');
                inSpace = true;
            }
        }

        return sb.ToString().Trim();
    }

    private static bool HasSameEmail(InvestigationCase one, InvestigationCase other) => KeyOf(one) is { } key && key == KeyOf(other);

    /// <summary>What two reports of the same email have in common. Null when a case is not about an email, or that cannot be told.</summary>
    public static EmailKey? KeyOf(InvestigationCase investigationCase) =>
        OriginalOf(investigationCase) is { Email: { Fingerprint: { } fingerprint } email } original
            ? new EmailKey(fingerprint, original.Verdict, email.From, email.ReplyTo, email.Authentication, string.Join(' ', original.MatchedRules.Select(r => r.RuleId).Distinct().Order(StringComparer.Ordinal)))
            : null;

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

/// <param name="Rules">The numbers of the rules that it matched.</param>
public sealed record EmailKey(string Fingerprint, ThreatVerdict Verdict, string From, string? ReplyTo, string Authentication, string Rules);
