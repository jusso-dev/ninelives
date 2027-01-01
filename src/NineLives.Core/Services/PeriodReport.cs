using System.Globalization;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// What became of the cases that came in during a period, as they are now. It counts cases and rules, and never compares
/// the people who work on them.
/// </summary>
/// <param name="Received">All of them. The other counts add up to it.</param>
/// <param name="HoursToFirstLook">The middle one of all times until a person first did something with a case.</param>
/// <param name="HoursToClose">The middle one of all times until a case was closed for the first time.</param>
/// <param name="Reporters">How many different people have reported an email. Reports whose sender is not certain do not count.</param>
/// <param name="Before">The same for a period of the same length that ends where this one begins. Null when cases of that time may have been deleted.</param>
/// <param name="CasesAreDeletedAfterDays">Closed cases from before that are missing. Null when none are deleted.</param>
public sealed record PeriodReport(
    DateTimeOffset FromUtc, DateTimeOffset BeforeUtc, int Received, OutcomeCounts Outcomes, double? HoursToFirstLook, double? HoursToClose, int Reporters,
    IReadOnlyList<PeriodDay> Days, IReadOnlyList<OutcomesOf> Sources, IReadOnlyList<OutcomesOf> Verdicts, IReadOnlyList<OutcomesOf> Rules, IReadOnlyList<OutcomesOf> Emails,
    PeriodTotals? Before = null, int? CasesAreDeletedAfterDays = null)
{
    private const int MaxRows = 10;

    /// <summary>Sample sizes for the two medians, including a first closure followed by reopening.</summary>
    public int FirstLookCount { get; init; }
    public int FirstCloseCount { get; init; }

    /// <summary>Counts for shift handover. Active cases can be both unassigned and without a first action.</summary>
    public int OpenWithoutFirstLook { get; init; }
    public int UnassignedOpen { get; init; }
    public int RepliesDue { get; init; }

    public int SourcesOmitted { get; init; }
    public int EmailsOmitted { get; init; }
    public int RulesOmitted { get; init; }
    public int FalseAlarmRulesOmitted { get; init; }

    /// <summary>Reports whose sender is not certain. They are cases like all others, but not in what is said about reporters and their emails.</summary>
    public int UnverifiedReports { get; init; }

    /// <summary>Cases from this period that were closed and later reopened at least once.</summary>
    public int Reopened { get; init; }

    /// <summary>Cases from this period whose current classification differs from their first closing classification.</summary>
    public int ChangedDecision { get; init; }

    /// <param name="cases">Those that were created in the period, with the rules that matched.</param>
    public static PeriodReport Of(IReadOnlyList<CaseSummary> cases, DateTimeOffset fromUtc, DateTimeOffset beforeUtc)
    {
        ArgumentNullException.ThrowIfNull(cases);
        var byDay = cases.ToLookup(c => DateOnly.FromDateTime(c.CreatedAtUtc.UtcDateTime));
        var firstDay = DateOnly.FromDateTime(fromUtc.UtcDateTime);
        var lastDay = DateOnly.FromDateTime(beforeUtc.UtcDateTime.AddTicks(-1));

        // Anybody can send a report with any name and subject, so only those from a proven sender count here
        var reported = cases.Where(c => c.ReportedBy is not null && c.IsReporterConfirmed is not false).ToList();
        static int People(IEnumerable<CaseSummary> reports) => reports.Select(c => c.ReportedBy).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        var emails = reported.GroupBy(c => c.Title, StringComparer.Ordinal).Where(g => People(g) > 1).ToList();
        var sources = cases.ToLookup(c => c.Source);
        var rules = cases.Where(c => c.Rules is not null && c.Classification is not null).SelectMany(c => c.Rules!.Split(',').Select(rule => (rule, c))).ToLookup(r => r.rule, r => r.c);
        return new PeriodReport(
            fromUtc, beforeUtc, cases.Count, OutcomeCounts.Of(cases),
            Middle(cases.Select(c => c.FirstLookUtc - c.CreatedAtUtc)), Middle(cases.Select(c => c.FirstClosedAtUtc - c.CreatedAtUtc)),
            People(reported),
            [.. Enumerable.Range(0, lastDay.DayNumber - firstDay.DayNumber + 1).Select(firstDay.AddDays).Select(day => new PeriodDay(
                day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), byDay[day].Count(), byDay[day].Count(c => c.Classification == CaseClassification.TruePositive)))],
            Rank(sources),

            // What the tool said before somebody decided. More evidence can have changed it since.
            [.. cases.GroupBy(c => c.VerdictWhenClosed ?? c.Verdict).OrderByDescending(g => g.Key).Select(g => OutcomesOf.From(g.Key.ToString(), g))],
            [.. rules.Select(g => OutcomesOf.From(g.Key, g)).OrderByDescending(r => r.Outcomes.FalsePositive).ThenByDescending(r => r.Received).ThenBy(r => r.Name, StringComparer.Ordinal).Take(MaxRows)],
            Rank(emails))
        {
            FirstLookCount = cases.Count(c => c.FirstLookUtc.HasValue),
            FirstCloseCount = cases.Count(c => c.FirstClosedAtUtc.HasValue),
            OpenWithoutFirstLook = cases.Count(c => c.Status != CaseStatus.Closed && c.FirstLookUtc is null),
            UnassignedOpen = cases.Count(c => c.Status != CaseStatus.Closed && c.AssignedTo is null),
            // Include unverified reporters for manual review, matching the reply queue.
            RepliesDue = cases.Count(c => c.Status == CaseStatus.Closed && c.ReportedBy is not null && c.ReporterAnsweredAtUtc is null),
            SourcesOmitted = Math.Max(0, sources.Count - MaxRows),
            EmailsOmitted = Math.Max(0, emails.Count - MaxRows),
            RulesOmitted = Math.Max(0, rules.Count - MaxRows),
            FalseAlarmRulesOmitted = Math.Max(0, rules.Count(g => g.Any(c => c.Classification == CaseClassification.FalsePositive)) - MaxRows),
            UnverifiedReports = cases.Count(c => c.ReportedBy is not null && c.IsReporterConfirmed is false),
            Reopened = cases.Count(c => (c.ReopenCount ?? 0) > 0),
            ChangedDecision = cases.Count(c => c.FirstClassification is not null && c.Classification is not null && c.FirstClassification != c.Classification)
        };
    }

    private static List<OutcomesOf> Rank(IEnumerable<IGrouping<string, CaseSummary>> groups) =>
        [.. groups.Select(g => OutcomesOf.From(g.Key, g)).OrderByDescending(o => o.Received).ThenBy(o => o.Name, StringComparer.Ordinal).Take(MaxRows)];

    /// <summary>A few cases that nobody touched over the holidays would pull an average far away from what is usual.</summary>
    private static double? Middle(IEnumerable<TimeSpan?> times)
    {
        var hours = times.OfType<TimeSpan>().Select(t => Math.Max(t.TotalHours, 0)).Order().ToList();
        return hours.Count == 0 ? null : (hours[(hours.Count - 1) / 2] + hours[hours.Count / 2]) / 2;
    }
}

/// <param name="Open">Not closed yet, whoever works on it.</param>
public sealed record OutcomeCounts(int TruePositive, int BenignPositive, int FalsePositive, int Undetermined, int Open)
{
    public static OutcomeCounts Of(IReadOnlyCollection<CaseSummary> cases)
    {
        int Count(CaseClassification? classification) => cases.Count(c => c.Classification == classification);
        return new OutcomeCounts(
            Count(CaseClassification.TruePositive), Count(CaseClassification.BenignPositive), Count(CaseClassification.FalsePositive), Count(CaseClassification.Undetermined), Count(null));
    }
}

/// <summary>What became of the cases that have something in common.</summary>
public sealed record OutcomesOf(string Name, int Received, OutcomeCounts Outcomes)
{
    public static OutcomesOf From(string name, IEnumerable<CaseSummary> cases)
    {
        var all = cases.ToList();
        return new OutcomesOf(name, all.Count, OutcomeCounts.Of(all));
    }
}

/// <param name="Day">In UTC, such as 2026-12-31.</param>
public sealed record PeriodDay(string Day, int Received, int TruePositive);

public sealed record PeriodTotals(int Received, int TruePositive, double? HoursToFirstLook, double? HoursToClose, int Reopened = 0, int ChangedDecision = 0);
