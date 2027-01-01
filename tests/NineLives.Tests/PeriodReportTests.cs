using Xunit;

using NineLives.Core.Models;
using NineLives.Core.Services;

namespace NineLives.Tests;

public sealed class PeriodReportTests
{
    private static readonly DateTimeOffset Start = new(2026, 11, 1, 0, 0, 0, TimeSpan.Zero);

    private static CaseSummary Case(int day, CaseClassification? outcome = null, ThreatVerdict verdict = ThreatVerdict.Unknown, double? closedAfter = null, string title = "A", string? reporter = null, string? rules = null, string source = "SampleUpload") => new(
        "CASE", title, source, null, null, "Medium", outcome is null ? CaseStatus.Open : CaseStatus.Closed, null, "x", Start.AddDays(day - 1).AddHours(23), Start, verdict, 0, 0)
    {
        Classification = outcome,
        FirstClosedAtUtc = closedAfter is { } hours ? Start.AddDays(day - 1).AddHours(23 + hours) : null,
        ReportedBy = reporter,
        Rules = rules
    };

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(10)]
    [InlineData(11)]
    public void GroupLimits_KeepTotalsAndCountOnlyEligibleRows(int count)
    {
        var cases = Enumerable.Range(0, count).SelectMany(i => new[] { "ana", "bo" }.Select(person =>
            Case(1, CaseClassification.FalsePositive, title: $"Mail {i}", reporter: person, rules: $"R{i}", source: $"Source {i}"))).ToList();
        var report = PeriodReport.Of(cases, Start, Start.AddDays(1));
        Assert.Equal(count * 2, report.Received);
        Assert.All(new[] { report.Rules, report.Sources, report.Emails }, rows => Assert.Equal(Math.Min(10, count), rows.Count));
        Assert.All(new[] { report.SourcesOmitted, report.RulesOmitted, report.EmailsOmitted, report.FalseAlarmRulesOmitted },
            omitted => Assert.Equal(Math.Max(0, count - 10), omitted));

        var mixed = PeriodReport.Of([.. cases, Case(1, CaseClassification.TruePositive, rules: "Other")], Start, Start.AddDays(1));
        Assert.Equal(Math.Max(0, count - 9), mixed.RulesOmitted);
        Assert.Equal(report.FalseAlarmRulesOmitted, mixed.FalseAlarmRulesOmitted);
    }

    [Fact]
    public void OversizedPeriod_NamesTheIntervalThatDidNotFit()
    {
        static string? Problem(int selected, int previous) =>
            Api.Endpoints.NineLivesEndpoints.ReportLimitProblem(selected, Math.Min(selected, CaseQuery.MaxExport), previous, Math.Min(previous, CaseQuery.MaxExport));
        Assert.Null(Problem(50_000, 50_000));
        Assert.Contains("preceding comparison period", Problem(1, 50_001));
        Assert.Contains("the selected period", Problem(50_001, 1));
        Assert.Contains("each of", Problem(50_001, 50_001));
    }

    [Fact]
    public void Handover_UsesFirstActionSamplesCurrentOwnersAndFinalReplyMarks()
    {
        var pending = Case(1, reporter: "A");
        var unanswered = Case(1, CaseClassification.FalsePositive, reporter: "B", closedAfter: 2);
        var cases = new[]
        {
            pending,
            pending with { Status = CaseStatus.InProgress, AssignedTo = "lead", FirstLookUtc = pending.CreatedAtUtc },
            pending with { FirstClosedAtUtc = pending.CreatedAtUtc, ReopenCount = 1 },
            unanswered,
            unanswered with { IsReporterConfirmed = false },
            unanswered with { ReporterAnsweredAtUtc = unanswered.CreatedAtUtc.AddHours(3) },
            Case(1, CaseClassification.Undetermined)
        };

        var report = PeriodReport.Of(cases, Start, Start.AddDays(1));
        Assert.Equal((1, 4), (report.FirstLookCount, report.FirstCloseCount));
        Assert.Equal((2, 2, 2), (report.OpenWithoutFirstLook, report.UnassignedOpen, report.RepliesDue));
        var empty = PeriodReport.Of([], Start, Start.AddDays(1));
        Assert.Equal((0, 0, 0, 0, 0), (empty.FirstLookCount, empty.FirstCloseCount, empty.OpenWithoutFirstLook, empty.UnassignedOpen, empty.RepliesDue));
        Assert.Null(empty.HoursToFirstLook);
        Assert.Null(empty.HoursToClose);
    }

    [Fact]
    public void FastClosures_KeepSecondPrecisionUntilDisplay()
    {
        var item = Case(1, CaseClassification.TruePositive);
        var report = PeriodReport.Of([item with
        {
            FirstLookUtc = item.CreatedAtUtc.AddSeconds(9),
            FirstClosedAtUtc = item.CreatedAtUtc.AddSeconds(19)
        }], Start, Start.AddDays(1));

        Assert.Equal(9, report.HoursToFirstLook!.Value * 3600, 3);
        Assert.Equal(19, report.HoursToClose!.Value * 3600, 3);
    }

    [Fact]
    public void Report_AddsUp()
    {
        CaseSummary[] cases =
        [
            Case(1, CaseClassification.TruePositive, closedAfter: 1), Case(1, CaseClassification.FalsePositive, closedAfter: 2), Case(3, CaseClassification.BenignPositive, closedAfter: 300),
            Case(3, CaseClassification.Undetermined, closedAfter: 5, source: "MicrosoftSentinel"), Case(30)
        ];

        var report = PeriodReport.Of(cases, Start, Start.AddDays(30));

        Assert.Equal((5, new OutcomeCounts(1, 1, 1, 1, 1)), (report.Received, report.Outcomes));
        Assert.Equal((3.5, null, 0), (report.HoursToClose, report.HoursToFirstLook, report.Reporters));
        Assert.Equal([new("2026-11-01", 2, 1), new("2026-11-03", 2, 0), new("2026-11-30", 1, 0)], report.Days.Where(d => d.Received > 0));
        Assert.Equal((30, "2026-11-01", "2026-11-30"), (report.Days.Count, report.Days[0].Day, report.Days[^1].Day));
        Assert.Equal([("SampleUpload", 4), ("MicrosoftSentinel", 1)], report.Sources.Select(s => (s.Name, s.Received)));
    }

    /// <summary>What the tool said counts, and not what somebody has added since.</summary>
    [Fact]
    public void Report_ComparesTheVerdictWithTheDecision()
    {
        CaseSummary[] cases =
        [
            Case(1, CaseClassification.FalsePositive, ThreatVerdict.Malicious), Case(1, CaseClassification.TruePositive, ThreatVerdict.Malicious) with { VerdictWhenClosed = ThreatVerdict.Benign },
            Case(1, CaseClassification.TruePositive, ThreatVerdict.Malicious)
        ];

        var verdicts = PeriodReport.Of(cases, Start, Start.AddDays(1)).Verdicts;

        Assert.Equal([("Malicious", 1, 1), ("Benign", 1, 0)], verdicts.Select(v => (v.Name, v.Outcomes.TruePositive, v.Outcomes.FalsePositive)));
    }

    [Fact]
    public void Report_NamesTheRulesThatWereWrongMostOften()
    {
        CaseSummary[] cases =
        [
            Case(1, CaseClassification.TruePositive, rules: "R-1 Good,R-2 Both"), Case(1, CaseClassification.FalsePositive, rules: "R-2 Both,R-3 Bad"), Case(1, CaseClassification.FalsePositive, rules: "R-3 Bad"),
            Case(1, rules: "R-4 Nobody_Knows_Yet")
        ];

        var rules = PeriodReport.Of(cases, Start, Start.AddDays(1)).Rules;

        Assert.Equal([("R-3 Bad", 0, 2), ("R-2 Both", 1, 1), ("R-1 Good", 1, 0)], rules.Select(r => (r.Name, r.Outcomes.TruePositive, r.Outcomes.FalsePositive)));
    }

    [Fact]
    public void Report_ListsEmailsThatSeveralPeopleHaveReported()
    {
        CaseSummary[] cases =
        [
            Case(1, title: "Plan", reporter: "Ana"), Case(1, title: "Plan", reporter: "Bo"), Case(1, title: "Plan", reporter: "ana"), Case(1, title: "Bill", reporter: "Ana"), Case(1, title: "Bill", reporter: "Ana"), Case(1, title: "By hand"), Case(1, title: "By hand"),
            Case(1, title: "Forged", reporter: "Cy") with { IsReporterConfirmed = false }, Case(1, title: "Forged", reporter: "Dee") with { IsReporterConfirmed = false }
        ];

        var report = PeriodReport.Of(cases, Start, Start.AddDays(1));

        Assert.Equal(("Plan", 3), report.Emails.Select(e => (e.Name, e.Received)).Single());
        Assert.Equal((2, 2), (report.Reporters, report.UnverifiedReports));
    }

    [Fact]
    public void ReportOfAnEmptyPeriod_HasEveryDay()
    {
        var report = PeriodReport.Of([], Start, Start.AddHours(36));

        Assert.Equal((0, null, null, 2), (report.Received, report.HoursToClose, report.HoursToFirstLook, report.Days.Count));
        Assert.Equal(0, report.Rules.Count + report.Emails.Count + report.Sources.Count + report.Verdicts.Count);
    }
}
