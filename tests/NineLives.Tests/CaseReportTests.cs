using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>What people outside the console learn about a case: why it has its verdict, and what nobody has checked.</summary>
public sealed class CaseReportTests
{
    private static readonly DateTimeOffset Created = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Explanation_ListsTheStrongestReasonFirstAndEveryGap()
    {
        var explanation = CaseExplainer.Explain(NewCase(), Created.AddHours(1));

        Assert.Equal(
            [
                ("High", "A link is malicious: hxxps://garden-club[.]example/login", "It asks for a password. · The site is 2 days old.", null),
                ("High", "The file starts a program", "plan.js: wscript, run", "NL-1 script_start"),
                ("Medium", "VirusTotal calls garden-club[.]example suspicious", "3/90", null),
                ("Low", "The name has two endings", "plan.js", null)
            ],
            explanation.Reasons.Select(r => (r.Severity, r.Text, r.Detail, r.RuleId)).OrderBy(r => r.Severity == "High" ? 0 : r.Severity == "Medium" ? 1 : 2).ThenBy(r => r.Text));
        Assert.Equal(
            [
                "A picture could not be read, so a link may have been missed. (2 times)",
                "Threat intelligence: no answer from AbuseIPDB.",
                "Threat intelligence: 1 indicator not looked up.",
                "1 of 3 links not opened.",
                "1 link did not answer, so the page itself was not seen.",
                "hxxps://a[.]example/: It leads to another page. This was not followed.",
                "Defender: Microsoft did not answer."
            ],
            explanation.NotChecked);
    }

    [Theory]
    [InlineData("MicrosoftSentinel", 1, true)]
    [InlineData("MicrosoftSentinel", 10, false)]
    [InlineData("Manual", 1, false)]
    public void Explanation_SaysWhileTheChecksAreRunning(string source, int minutes, bool isRunning) =>
        Assert.Equal(isRunning, CaseExplainer.Explain(NewCase() with { Source = source, TriagedAtUtc = null }, Created.AddMinutes(minutes)).NotChecked[0].Contains("still running", StringComparison.Ordinal));

    [Theory]
    [InlineData("See https://a.example/b?c=1, then www.b.example or c.example/login.", "See hxxps://a[.]example/b?c=1, then www[.]b[.]example or c[.]example/login[.]")]
    [InlineData("Ana wrote to ana@contoso.com. Version 1.2 is out.", "Ana wrote to ana@contoso.com. Version 1.2 is out.")]
    public void AddressesInAText_CannotBeClicked(string text, string expected) => Assert.Equal(expected, CaseExplainer.DefangText(text));

    private static InvestigationCase NewCase() => new(
        "CASE-20261201-0000ABCD", "Reported email: Your plan", "SampleUpload", null, null, null, null, null, "High", CaseStatus.Open, "ana@contoso.com", Created, Created, 90, ThreatVerdict.Malicious, "raw",
        [new(IocType.Url, "https://garden-club.example/login", ""), new(IocType.Url, "https://a.example/", ""), new(IocType.Url, "https://b.example/", ""), new(IocType.Domain, "garden-club.example", "")],
        [
            new("https://garden-club.example/login", null, [], [], null, null, null, null, false, 200, ["It asks for a password.", "The site is 2 days old."], 90, ThreatVerdict.Malicious, Created),
            new("https://a.example/", null, [], [], null, null, null, null, false, 0, ["It leads to another page. This was not followed."], 0, ThreatVerdict.Unknown, Created)
        ],
        [
            new("plan.js", 1200, new string('a', 64), new string('b', 40), new string('c', 32), "Script", 4.5, false,
                [new("NL-1", "script_start", "High", "The file starts a program", ["wscript", "run"])], [], ["A picture could not be read, so a link may have been missed."], 60, ThreatVerdict.Malicious, Created,
                Reasons: [new RiskReason(10, "The name has two endings")]),
            new("photo.png", 100, new string('d', 64), new string('e', 40), new string('f', 32), "Image", 7, false, [], [], ["A picture could not be read, so a link may have been missed."], 0, ThreatVerdict.Unknown, Created)
        ],
        new CyberbroAnalysisReport("id", Completed: true, ["garden-club.example"],
            [new("virustotal", "garden-club.example", "completed", ThreatVerdict.Suspicious, "3/90"), new("abuseipdb", "garden-club.example", CyberbroAnalysisReport.NoAnswer, ThreatVerdict.Unknown, "")],
            0, 1, Created, SkippedIndicatorCount: 1),
        [], TriagedAtUtc: Created)
    {
        Exposure = new DefenderExposure(Created, "ana@contoso.com", 30, 0, 0, Truncated: false, [], "Microsoft did not answer.")
    };
}
