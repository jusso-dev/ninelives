using System.Text;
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
                "1 of 3 links were not opened.",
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

    /// <summary>Whoever has sent the evidence has written most of the text. It must not work, and not be lost either.</summary>
    [Fact]
    public void Report_ShowsWhatTheAttackerWroteAsText()
    {
        const string hostile = "</td><script>alert(1)</script><img src=https://evil.example/x> \u202Etxt.exe & \"quoted\"";
        var report = Write(NewCase() with
        {
            Title = hostile,
            ExtractedIocs = [new(IocType.Url, $"https://evil.example/{hostile}", "")],
            Activity = [new CaseActivity(Created, hostile, hostile, $"first\n{hostile}")],
            Resolution = new CaseResolution(CaseClassification.TruePositive, hostile, hostile, Created)
        });

        Assert.DoesNotContain("<script", report);
        Assert.DoesNotContain("<img", report);
        Assert.DoesNotContain("<a ", report);
        Assert.DoesNotContain("https://evil", report);
        Assert.DoesNotContain('\u202E', report);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;&lt;img src=hxxps://evil[.]example/x&gt; txt.exe &amp; &quot;quoted&quot;", report);
        Assert.Contains("default-src 'none'", report);
        Assert.Equal(1, report.Split("<h1>").Length - 1);
    }

    [Fact]
    public void Report_SaysWhatHappenedAndWhatWasDone()
    {
        var closed = Write(NewCase() with
        {
            Resolution = new CaseResolution(CaseClassification.TruePositive, "Two people reset their password.", "bo@contoso.com", Created.AddHours(2)) { Verdict = ThreatVerdict.Unknown, RiskScore = 0 },
            Status = CaseStatus.Closed,
            Activity = [new CaseActivity(Created.AddHours(1), "bo@contoso.com", "Added a note", "Called Ana.")],
            Exposure = new DefenderExposure(Created, "bo@contoso.com", 30, 1, 1, false, [new("Link clicked", "PC-7", "ana@contoso.com", "garden-club.example", 2, Created, Created)]),
            DefenderBlocks = [new("garden-club.example", IocType.Domain, true, "1", "Block", Created.AddDays(30), "root@contoso.com", Created)]
        });
        var open = Write(NewCase());

        Assert.All(
            [
                "True positive: the threat was real.", "Two people reset their password.", "The automated verdict was Unknown at that time, with a risk of 0.",
                "ana@contoso.com", "PC-7", "garden-club[.]example is blocked in Microsoft Defender from 2026-12-01 08:00 until 2026-12-31 08:00, by root@contoso.com.",
                "Called Ana.", new string('a', 64), "2026-12-01 09:00", "4711, abcdef", "https://soar.example.com/cases/CASE-20261201-0000ABCD"
            ],
            text => Assert.Contains(text, closed, StringComparison.Ordinal));
        Assert.Contains("This is an interim report.", open);
        Assert.Contains("A picture could not be read, so a link may have been missed. (2 times)", open);
        Assert.DoesNotContain("Who had contact</h2>\n<p>According", open);
    }

    [Fact]
    public void ReportForReadersOutside_LeavesOutWhatAnalystsWrote()
    {
        var report = Write(NewCase() with
        {
            Resolution = new CaseResolution(CaseClassification.TruePositive, "Ana again, third time.", "bo@contoso.com", Created),
            Activity = [new CaseActivity(Created, "bo@contoso.com", "Added a note", "Called the manager of Ana.")]
        }, withNotes: false);

        Assert.Contains("True positive: the threat was real.", report);
        Assert.Contains("The history of the case and the notes of the analysts are left out.", report);
        Assert.DoesNotContain("third time", report);
        Assert.DoesNotContain("manager", report);
        Assert.DoesNotContain("history, if", report);
    }

    /// <summary>What the reporter gets to read depends on the outcome, and never has something internal in it.</summary>
    [Theory]
    [InlineData(null, "We are checking it now. Please do not open anything in it until you hear from us.")]
    [InlineData(CaseClassification.TruePositive, "it is dangerous.")]
    [InlineData(CaseClassification.BenignPositive, "we know where it comes from")]
    [InlineData(CaseClassification.FalsePositive, "You can use it as usual. Please go on reporting")]
    [InlineData(CaseClassification.Undetermined, "could not find out for certain")]
    public void Reply_SaysWhatTheReporterShouldDo(CaseClassification? outcome, string expected)
    {
        var reply = ReporterReply.For(Reported(outcome));

        Assert.Equal(("ana@contoso.com", "Your report: Your plan at hxxps://garden-club[.]example/a"), (reply.To, reply.Subject));
        Assert.Contains(expected, reply.Text);
        Assert.StartsWith("Hello,\n\nThank you for reporting \u201CYour plan at hxxps://garden-club[.]example/a\u201D. We ", reply.Text);
        Assert.EndsWith("The number of your report is CASE-20261201-0000ABCD.", reply.Text);
        Assert.Equal(outcome is null or CaseClassification.TruePositive or CaseClassification.Undetermined, reply.Text.Contains("entered a password?"));
        Assert.All(["internal", "bo@", "boss@"], text => Assert.DoesNotContain(text, reply.Text));
    }

    [Fact]
    public void Reply_OnlySaysThatAnEmailIsGoneWhenItIs()
    {
        var copy = new EmailCopy("n", "ANA@contoso.com", "a@b.example", "Your plan", Created, "Inbox", ["message"], true, true) { RemovedAtUtc = Created };
        static string TextFor(CaseClassification outcome, params EmailCopy[] copies) => ReporterReply.For(Reported(outcome) with { EmailCopies = new EmailCopies(Created, "bo@contoso.com", 30, false, copies) }).Text;

        Assert.Contains("We have removed it from your mailbox.", TextFor(CaseClassification.TruePositive, copy));
        Assert.All(
            [copy with { RemovedAtUtc = null }, copy with { Recipient = "boss@contoso.com" }, copy with { IsRemovalUnconfirmed = true }, copy with { StillThereAtUtc = Created }, copy with { ReturnedAtUtc = Created }, copy with { IsCertain = false }],
            other => Assert.Contains("and delete it.", TextFor(CaseClassification.TruePositive, other)));
        Assert.Contains("and delete it.", TextFor(CaseClassification.TruePositive, copy, copy with { NetworkMessageId = "m", StillThereAtUtc = Created }));
        Assert.Contains("because we had it removed", TextFor(CaseClassification.FalsePositive, copy, copy with { NetworkMessageId = "m", ReturnedAtUtc = Created }));
        Assert.Contains("It is there again", TextFor(CaseClassification.FalsePositive, copy with { ReturnedAtUtc = Created }));
    }

    /// <summary>Whoever only claims to be a colleague can be the attacker, who would like to know what was found.</summary>
    [Fact]
    public void Reply_HasNoAddressOfAnUnverifiedReporter()
    {
        var reported = Reported(CaseClassification.TruePositive);

        Assert.Null(ReporterReply.For(reported with { Reporter = reported.Reporter! with { IsConfirmed = false } }).To);
        Assert.Null(ReporterReply.For(reported with { Reporter = null }).To);
        Assert.Contains("Thank you for reporting this to us. We have", ReporterReply.For(reported with { ArtifactAnalyses = [] }).Text);
    }

    private static InvestigationCase Reported(CaseClassification? outcome)
    {
        static StaticArtifactAnalysisResult Email(string name, string subject, bool? isReport, string? containedIn) => new(
            name, 10, "", "", "", "Email", 4, false, [], [], [], 0, ThreatVerdict.Unknown, Created, new EmailSummary("a@b.example", null, subject, "") { IsReport = isReport }, containedIn);
        return NewCase() with
        {
            Title = "internal title",
            Reporter = new CaseReporter("\"boss@contoso.com\" <ana@contoso.com>", true, "internal"),
            ArtifactAnalyses = [Email("report.eml", "FW: Is this real?", true, null), Email("other.eml", "Other", null, "x.eml"), Email("a.eml", "Your plan at https://garden-club.example/a", null, "report.eml")],
            Activity = [new CaseActivity(Created, "bo@contoso.com", "Added a note", "internal")],
            Resolution = outcome is { } classification ? new CaseResolution(classification, "internal", "bo@contoso.com", Created) : null
        };
    }

    /// <summary>What only looks similar can be anything, and what was stopped before a mailbox needs nobody's attention.</summary>
    [Fact]
    public void Report_SaysWhoGotTheEmailAndWhatBecameOfIt()
    {
        static EmailCopy Copy(string recipient, bool isCertain = true, bool isInMailbox = true) => new("n", recipient, "a@b.example", "Your <b>invoice</b>", Created, "Inbox/folder", ["message"], isCertain, isInMailbox);
        var report = Write(NewCase() with
        {
            EmailCopies = new EmailCopies(Created.AddHours(3), "bo@contoso.com", 30, false,
            [
                Copy("ana@contoso.com") with { RemovedAtUtc = Created.AddHours(1), RemovedBy = "root@contoso.com" },
                Copy("cy@contoso.com") with { RemovedAtUtc = Created.AddHours(1), RemovedBy = "root@contoso.com", ReturnedAtUtc = Created.AddHours(2), ReturnedBy = "eve@contoso.com" },
                Copy("dan@contoso.com"), Copy("similar@contoso.com", isCertain: false), Copy("stopped@contoso.com", isInMailbox: false)
            ])
        });

        Assert.All(
            [
                "3 copies in 3 mailboxes in the last 30 days. NineLives asked Defender to remove 1 email. Searched on 2026-12-01 11:00", "Removed on 2026-12-01 09:00 by root@contoso.com",
                "Put back on 2026-12-01 10:00 by eve@contoso.com", "Your &lt;b&gt;invoice", "Defender was asked to take 1 email out of the mailboxes, last on 2026-12-01 09:00. It can be restored."
            ],
            text => Assert.Contains(text, report, StringComparison.Ordinal));
        Assert.DoesNotContain("similar@contoso.com", report);
        Assert.DoesNotContain("stopped@contoso.com", report);
        Assert.DoesNotContain("Who got the email", Write(NewCase()));
    }

    /// <summary>The one that was reported is what matters, and its reader wants to know who has reported it.</summary>
    [Fact]
    public void Report_ShowsEveryEmailAndWhoReportedIt()
    {
        static StaticArtifactAnalysisResult Email(string name, string? containedIn, string subject, bool? isReport = null) => new(
            name, 10, "", "", "", "Email", 4, false, [], [], [], 0, ThreatVerdict.Unknown, Created, new EmailSummary($"{subject}@contoso.com", null, subject, "") { IsReport = isReport }, containedIn);
        var reported = Write(NewCase() with { ArtifactAnalyses = [Email("r.eml", null, "report", isReport: true), Email("o.eml", "r.eml", "original")] });
        var written = Write(NewCase() with { ArtifactAnalyses = [Email("r.eml", null, "question"), Email("o.eml", "r.eml", "original")] });

        Assert.Contains("<h2>The email</h2>\n<dl>\n<dt>From</dt><dd>original@contoso.com</dd>", reported);
        Assert.Contains("<dt>Reported by</dt><dd>report@contoso.com (unverified sender)</dd>", reported);
        Assert.DoesNotContain("Another email", reported);
        Assert.Contains("<h2>The email</h2>\n<dl>\n<dt>From</dt><dd>question@contoso.com</dd>", written);
        Assert.Contains("<h2>Another email, in r.eml</h2>\n<dl>\n<dt>From</dt><dd>original@contoso.com</dd>", written);
    }

    private static string Write(InvestigationCase investigationCase, bool withNotes = true) => Encoding.UTF8.GetString(CaseReport.Write(investigationCase, new CaseReportOrigin(
        "ana@contoso.com",
        new AuditEntry(4711, "aud_1", Created.AddDays(1), "ana@contoso.com", "SocAnalyst", "SAML2", "203.0.113.7", "case.export.report", "InvestigationCase", "CASE", "Success", "{}", "", "abcdef"),
        "1.1.0", "https://soar.example.com"), withNotes));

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
