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
                "Threat intelligence: 1 indicator omitted or unanswered.",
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

        // A report from next month must not say that somebody is still protected
        var ended = Write(NewCase() with { DefenderBlocks = [new("garden-club.example", IocType.Domain, true, "1", "Block", Created.AddHours(5), "root@contoso.com", Created)] });
        Assert.Contains("garden-club[.]example was blocked in Microsoft Defender from 2026-12-01 08:00 until 2026-12-01 13:00, by root@contoso.com.", ended, StringComparison.Ordinal);

        Assert.All(
            [
                "True positive: the threat was real.", "Two people reset their password.", "The automated verdict was Unknown at that time, risk unavailable.",
                "ana@contoso.com", "PC-7", "garden-club[.]example is blocked in Microsoft Defender from 2026-12-01 08:00 until 2026-12-31 08:00, by root@contoso.com.",
                "Called Ana.", new string('a', 64), "2026-12-01 09:00", "4711, abcdef", "https://soar.example.com/cases/CASE-20261201-0000ABCD"
            ],
            text => Assert.Contains(text, closed, StringComparison.Ordinal));
        Assert.Contains("This is an interim report.", open);

        // For whoever only reads the report, "nothing speaks against it" is an all-clear
        Assert.Equal((true, false), Says(ThreatVerdict.Unknown));
        Assert.Equal((false, true), Says(ThreatVerdict.Benign));
        (bool IsUndecided, bool IsClear) Says(ThreatVerdict verdict)
        {
            var text = Write(NewCase() with { Verdict = verdict, ArtifactAnalyses = [], PhishingInspections = [], CyberbroReport = null });
            return (text.Contains("Nothing that was checked allows a verdict.", StringComparison.Ordinal), text.Contains("Nothing that was checked speaks against this case.", StringComparison.Ordinal));
        }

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

    /// <summary>To ask somebody whether they entered a password, when they have just written that they did, says that nobody read it.</summary>
    [Theory]
    [InlineData("I clicked it and\n entered my password. ", "\u201CI clicked it and entered my password\u201D. If you have entered a password, change it now")]
    [InlineData("Is https://garden-club.example/a real?", "\u201CIs hxxps://garden-club[.]example/a real?\u201D.")]
    [InlineData(" \n\u200B", null)]
    [InlineData(" ... ", null)]
    public void Reply_DoesNotAskWhatTheReporterHasWritten(string message, string? expected)
    {
        var reported = Reported(CaseClassification.TruePositive);
        reported = reported with { Reporter = reported.Reporter! with { Message = message } };

        Assert.Equal(expected is null, ReporterReply.For(reported).Text.Contains("entered a password?"));
        Assert.Contains(expected ?? "Have you opened", ReporterReply.For(reported).Text);
        Assert.DoesNotContain("You wrote", ReporterReply.For(reported with { Resolution = reported.Resolution! with { Classification = CaseClassification.FalsePositive } }).Text);

        // It may be somebody else who gets the answer to a report that nobody proved to be from its sender
        Assert.DoesNotContain("You wrote", ReporterReply.For(reported with { Reporter = reported.Reporter with { IsConfirmed = false } }).Text);
    }

    [Fact]
    public void Reply_KeepsALongMessageShort()
    {
        var reported = Reported(null);
        var text = ReporterReply.For(reported with { Reporter = reported.Reporter! with { Message = string.Concat(Enumerable.Repeat("password ", 60)) } }).Text;

        Assert.Contains("password password…\u201D. If you", text);
        Assert.InRange(text.Split("\n\n")[2].Length, 250, 420);
    }

    [Fact]
    public void Reply_OnlySaysWhatIsTrueForTheMailbox()
    {
        var copy = new EmailCopy("n", "ANA@contoso.com", "a@b.example", "Your plan", Created, "Inbox", ["message"], true, true) { RemovedAtUtc = Created };
        var (other, returned, stopped) = (copy with { Recipient = "boss@contoso.com" }, copy with { ReturnedAtUtc = Created }, copy with { Recipient = "ana.maier@contoso.com", IsInMailbox = false, RemovedAtUtc = null });
        static string TextFor(CaseClassification outcome, params EmailCopy[] copies) => ReporterReply.For(Reported(outcome) with { EmailCopies = new EmailCopies(Created, "bo@contoso.com", 30, false, copies) }).Text;

        Assert.All([[copy], [copy, other with { RemovedAtUtc = null }]], (EmailCopy[] copies) => Assert.Contains("We have removed it from your mailbox.", TextFor(CaseClassification.TruePositive, copies)));
        Assert.All(
            [
                [copy with { RemovedAtUtc = null }], [other], [copy with { IsRemovalUnconfirmed = true }], [copy with { StillThereAtUtc = Created }], [returned], [copy with { IsCertain = false }],
                [copy, copy with { NetworkMessageId = "m", RemovedAtUtc = null }], [copy, copy with { NetworkMessageId = "m", StillThereAtUtc = Created }]
            ],
            (EmailCopy[] copies) => Assert.Contains("and delete it.", TextFor(CaseClassification.TruePositive, copies)));

        // "As usual" is wrong when it is gone, blocked, or on the list under another address
        const string usual = "You can use it as usual.";
        Assert.All([[copy], [copy, returned], [other], [stopped], [copy with { IsCertain = false }]], (EmailCopy[] copies) => Assert.DoesNotContain(usual, TextFor(CaseClassification.FalsePositive, copies)));
        Assert.Contains($"have put it back. {usual}", TextFor(CaseClassification.FalsePositive, returned));
        Assert.Contains(usual, TextFor(CaseClassification.BenignPositive, copy with { RemovedAtUtc = null }));
        var blocked = Reported(CaseClassification.FalsePositive) with { DefenderBlocks = [new("garden-club.example", IocType.Domain, true, "1", "Block", Created.AddDays(30), "root@contoso.com", Created)] };
        Assert.Contains("or something in it does not open, tell us.", ReporterReply.For(blocked).Text);
        Assert.Contains(usual, ReporterReply.For(blocked with { DefenderBlocks = [blocked.DefenderBlocks[0] with { RemovedAtUtc = Created }] }).Text);
    }

    [Fact]
    public void SecondReportInACase_CountsWhenItsSenderHasWrittenSomething()
    {
        var (silent, second, writes) = (new CaseReporter("Ana", true, null), new CaseReporter("Bo", true, null), new CaseReporter("Cy", false, "I have entered my password!"));

        Assert.Equal([silent, silent, writes, writes, writes, null], new[] { (silent, null), (silent, second), (silent, writes), (writes, silent), (null, writes), (null, (CaseReporter?)null) }.Select(p => CaseReporter.Of(p.Item1, p.Item2)));
    }

    /// <summary>Whoever only claims to be a colleague can be the attacker, who would like to know what was found.</summary>
    [Fact]
    public void Reply_NamesNoAddressThatIsNotCertain()
    {
        var reported = Reported(CaseClassification.TruePositive);

        Assert.Null(ReporterReply.For(reported with { Reporter = reported.Reporter! with { IsConfirmed = false } }).To);
        Assert.Null(ReporterReply.For(reported with { Reporter = reported.Reporter with { Address = null } }).To);
        Assert.Null(ReporterReply.For(reported with { Reporter = null }).To);
    }

    /// <summary>The title of a case and other emails in it are not for everybody.</summary>
    [Fact]
    public void Reply_NamesOnlyWhatItsReaderHasReported()
    {
        var reported = Reported(null);
        var secret = Email("secret.eml", "Merger with Tailspin", null, null);

        static string Thanks(InvestigationCase c) => ReporterReply.For(c).Text.Split("\n\n")[1].Split(". ")[0];
        Assert.Equal("Thank you for reporting \u201CYour plan at hxxps://garden-club[.]example/a\u201D", Thanks(reported with { ArtifactAnalyses = [secret, .. reported.ArtifactAnalyses] }));
        Assert.Equal("Thank you for reporting this to us", Thanks(reported with { ArtifactAnalyses = [] }));
        Assert.Equal("Thank you for reporting this to us", Thanks(reported with { ArtifactAnalyses = [secret] }));
        Assert.Equal("Thank you for reporting \u201CMerger with Tailspin\u201D", Thanks(reported with { Reporter = null, ArtifactAnalyses = [secret] }));
        Assert.Equal("Thank you for reporting this to us", Thanks(reported with { Reporter = null, ArtifactAnalyses = [secret, Email("b.eml", "Other", null, null)] }));
        Assert.Equal("Thank you for reporting \u201CPay gpj.exe\u201D", Thanks(reported with { Reporter = null, ArtifactAnalyses = [Email("b.eml", "Pay \u202Egpj.exe", null, null)] }));

        // Two people reported different emails with a file of the same name, and the second one wrote something
        var second = reported with
        {
            Reporter = new CaseReporter("Cy <cy@contoso.com>", true, "Help") { Address = "cy@contoso.com" },
            ArtifactAnalyses = [.. reported.ArtifactAnalyses, Email("report.eml", "FW", true, null, "Cy <cy@contoso.com>"), Email("a.eml", "Second", null, "report.eml")]
        };
        Assert.Equal("Thank you for reporting \u201CSecond\u201D", Thanks(second));
    }

    /// <summary>What a colleague wrote to the team is in the message around the email, which is not evidence.</summary>
    [Fact]
    public void ReportForReadersOutside_LeavesOutWhatReportersWrote()
    {
        var c = Reported(CaseClassification.TruePositive);
        var message = Email("report.eml", "FW", true, null, "Cy <cy@contoso.com>");
        c = c with { Source = "Manual", ArtifactAnalyses = [.. c.ArtifactAnalyses, message with { Email = message.Email! with { Text = "I have entered my password Winter" } }, Email("b.eml", "Your plan at https://garden-club.example/a", null, "report.eml")] };

        var (outside, inside) = (Write(c, withNotes: false), Write(c));

        Assert.All([outside, inside], report => Assert.DoesNotContain("Winter", report));
        Assert.Contains("<dt>Reported by</dt><dd>Cy &lt;cy@contoso.com&gt; (unverified sender)</dd>", outside);
        Assert.Contains("<h1>Your plan at hxxps://garden-club[.]example/a</h1>", outside);
        Assert.DoesNotContain("internal", outside);
        Assert.Contains("<h1>internal title</h1>", inside);
        Assert.Contains($"<h1>{c.CaseId}</h1>", Write(c with { Reporter = null, ArtifactAnalyses = [] }, withNotes: false));
    }

    private static StaticArtifactAnalysisResult Email(string name, string subject, bool? isReport, string? containedIn, string from = "\"boss@contoso.com\" <ana@contoso.com>") => new(
        name, 10, "", "", "", "Email", 4, false, [], [], [], 0, ThreatVerdict.Unknown, Created, new EmailSummary(isReport is true ? from : "a@b.example", null, subject, "") { IsReport = isReport }, containedIn);

    private static InvestigationCase Reported(CaseClassification? outcome) => NewCase() with
    {
        Title = "internal title",
        Reporter = new CaseReporter("\"boss@contoso.com\" <ana@contoso.com>", true, null) { Address = "ana@contoso.com" },
        ArtifactAnalyses = [Email("report.eml", "FW: Is this real?", true, null), Email("other.eml", "Other", null, "x.eml"), Email("a.eml", "Your plan at https://garden-club.example/a", null, "report.eml")],
        Activity = [new CaseActivity(Created, "bo@contoso.com", "Added a note", "internal")],
        Resolution = outcome is { } classification ? new CaseResolution(classification, "internal", "bo@contoso.com", Created) : null
    };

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
                "3 copies in 3 mailboxes in the last 30 days. Search term coverage was not recorded. NineLives asked Defender to remove 1 email. Searched on 2026-12-01 11:00", "Removed on 2026-12-01 09:00 by root@contoso.com",
                "Put back on 2026-12-01 10:00 by eve@contoso.com", "Your &lt;b&gt;invoice", "Defender was asked to take 1 email out of the mailboxes, last on 2026-12-01 09:00. It can be restored."
            ],
            text => Assert.Contains(text, report, StringComparison.Ordinal));
        Assert.DoesNotContain("similar@contoso.com", report);
        Assert.DoesNotContain("stopped@contoso.com", report);
        Assert.DoesNotContain("Who got the email", Write(NewCase()));
    }

    [Fact]
    public void Report_IncludesUncertainCopiesThatWereRemovedOrPutBack()
    {
        static EmailCopy Copy(string recipient) => new("n", recipient, "a@b.example", "Invoice update", Created, "Inbox/folder", ["sender", "subject"], IsCertain: false, IsInMailbox: true);
        var report = Write(NewCase() with
        {
            EmailCopies = new EmailCopies(Created.AddHours(3), "bo@contoso.com", 30, false,
            [
                Copy("untouched@contoso.com"),
                Copy("alice@contoso.com") with { RemovedAtUtc = Created.AddHours(1), RemovedBy = "root@contoso.com" },
                Copy("cfo@contoso.com") with { RemovedAtUtc = Created.AddHours(1), RemovedBy = "root@contoso.com", ReturnedAtUtc = Created.AddHours(2), ReturnedBy = "root@contoso.com" }
            ])
        });

        Assert.DoesNotContain("untouched@contoso.com", report);
        Assert.Contains("alice@contoso.com", report);
        Assert.Contains("Removed on 2026-12-01 09:00 by root@contoso.com", report);
        Assert.Contains("cfo@contoso.com", report);
        Assert.Contains("Put back on 2026-12-01 10:00 by root@contoso.com", report);
        Assert.Contains("Defender was asked to put 1 email back into the mailboxes, last on 2026-12-01 10:00.", report);
    }

    [Fact]
    public void Report_LinksNestedForwardedEmailToOuterReport()
    {
        static StaticArtifactAnalysisResult Email(string name, string? containedIn, string subject, bool? isReport = null) => new(
            name, 10, "", "", "", "Email", 4, false, [], [], [], 0, ThreatVerdict.Unknown, Created, new EmailSummary($"{subject}@contoso.com", null, subject, "") { IsReport = isReport }, containedIn);
        var investigation = NewCase() with
        {
            ArtifactAnalyses =
            [
                Email("reported.eml", null, "alice", isReport: true),
                Email("forwarded.eml", "reported.eml", "bob"),
                Email("original.eml", "forwarded.eml", "phisher")
            ]
        };

        var pairs = ReportedEmails.In(investigation);
        Assert.Equal(2, pairs.Count);
        Assert.All(pairs, pair => Assert.Equal("reported.eml", pair.Report?.FileName));

        var report = Write(investigation);
        Assert.Contains("<dt>From</dt><dd>phisher@contoso.com</dd>", report);
        Assert.Contains("<dt>Reported by</dt><dd>alice@contoso.com (unverified sender)</dd>", report);

        // An unrelated later top-level upload with a colliding filename must not inherit the earlier report.
        var separate = NewCase() with
        {
            ArtifactAnalyses =
            [
                Email("reported.eml", null, "alice", isReport: true),
                Email("message.eml", "reported.eml", "phish1"),
                Email("message.eml", null, "unrelated"),
                Email("inner.eml", "message.eml", "phish2")
            ]
        };
        var separatePairs = ReportedEmails.In(separate);
        Assert.Equal(3, separatePairs.Count);
        Assert.Equal("reported.eml", separatePairs[0].Report?.FileName);
        Assert.Null(separatePairs[1].Report);
        Assert.Null(separatePairs[2].Report);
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

    private static readonly AuditEntry Exported = new(4711, "aud_1", Created.AddDays(1), "ana@contoso.com", "SocAnalyst", "SAML2", "203.0.113.7", "case.export.report", "InvestigationCase", "CASE", "Success", "{}", "", "abcdef");

    private static string Write(InvestigationCase investigationCase, bool withNotes = true, params AuditEntry[] ledger) => Encoding.UTF8.GetString(CaseReport.Write(
        investigationCase, new CaseReportOrigin("ana@contoso.com", Exported, "1.1.0", "https://soar.example.com", ledger), withNotes));

    /// <summary>The entries are the only part that a reader can check against something.</summary>
    [Fact]
    public void Report_SeparatesSelectionPrintingAndPermissions()
    {
        var origin = new CaseReportOrigin("ana@example.org", Exported, "test", "", Enumerable.Repeat(Exported, 50_000).ToArray()) { LedgerTotal = 50_001 };
        var item = NewCase() with
        {
            Exposure = new DefenderExposure(Created, "ana", 30, 0, 0, false, [], NotSearched: [new("shared", "shared platform")]),
            Activity = [new CaseActivity(Created, "ana", "Finished automated triage: Unknown, risk 0/100")]
        };
        var text = Encoding.UTF8.GetString(CaseReport.Write(item, origin));
        Assert.Contains("50001 matching entries. Selected the latest 50000. Showing the first 500", text);
        Assert.Contains("49501 omitted", text);
        Assert.Contains("No Defender matches for the indicators searched", text);
        Assert.Contains("Indicators not searched: 1", text);
        Assert.Contains("Finished automated triage: Unknown, risk unavailable", text);
        Assert.DoesNotContain("Unknown, risk 0/100", text);
        var withheld = Encoding.UTF8.GetString(CaseReport.Write(item, origin with { LedgerWithheld = true }));
        Assert.Contains("did not have audit read permission", withheld);
        Assert.DoesNotContain("50001 matching", withheld);
        var external = Encoding.UTF8.GetString(CaseReport.Write(item, origin, withNotes: false));
        Assert.Contains("chose to exclude history", external);
        Assert.DoesNotContain("50001 matching", external);
    }

    [Fact]
    public void Report_ListsWhatTheLedgerHasAboutTheCase()
    {
        var closed = Exported with { SequenceId = 12, Action = "case.update", DetailsJson = """{"comment":"internal","previousStatus":"Open","status":"Closed","classification":"TruePositive","assignedTo":""}""", EntryHash = $"0123456789abcdef{new string('9', 48)}" };
        var report = Write(NewCase(), ledger: [closed, Exported with { Outcome = "Denied" }]);

        Assert.Contains("<td>12</td><td>2026-12-02 08:00</td><td>ana@contoso.com</td><td>case.update\nstatus: Closed, classification: TruePositive, assignedTo: none</td><td>0123456789abcdef</td>", report);
        Assert.Contains("<td>case.export.report (Denied)</td><td>abcdef</td>", report);
        Assert.DoesNotContain("internal", report);
        Assert.DoesNotContain("<h2>Entries in the audit ledger</h2>", Write(NewCase()));
    }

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
