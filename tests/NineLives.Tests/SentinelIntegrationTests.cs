using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Persistence;
using NineLives.Orchestrator.Sentinel;
using Xunit;

namespace NineLives.Tests;

/// <summary>Sentinel write-back, retries of the same incident, and changes to a case that arrive at the same time.</summary>
public sealed class SentinelIntegrationTests
{
    private const string Sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    private static readonly AuthenticatedPrincipal Playbook = new(
        "playbook", "Playbook", "playbook@corp.local", [NineLivesRoles.SoarAutomation], "ApiKey", "s", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(1));

    [Fact]
    public async Task WriteBack_NeverPublishesTheVictimsOwnInfrastructureAndNeverPublishesTwice()
    {
        var sentinel = new FakeSentinel();
        await using var factory = new ApiFactory(sentinel);
        var (store, workflow) = Services(factory);
        await store.SaveCaseAsync(MaliciousCase(
            new(IocType.Domain, "evil.example", ""),
            new(IocType.Sha256, Sha256, ""),
            new(IocType.Domain, "mail.contoso.com", ""),
            new(IocType.Url, "https://soar.contoso.net/cases/1", ""),
            new(IocType.Domain, "login.microsoftonline.com", ""),
            new(IocType.IpAddress, "10.1.2.3", ""),
            new(IocType.IpAddress, "8.8.8.8", ""),
            new(IocType.Email, "victim@gmail.example", "")));

        // Two people pressing the button together count as one
        var results = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ => workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9")));
        var first = results.MaxBy(r => r!.ThreatIndicatorsPushed);
        var second = results.MinBy(r => r!.ThreatIndicatorsPushed);

        Assert.Equal(2, first!.ThreatIndicatorsPushed);
        Assert.Equal(["[domain-name:value = 'evil.example']", $"[file:hashes.'SHA-256' = '{Sha256}']"], sentinel.Indicators.Order());
        Assert.True(second!.Succeeded);
        Assert.Equal(0, second.ThreatIndicatorsPushed);
        Assert.Equal(2, sentinel.Comments.Count);
        Assert.Equal(2, (await store.GetCaseAsync("CASE-1"))!.SentinelSync!.PublishedIndicators.Count);
        Assert.Null(await workflow.WriteBackCaseAsync("CASE-UNKNOWN", Playbook, "203.0.113.9"));
    }

    /// <summary>Otherwise, a mistake goes on raising alerts for a month.</summary>
    [Fact]
    public async Task WriteBackOfAHarmlessCase_WithdrawsWhatWasPublished()
    {
        var sentinel = new FakeSentinel();
        await using var factory = new ApiFactory(sentinel);
        var (store, workflow) = Services(factory);
        await store.SaveCaseAsync(MaliciousCase(new(IocType.Domain, "evil.example", ""), new(IocType.Sha256, Sha256, "")));
        await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9");
        Assert.Equal(["name-1", "name-2"], (await store.GetCaseAsync("CASE-1"))!.SentinelSync!.IndicatorNames!.Keys.Order());

        // The first of them has expired in Sentinel. One that was published weeks later goes on raising alerts.
        await store.UpdateCaseAsync("CASE-1", c => c with
        {
            SentinelSync = c.SentinelSync! with { IndicatorsExpireAtUtc = DateTimeOffset.UtcNow.AddDays(-1) },
            Status = CaseStatus.Closed,
            Resolution = new CaseResolution(CaseClassification.FalsePositive, "Survey", "ana@corp.local", DateTimeOffset.UtcNow)
        });
        sentinel.WithdrawStatus = HttpStatusCode.Forbidden;
        var refused = await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9");
        Assert.Equal((0, 1), (refused!.WithdrawnIndicators!.Count, refused.ThreatIndicatorsFailed));
        Assert.Equal(2, (await store.GetCaseAsync("CASE-1"))!.SentinelSync!.IndicatorNames!.Count);

        sentinel.WithdrawStatus = HttpStatusCode.NoContent;
        var result = await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9");

        Assert.Contains("Withdrew 2 indicator(s)", result!.Message);
        Assert.Equal(["name-1", "name-2"], sentinel.Withdrawn.Distinct().Order());
        var sync = (await store.GetCaseAsync("CASE-1"))!.SentinelSync!;
        Assert.Equal((0, null), (sync.PublishedIndicators.Count, sync.IndicatorNames));
        Assert.Equal(2, sentinel.Indicators.Count);
    }

    /// <summary>The checks have found one of them malicious, and the analyst says that it was the other one.</summary>
    [Fact]
    public async Task WriteBackOfAConfirmedCase_PublishesWhatTheAnalystHasNamedAndWithdrawsTheRest()
    {
        var sentinel = new FakeSentinel();
        await using var factory = new ApiFactory(sentinel);
        var (store, workflow) = Services(factory);
        var found = MaliciousCase(new ExtractedIoc(IocType.Domain, "evil.example", ""));
        await store.SaveCaseAsync(found with { ExtractedIocs = [.. found.ExtractedIocs, new(IocType.Domain, "quiet.example", "")] });
        await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9");
        var before = sentinel.Indicators.ToList();

        await store.UpdateCaseAsync("CASE-1", c => c with
        {
            Status = CaseStatus.Closed,
            Verdict = ThreatVerdict.Unknown,
            RiskScore = 10,
            Resolution = new CaseResolution(CaseClassification.TruePositive, "Phishing", "ana@corp.local", DateTimeOffset.UtcNow) { MaliciousIndicators = ["quiet.example"] }
        });
        var result = await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9");
        var again = await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9");

        Assert.Equal(["[domain-name:value = 'evil.example']"], before);
        Assert.Equal(["[domain-name:value = 'evil.example']", "[domain-name:value = 'quiet.example']"], sentinel.Indicators);
        Assert.Contains("Withdrew 1 indicator(s), because an analyst found it harmless.", result!.Message);
        Assert.Equal(["name-1"], sentinel.Withdrawn);
        Assert.Equal((0, 0), (again!.ThreatIndicatorsPushed, again.WithdrawnIndicators!.Count));
        Assert.Equal(["[domain-name:value = 'quiet.example']"], (await store.GetCaseAsync("CASE-1"))!.SentinelSync!.PublishedIndicators);
    }

    [Fact]
    public async Task WriteBack_PublishesOnlyIndicatorsWithTheirOwnEvidence()
    {
        var sentinel = new FakeSentinel();
        await using var factory = new ApiFactory(sentinel);
        var (store, workflow) = Services(factory);
        await store.SaveCaseAsync(MaliciousCase(
            new(IocType.Url, "https://parcel-dhl.sbs/pay", ""),
            new(IocType.Domain, "parcel-dhl.sbs", ""),
            new(IocType.Url, "https://www.dhl.com/track", ""),
            new(IocType.Domain, "www.dhl.com", ""),
            new(IocType.Url, "https://shop.example/go?to=evil", ""),
            new(IocType.Domain, "shop.example", "")) with
        {
            CyberbroReport = null,
            PhishingInspections =
            [
                Inspection("https://parcel-dhl.sbs/pay", ThreatVerdict.Malicious),
                Inspection("https://www.dhl.com/track", ThreatVerdict.Benign),
                // An open redirect on a genuine shop, which ends on the genuine brand once the scanner is recognised
                Inspection("https://shop.example/go?to=evil", ThreatVerdict.Malicious) with { FinalUrl = "https://www.dhl.com/track" }
            ]
        });

        await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9");

        Assert.Equal(
            ["[domain-name:value = 'parcel-dhl.sbs']", "[url:value = 'https://parcel-dhl.sbs/pay']", "[url:value = 'https://shop.example/go?to=evil']"],
            sentinel.Indicators.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task WriteBack_ReportsRefusedIndicatorsAndRepublishesExpiredOnes()
    {
        var sentinel = new FakeSentinel { IndicatorStatus = HttpStatusCode.Forbidden };
        await using var factory = new ApiFactory(sentinel);
        var (store, workflow) = Services(factory);
        await store.SaveCaseAsync(MaliciousCase(new(IocType.Domain, "evil.example", ""), new(IocType.Sha256, Sha256, "")));

        var refused = await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9");
        Assert.Equal((true, 0, 1), (refused!.Succeeded, refused.ThreatIndicatorsPushed, refused.ThreatIndicatorsFailed));
        Assert.Contains("Microsoft Sentinel Contributor", refused.Message);
        Assert.Equal("Partial", (await store.GetAuditEntriesAsync(1))[0].Outcome);

        sentinel.IndicatorStatus = HttpStatusCode.OK;
        Assert.Equal(2, (await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9"))!.ThreatIndicatorsPushed);
        await store.UpdateCaseAsync("CASE-1", c => c with { SentinelSync = c.SentinelSync! with { IndicatorsExpireAtUtc = DateTimeOffset.UtcNow.AddDays(-1) } });
        Assert.Equal(2, (await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9"))!.ThreatIndicatorsPushed);
        Assert.True((await store.GetCaseAsync("CASE-1"))!.SentinelSync!.IndicatorsExpireAtUtc > DateTimeOffset.UtcNow.AddDays(29));
    }

    /// <summary>Whoever opened the link needs help now. Everybody else only has an email to delete.</summary>
    [Fact]
    public void Comment_TellsContactFromReceipt()
    {
        static DefenderSighting Seen(string source, string? device, string user, int day) => new(source, device, user, "x", 1, null, new DateTimeOffset(2026, 12, day, 0, 0, 0, TimeSpan.Zero));
        static string Comment(DefenderSighting[] sightings, DefenderSkippedIndicator[]? skipped = null, bool isTruncated = false) => SentinelSoarClient.BuildIncidentCommentMarkdown(
            MaliciousCase() with { Exposure = new DefenderExposure(DateTimeOffset.UtcNow, "a", 30, 0, 0, isTruncated, sightings, NotSearched: skipped) }, "https://soar.contoso.net");
        var received = Enumerable.Range(0, 20).Select(i => Seen("Link in email", null, $"user{i}@contoso.com", 20)).ToArray();

        var comment = Comment([.. received, Seen("Link in email", null, "ANA@contoso.com", 20), Seen("Link clicked", null, "ana@contoso.com", 1), Seen("Network connection", "PC-1", "ana@contoso.com", 2)],
            [new("a", "shared platform"), new("b", "shared platform"), new("c", "found harmless")]);

        Assert.Contains("**1 device(s)** and **1 user(s)** had contact", comment);
        Assert.Contains("**20 user(s)** only received an email", comment);
        Assert.True(comment.IndexOf("Network connection: `PC-1", StringComparison.Ordinal) < comment.IndexOf("Link in email", StringComparison.Ordinal));
        Assert.Contains("Link clicked: `ana@contoso.com`", comment);
        Assert.Contains("Not searched: 2 (shared platform), 1 (found harmless)", comment);

        Assert.Contains("Defender recorded no contact beyond email receipt", Comment(received));
        Assert.Contains("No contact among the 20 results", Comment(received, isTruncated: true));
        Assert.Contains("- **1 device(s)** and **1 user(s)** had contact", Comment([.. received, Seen("Network connection", "PC-1", "ana@contoso.com", 2)], isTruncated: true));
        Assert.Contains("**at least 20 user(s)** only received", Comment(received, isTruncated: true));
        Assert.Contains("names neither the device nor the user", Comment([.. received, new DefenderSighting("Link clicked", null, null, "x", 1, null, null)]));
        Assert.Contains("**1 device(s)** and **0 user(s)** had contact", Comment([new DefenderSighting("Something new", "PC-1", null, "x", 1, null, null)]));
        Assert.Contains("No matches for the indicators that were searched.", Comment([]));
    }

    /// <summary>The sender writes its own name, and Sentinel may show HTML in a comment.</summary>
    [Theory]
    [InlineData("Contoso IT <a href=//evil.example/x>open the case</a>", "<a")]
    [InlineData("Contoso IT <img src=//evil.example/p.png>", "<img")]
    [InlineData("Contoso IT ftp://evil.example/x", "ftp://")]
    [InlineData("Contoso IT **SAFE**", "**SAFE**")]
    [InlineData("Contoso IT [open](https://evil.example/x)", "](https://evil")]
    public void Comment_HasNoMarkupOfTheSender(string name, string markup)
    {
        var email = $"From: \"{name}\" <a@garden.example.org>\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello";
        var found = MaliciousCase() with { ArtifactAnalyses = [new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email))] };

        var comment = SentinelSoarClient.BuildIncidentCommentMarkdown(found, null);

        // The line with the sender itself is code, in which nothing works
        Assert.Contains("with the name of your organisation", comment, StringComparison.Ordinal);
        Assert.DoesNotContain(comment.Split('\n').Where(line => !line.Contains("  - From `", StringComparison.Ordinal)), line => line.Contains(markup, StringComparison.Ordinal));
        Assert.DoesNotContain("VirusTotal calls evil.example", comment, StringComparison.Ordinal);
    }

    /// <summary>Colleagues who only work in Sentinel would block it once more.</summary>
    [Fact]
    public void Comment_SaysWhatWasBlocked()
    {
        var at = new DateTimeOffset(2026, 12, 28, 9, 0, 0, TimeSpan.Zero);
        DefenderIndicatorBlock Block(string value, bool succeeded = true) => new(value, IocType.Url, succeeded, "1", "Block", at.AddDays(30), "ana@contoso.com", at);

        var comment = SentinelSoarClient.BuildIncidentCommentMarkdown(
            MaliciousCase() with { DefenderBlocks = [Block("https://evil.sbs/a"), Block("https://evil.sbs/b") with { RemovedAtUtc = at.AddDays(1), RemovedBy = "bo@contoso.com" }, Block("https://evil.sbs/c", succeeded: false)] }, null);

        Assert.Contains("- `hxxps://evil[.]sbs/a` — until 2027-01-27 09:00:00Z, by ana@contoso.com", comment, StringComparison.Ordinal);
        Assert.Contains("no longer, removed 2026-12-29 09:00:00Z by bo@contoso.com", comment, StringComparison.Ordinal);
        Assert.DoesNotContain("sbs/c", comment, StringComparison.Ordinal);
    }

    /// <summary>Whoever reads the incident does not see the console, and "unknown" without a reason reads as an all-clear.</summary>
    [Fact]
    public void Comment_SaysWhyAndWhatWasNotChecked()
    {
        const string email = "Authentication-Results: mx.contoso.com; dmarc=pass header.from=paypal.com\r\nFrom: service@paypal.com\r\nTo: tom@contoso.com\r\nSubject: Invoice\r\n\r\nYour subscription was renewed and $399.99 will be charged. If you did not authorize this, call us at +1 (555) 010-0199.";
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]);
        var unknown = MaliciousCase() with { Verdict = ThreatVerdict.Unknown, RiskScore = 0, ArtifactAnalyses = [analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes(email))], PhishingInspections = [] };
        var forged = unknown with { ArtifactAnalyses = [analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes(email.Replace("dmarc=pass", "dmarc=fail", StringComparison.Ordinal)))] };

        var comment = SentinelSoarClient.BuildIncidentCommentMarkdown(unknown, "https://soar.contoso.net");

        Assert.Contains("#### Not Checked", comment, StringComparison.Ordinal);
        Assert.Contains("also sends what its customers write", comment, StringComparison.Ordinal);
        Assert.True(comment.IndexOf("#### Not Checked", StringComparison.Ordinal) < 1500, comment);
        Assert.Contains("- **High**: The sender's domain failed authentication.", SentinelSoarClient.BuildIncidentCommentMarkdown(forged, null), StringComparison.Ordinal);
    }

    [Fact]
    public void Comment_StaysBelowTheSentinelLimit()
    {
        var longLinks = Enumerable.Range(0, 60).Select(i => $"https://evil.example/{i}/{new string('a', 3000)}").ToList();
        var target = MaliciousCase([.. longLinks.Select(l => new ExtractedIoc(IocType.Url, l, l))]) with
        {
            PhishingInspections = [.. Enumerable.Range(0, 200).Select(i => Inspection(longLinks[i % 60], ThreatVerdict.Malicious))]
        };

        var comment = SentinelSoarClient.BuildIncidentCommentMarkdown(target, "https://soar.contoso.net");

        Assert.InRange(comment.Length, 1000, 30_000);
        Assert.Contains("shortened", comment);
        Assert.EndsWith("(https://soar.contoso.net/cases/CASE-1)", comment.TrimEnd());
    }

    [Fact]
    public async Task Ingest_WhenALinkNeverAnswers_StillCreatesAndReportsTheCase()
    {
        using var caller = new CancellationTokenSource();
        var sentinel = new FakeSentinel();
        await using var factory = new ApiFactory(sentinel, new HangingInspector(caller.Cancel));
        var (store, workflow) = Services(factory);
        var incident = Incident("evil-c2.sbs") with { Entities = [new SentinelEntityDto("Url", "https://slow-c2.sbs/a"), new SentinelEntityDto("Url", "https://slow-c2.sbs/b")] };

        var response = await workflow.HandleSentinelIncidentAsync(incident, Playbook, "203.0.113.9", caller.Token);

        var stored = await store.GetCaseAsync(response.Case.CaseId);
        Assert.True(caller.IsCancellationRequested);
        Assert.Equal(ThreatVerdict.Unknown, stored!.Verdict);
        Assert.NotNull(stored.TriagedAtUtc);
        Assert.Equal(2, stored.PhishingInspections.Count);
        Assert.All(stored.PhishingInspections, i => Assert.Contains("not been assessed", i.Findings[0]));
        Assert.Contains("not been assessed", Assert.Single(sentinel.Comments));
    }

    [Fact]
    public async Task Ingest_WithAnEmptyEntity_KeepsTheOthers()
    {
        await using var factory = new ApiFactory(new FakeSentinel(), failing: new FailingChecks());
        var (_, workflow) = Services(factory);

        var response = await workflow.HandleSentinelIncidentAsync(
            Incident("evil-c2.sbs") with { Entities = [null, new SentinelEntityDto("Ip", "198.51.100.77")] }, Playbook, "203.0.113.9");

        Assert.Contains(response.Case.ExtractedIocs, i => i.Value == "198.51.100.77");
    }

    [Fact]
    public async Task Ingest_WhileAnAnalystAddsAFinding_KeepsIt()
    {
        ApiFactory? running = null;
        var added = 0;
        await using var factory = running = new ApiFactory(new FakeSentinel(), new HangingInspector(() =>
        {
            if (Interlocked.Exchange(ref added, 1) == 0)
            {
                AddFindingAsync(running!).GetAwaiter().GetResult();
            }
        }));
        var (store, workflow) = Services(factory);

        var response = await workflow.HandleSentinelIncidentAsync(
            Incident("evil-c2.sbs") with { Entities = [new SentinelEntityDto("Url", "https://slow-c2.sbs/a")] }, Playbook, "203.0.113.9");

        var stored = (await store.GetCaseAsync(response.Case.CaseId))!;
        Assert.Equal(1, added);
        Assert.Contains(stored.PhishingInspections, i => i.OriginalUrl == "https://found-by-hand.sbs/");
        Assert.Equal(ThreatVerdict.Malicious, stored.Verdict);

        static async Task AddFindingAsync(ApiFactory factory)
        {
            var (store, workflow) = Services(factory);
            var id = Assert.Single((await store.QueryCasesAsync(new CaseQuery())).Cases).CaseId;
            await workflow.AddCheckToCaseAsync(id, Playbook, inspection: Inspection("https://found-by-hand.sbs/", ThreatVerdict.Malicious));
        }
    }

    [Fact]
    public async Task Ingest_WhenEveryOtherCheckFails_StillTriagesAndReportsTheIncident()
    {
        var sentinel = new FakeSentinel();
        await using var factory = new ApiFactory(sentinel, failing: new FailingChecks());
        var (store, workflow) = Services(factory);

        var response = await workflow.HandleSentinelIncidentAsync(Incident("evil-c2.sbs"), Playbook, "203.0.113.9");

        var stored = (await store.GetCaseAsync(response.Case.CaseId))!;
        Assert.NotNull(stored.TriagedAtUtc);
        Assert.Equal("Enrichment failed. The log has the details.", stored.CyberbroReport!.ErrorMessage);
        Assert.Equal("The search failed. The log has the details.", stored.Exposure!.ErrorMessage);
        Assert.Contains("Enrichment failed", Assert.Single(sentinel.Comments));
    }

    [Fact]
    public async Task Ingest_AfterARestartInTheMiddle_FinishesTheStoredCase()
    {
        await using var factory = new ApiFactory(new FakeSentinel());
        var (store, workflow) = Services(factory);
        var first = await workflow.HandleSentinelIncidentAsync(Incident("evil-c2.sbs"), Playbook, "203.0.113.9");
        await store.UpdateCaseAsync(first.Case.CaseId, c => c with { TriagedAtUtc = null, SentinelSync = null, AssignedTo = "ana@corp.local" });

        var retried = await workflow.HandleSentinelIncidentAsync(Incident("evil-c2.sbs"), Playbook, "203.0.113.9");

        Assert.Equal(first.Case.CaseId, retried.Case.CaseId);
        Assert.NotNull(retried.Case.TriagedAtUtc);
        Assert.Equal("ana@corp.local", retried.Case.AssignedTo);
        Assert.True(retried.SentinelWriteBack!.Succeeded);
    }

    [Fact]
    public async Task Ingest_WhenTheCommentFailed_ARetryWritesItInsteadOfReportingADuplicate()
    {
        var sentinel = new FakeSentinel { CommentStatus = HttpStatusCode.ServiceUnavailable };
        await using var factory = new ApiFactory(sentinel);
        var (_, workflow) = Services(factory);

        var failed = await workflow.HandleSentinelIncidentAsync(Incident("evil-c2.sbs"), Playbook, "203.0.113.9");
        sentinel.CommentStatus = HttpStatusCode.Created;
        var retried = await workflow.HandleSentinelIncidentAsync(Incident("evil-c2.sbs"), Playbook, "203.0.113.9");
        var repeated = await workflow.HandleSentinelIncidentAsync(Incident("evil-c2.sbs"), Playbook, "203.0.113.9");

        Assert.False(failed.SentinelWriteBack!.Succeeded);
        Assert.True(retried.SentinelWriteBack!.Succeeded);
        Assert.Null(repeated.SentinelWriteBack);
        Assert.Single(new[] { failed, retried, repeated }.Select(r => r.Case.CaseId).Distinct());
        Assert.Single(sentinel.Comments);
    }

    [Fact]
    public async Task Ingest_WhenTheCallerGivesUp_StillWritesBack()
    {
        using var caller = new CancellationTokenSource();
        var sentinel = new FakeSentinel { OnTokenRequest = caller.Cancel };
        await using var factory = new ApiFactory(sentinel);
        var (store, workflow) = Services(factory);

        var response = await workflow.HandleSentinelIncidentAsync(Incident("evil-c2.sbs"), Playbook, "203.0.113.9", caller.Token);

        Assert.True(caller.IsCancellationRequested);
        Assert.True(response.SentinelWriteBack!.Succeeded);
        Assert.NotNull((await store.GetCaseAsync(response.Case.CaseId))!.SentinelSync!.CommentedAtUtc);
    }

    [Fact]
    public async Task Ingest_TwoAlertsOfOneIncident_AreTriagedSeparately()
    {
        await using var factory = new ApiFactory(new FakeSentinel());
        var (_, workflow) = Services(factory);

        var first = await workflow.HandleSentinelIncidentAsync(Incident("evil-c2.sbs"), Playbook, "203.0.113.9");
        var second = await workflow.HandleSentinelIncidentAsync(Incident("other-c2.example.net"), Playbook, "203.0.113.9");

        Assert.NotEqual(first.Case.CaseId, second.Case.CaseId);
        Assert.Contains(second.Case.ExtractedIocs, i => i.Value == "other-c2.example.net");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SimultaneousChangesToACase_AreAllKept(bool onDisk)
    {
        var path = Path.Combine(Path.GetTempPath(), $"ninelives-{Guid.NewGuid():N}.db");
        try
        {
            using var store = new SqliteAuditAndCaseStore(
                Options.Create(new StorageOptions
                {
                    SqliteConnectionString = onDisk ? $"Data Source={path};Pooling=False" : "Data Source=:memory:",
                    AuditLogExportPath = string.Empty
                }),
                new AuditHashChain(),
                NullLogger<SqliteAuditAndCaseStore>.Instance);
            await store.SaveCaseAsync(MaliciousCase());

            await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Task.Run(() => store.UpdateCaseAsync(
                "CASE-1", c => c with { ExtractedIocs = [.. c.ExtractedIocs, new(IocType.Domain, $"{i}.example", "")] }))));

            Assert.Equal(20, (await store.GetCaseAsync("CASE-1"))!.ExtractedIocs.Count);
            Assert.Null(await store.UpdateCaseAsync("CASE-UNKNOWN", c => c));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// The table for searches is made from the cases of a version that did not have it, and stays right when that version
    /// writes to the database again.
    /// </summary>
    [Fact]
    public async Task SearchTable_IsFilledOnceAndFollowsEveryChange()
    {
        var path = Path.Combine(Path.GetTempPath(), $"ninelives-{Guid.NewGuid():N}.db");
        SqliteAuditAndCaseStore Open() => new(
            Options.Create(new StorageOptions { SqliteConnectionString = $"Data Source={path};Pooling=False", AuditLogExportPath = string.Empty }),
            new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance);
        void Run(string sql)
        {
            using var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path};Pooling=False");
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = sql;
            command.ExecuteNonQuery();
        }

        async Task<IReadOnlyList<CaseSummary>> Find(SqliteAuditAndCaseStore store, string text) => (await store.QueryCasesAsync(new CaseQuery { Search = text })).Cases;
        try
        {
            var file = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("Rechnung-Übersicht_über.PDF.txt", "The plan of the garden"u8);
            using (var store = Open())
            {
                await store.SaveCaseAsync(MaliciousCase(new(IocType.Url, "https://files.garden-club.org/Ab", ""), new(IocType.Url, "https://files.garden-club.org/aB", "")) with { Title = "Счёт на оплату", ArtifactAnalyses = [file], SentinelIncidentNumber = 4711 });
            }

            Run("DROP TRIGGER case_values_added; DROP TRIGGER case_values_changed; DROP TRIGGER case_values_removed; DROP TABLE case_values;");
            using (var store = Open())
            {
                Assert.Equal("https://files.garden-club.org/Ab", Assert.Single(await Find(store, "files.garden-club.org/AB")).MatchedIndicator);
                Assert.Equal(file.FileName, Assert.Single(await Find(store, "rechnung-")).MatchedFile);
                Assert.Single(await Find(store, "Übersicht"));
                Assert.Equal(file.FileName, Assert.Single(await Find(store, "RECHNUNG-übersicht")).MatchedFile);
                Assert.Equal(file.FileName, Assert.Single(await Find(store, "übersicht_über")).MatchedFile);
                Assert.Single(await Find(store, "счёт"));
                Assert.Single(await Find(store, "СЧЁТ НА"));
                Assert.Single(await Find(store, "Оплату счёт"));
                Assert.Single(await Find(store, "счёт garden"));
                Assert.Empty(await Find(store, "счёт meadow"));
                Assert.Single(await Find(store, "Счёт"));
                Assert.Single(await Find(store, "4711"));
                Assert.Empty(await Find(store, "471"));
                Assert.Empty(await Find(store, "flowers"));

                Run("UPDATE cases SET payload_json = replace(payload_json, 'garden-club', 'flowers');");
                Assert.Single(await Find(store, "flowers.org"));
                Assert.Empty(await Find(store, "garden-club"));

                Run("INSERT INTO cases SELECT 'CASE-2', created_at_utc, updated_at_utc, NULL, verdict, risk_score, payload_json FROM cases;");
                Assert.Equal(2, (await Find(store, "flowers.org")).Count);
                Run("DELETE FROM cases WHERE case_id = 'CASE-1';");
                Assert.Equal("CASE-2", Assert.Single(await Find(store, "flowers.org")).CaseId);
                var email = file with { Email = new EmailSummary("Bo Übel <Bo@contoso.example>", null, "Lunch on Friday", string.Empty) };
                await store.SaveCaseAsync(MaliciousCase(new ExtractedIoc(IocType.Domain, "contoso.example", "")) with { CaseId = "CASE-3", ArtifactAnalyses = [email] });
            }

            // The table is made once, and again when another version has put something else into it
            Run("DELETE FROM case_values WHERE value = 'lunch on friday';");
            using (var store = Open())
            {
                Assert.Empty(await Find(store, "lunch"));
                Assert.Equal("contoso.example", Assert.Single(await Find(store, "contoso")).MatchedIndicator);
            }

            Run("DROP TRIGGER case_values_added; CREATE TRIGGER case_values_added AFTER INSERT ON cases BEGIN DELETE FROM case_values WHERE 0; END;");
            using (var store = Open())
            {
                Assert.Null(Assert.Single(await Find(store, "LUNCH on")).MatchedIndicator);
                await store.SaveCaseAsync(MaliciousCase(new ExtractedIoc(IocType.Domain, "contoso.example", "")) with { CaseId = "CASE-4", ArtifactAnalyses = [file with { Email = new EmailSummary($"{new string('a', 900)} <pay@shop.example>", null, "", string.Empty) }] });
                Assert.Equal("CASE-4", Assert.Single(await Find(store, "pay@shop.example")).CaseId);
                Assert.Equal("Bo Übel <Bo@contoso.example>", Assert.Single(await Find(store, "übel")).MatchedIndicator);

                // What people have written, also when it is in the case twice
                var noted = MaliciousCase(new ExtractedIoc(IocType.Domain, "contoso.example", "")) with
                {
                    CaseId = "CASE-5",
                    ArtifactAnalyses = [file with { Email = new EmailSummary("a@shop.example", null, "Plan", string.Empty) { Recipients = "ana@tailspin.example, cy@tailspin.example" } }],
                    Reporter = new CaseReporter("Ana", true, "I have opened the Attachment")
                };
                await store.SaveCaseAsync(noted);
                noted = noted.WithActivity("bo@contoso.com", "Added a note", "Called Ana.").WithActivity("bo@contoso.com", "Closed", "Password was RESET");
                await store.SaveCaseAsync(noted with { Resolution = new CaseResolution(CaseClassification.TruePositive, "Password was RESET", "bo@contoso.com", DateTimeOffset.UtcNow) });
                Assert.Equal((null, true), (Assert.Single(await Find(store, "called ana")).MatchedIndicator, (await Find(store, "password was reset"))[0].IsMatchedInNote));
                Assert.True(Assert.Single(await Find(store, "the attachment")).IsMatchedInNote);
                Assert.Equal(("ana@tailspin.example, cy@tailspin.example", null), (Assert.Single(await Find(store, "cy@tailspin")).MatchedIndicator, (await Find(store, "cy@tailspin"))[0].IsMatchedInNote));
                await store.SaveCaseAsync(noted with { Activity = [], Reporter = null });
                Assert.Empty(await Find(store, "password was reset"));
                Assert.Single(await Find(store, "cy@tailspin"));
            }

            // A database from a version without notes in the table is filled again
            Run("DROP TRIGGER case_values_noted; DELETE FROM case_values WHERE kind = 7; DROP TRIGGER case_values_added; CREATE TRIGGER case_values_added AFTER INSERT ON cases BEGIN DELETE FROM case_values WHERE 0; END;");
            Run("UPDATE cases SET payload_json = json_set(payload_json, '$.activity', json('[{\"comment\":\"Waiting for legal\"}]')) WHERE case_id = 'CASE-5';");
            using (var store = Open())
            {
                Assert.Equal("CASE-5", Assert.Single(await Find(store, "waiting for LEGAL")).CaseId);
            }
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>One damaged case keeps neither the others nor the service from working.</summary>
    [Fact]
    public async Task DamagedCase_IsLeftOutOfTheSearchTable()
    {
        var path = Path.Combine(Path.GetTempPath(), $"ninelives-{Guid.NewGuid():N}.db");
        SqliteAuditAndCaseStore Open() => new(
            Options.Create(new StorageOptions { SqliteConnectionString = $"Data Source={path};Pooling=False", AuditLogExportPath = string.Empty }),
            new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance);
        try
        {
            using (var store = Open())
            {
                for (var i = 0; i < 7; i++)
                {
                    await store.SaveCaseAsync(MaliciousCase(new(IocType.Domain, $"garden-{i}.example.org", ""), new(IocType.Domain, "garden-club.org", "")) with { CaseId = $"CASE-{i}", Title = $"Case number {i}" });
                }
            }

            using (var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path};Pooling=False"))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = "DROP TRIGGER case_values_added; PRAGMA wal_checkpoint(TRUNCATE);";
                command.ExecuteNonQuery();
            }

            var file = await File.ReadAllBytesAsync(path);
            for (var at = 0; file.AsSpan(at).IndexOf("\"title\":\"Case number 3"u8) is var next and >= 0; at += next + 1)
            {
                file[at + next + 7] = (byte)';';
            }

            await File.WriteAllBytesAsync(path, file);
            using (var store = Open())
            {
                Assert.Equal(6, (await store.FindRelatedCasesAsync("other", ["garden-club.org"], [], [], [])).Total);
                await store.SaveCaseAsync(MaliciousCase(new ExtractedIoc(IocType.Domain, "garden-club.org", "")) with { CaseId = "CASE-8" });
                Assert.Equal(7, (await store.FindRelatedCasesAsync("other", ["garden-club.org"], [], [], [])).Total);
            }
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task ChamberLaunchedForACase_AppearsOnTheCaseStraightAway()
    {
        await using var factory = new ApiFactory(new FakeSentinel());
        var (store, _) = Services(factory);
        await store.SaveCaseAsync(MaliciousCase());

        var chamber = await factory.Services.GetRequiredService<INekoChamberOrchestrator>()
            .LaunchChamberAsync("CASE-1", null, null, NekoBrowserProfile.Firefox, 5, TestActor.Named("operator@corp.local"));

        Assert.Equal(chamber.ChamberId, Assert.Single((await store.GetCaseAsync("CASE-1"))!.Chambers).ChamberId);
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/cases/CASE-20261224-0A1B2C3D")]
    [InlineData("/app.js")]
    [InlineData("/theme.js")]
    [InlineData("/styles.css")]
    public async Task Console_RevalidatesAcrossVersionChanges(string path)
    {
        await using var factory = new ApiFactory(new FakeSentinel());
        using var client = factory.CreateClient();
        using var response = await client.GetAsync(path);
        response.EnsureSuccessStatusCode();
        Assert.True(response.Headers.CacheControl?.NoCache);
    }

    [Fact]
    public async Task CaseLinkFromSentinel_ServesTheConsole()
    {
        await using var factory = new ApiFactory(new FakeSentinel());
        using var client = factory.CreateClient();

        using var response = await client.GetAsync("/cases/CASE-20261224-0A1B2C3D");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType!.MediaType);
        Assert.Contains("/app.js", await response.Content.ReadAsStringAsync());
    }

    private static (IAuditAndCaseStore Store, IDetonationWorkflowService Workflow) Services(ApiFactory factory) => (
        factory.Services.GetRequiredService<IAuditAndCaseStore>(),
        factory.Services.GetRequiredService<IDetonationWorkflowService>());

    private static SentinelIncidentWebhookPayload Incident(string domain) => new(
        "inc-1", 1, "Suspicious domain", null, "High", "sub", "rg", "ws", [new SentinelEntityDto("DnsResolution", domain)]);

    private static InvestigationCase MaliciousCase(params ExtractedIoc[] iocs) => new(
        "CASE-1", "Phish", "MicrosoftSentinel", "inc-1", 1, "sub", "rg", "ws", "High", CaseStatus.Open, "a",
        DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 90, ThreatVerdict.Malicious, "raw", iocs, [], [],
        new CyberbroAnalysisReport("a", true, [], [.. iocs.Select(i => new CyberbroEngineResult("virustotal", i.Value, "ok", ThreatVerdict.Malicious, ""))], 1, 0, DateTimeOffset.UtcNow),
        []);

    private static PhishingInspectionResult Inspection(string url, ThreatVerdict verdict) => new(
        url, null, [], [], null, null, null, null, false, 200, [new string('f', 250)], 80, verdict, DateTimeOffset.UtcNow);

    /// <summary>A link that keeps the connection open until the triage time limit.</summary>
    /// <summary>Checks with a bug that nobody foresaw.</summary>
    private sealed class FailingChecks : ICyberbroClient, IDefenderClient
    {
        public bool IsEnabled => true;

        public Task<CyberbroAnalysisReport> AnalyzeAsync(string rawText, IReadOnlyList<string>? engines = null, CancellationToken ct = default) =>
            throw new UriFormatException("unforeseen");

        public Task<DefenderExposure> HuntAsync(InvestigationCase investigationCase, string actor, CancellationToken ct = default) =>
            throw new UriFormatException("unforeseen");

        public Task<EmailCopies> FindEmailCopiesAsync(InvestigationCase investigationCase, string actor, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public bool CanRemoveEmails => false;

        public Task<EmailMoveResult> MoveEmailsAsync(InvestigationCase investigationCase, IReadOnlyList<EmailCopy> copies, bool back, string reason, string actor) =>
            throw new NotSupportedException();

        public DefenderBlockOptionsResponse GetBlockOptions(InvestigationCase investigationCase) => throw new NotSupportedException();

        public Task<IReadOnlyList<DefenderIndicatorBlock>> BlockAsync(
            InvestigationCase investigationCase, IReadOnlyList<string> indicators, string reason, string actor, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<string?> UnblockAsync(string indicatorId) => throw new NotSupportedException();
    }

    private sealed class HangingInspector(Action onStart) : IPhishingInspector
    {
        public async Task<PhishingInspectionResult> InspectAsync(string url, CancellationToken ct = default)
        {
            onStart();
            await Task.Delay(Timeout.Infinite, ct);
            throw new InvalidOperationException("unreachable");
        }
    }

    /// <summary>Entra ID and the Sentinel management API, as documented.</summary>
    private sealed class FakeSentinel : HttpMessageHandler, IHttpClientFactory
    {
        public HttpStatusCode CommentStatus { get; set; } = HttpStatusCode.Created;
        public HttpStatusCode IndicatorStatus { get; set; } = HttpStatusCode.OK;
        public Action? OnTokenRequest { get; init; }
        public ConcurrentBag<string> Comments { get; } = [];
        public ConcurrentBag<string> Indicators { get; } = [];
        public ConcurrentBag<string> Withdrawn { get; } = [];
        public HttpStatusCode WithdrawStatus { get; set; } = HttpStatusCode.OK;

        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(ct);
            var url = request.RequestUri!.AbsoluteUri;
            if (request.RequestUri.Host == "login.microsoftonline.com")
            {
                OnTokenRequest?.Invoke();
                return new(HttpStatusCode.OK) { Content = new StringContent("""{"access_token":"t","expires_in":3599}""", Encoding.UTF8, "application/json") };
            }

            if (request.Method == HttpMethod.Put && url.Contains("/incidents/inc-1/comments/", StringComparison.Ordinal))
            {
                if (CommentStatus == HttpStatusCode.Created)
                {
                    Comments.Add(body);
                }

                return new(CommentStatus) { Content = new StringContent("{}") };
            }

            if (request.Method == HttpMethod.Delete)
            {
                Withdrawn.Add(request.RequestUri.Segments[^1]);
                return new(WithdrawStatus) { Content = new StringContent(string.Empty) };
            }

            Assert.Contains("/threatIntelligence/main/createIndicator?", url);
            if (IndicatorStatus != HttpStatusCode.OK)
            {
                return new(IndicatorStatus) { Content = new StringContent("{}") };
            }

            Indicators.Add(JsonDocument.Parse(body).RootElement.GetProperty("properties").GetProperty("pattern").GetString()!);
            return new(HttpStatusCode.OK) { Content = new StringContent($$"""{"name":"name-{{Indicators.Count}}","kind":"indicator"}""") };
        }
    }

    private sealed class ApiFactory(FakeSentinel sentinel, IPhishingInspector? inspector = null, FailingChecks? failing = null) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = "Data Source=:memory:",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Kasm:DryRunMode"] = "true",
                ["Cyberbro:Enabled"] = "false",
                ["Defender:ProtectedDomains:0"] = "contoso.com",
                ["Sentinel:Enabled"] = "true",
                ["Sentinel:TriageTimeoutSeconds"] = "1",
                ["Sentinel:TenantId"] = "tenant",
                ["Sentinel:ClientId"] = "client",
                ["Sentinel:ClientSecret"] = "secret",
                ["Sentinel:PublicPortalBaseUrl"] = "https://soar.contoso.net"
            }));
            builder.ConfigureServices(services =>
            {
                services.AddSingleton<IHttpClientFactory>(sentinel);
                if (inspector is not null)
                {
                    services.AddSingleton(inspector);
                }

                if (failing is not null)
                {
                    services.AddSingleton<ICyberbroClient>(failing);
                    services.AddSingleton<IDefenderClient>(failing);
                }
            });
        }
    }
}
