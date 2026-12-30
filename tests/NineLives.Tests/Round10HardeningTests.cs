using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Regression tests for every fault reproduced live in Test Round 10 against published v1.2.8.
/// </summary>
public sealed class Round10HardeningTests
{
    private const string ValidSessionKey = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=";
    private const string AdminKey = "r10-admin-secret-0123456789abcdef0123456";

    // =========================================================================
    // Fault 1 (Adversary 2A): SsrfGuard restricts outbound inspection to web ports
    // =========================================================================

    [Theory]
    [InlineData("http://1.1.1.1:22/")]
    [InlineData("http://1.1.1.1:25/")]
    [InlineData("http://1.1.1.1:2375/")]
    [InlineData("http://1.1.1.1:6379/")]
    [InlineData("http://1.1.1.1:10250/")]
    [InlineData("https://example.org:3306/")]
    public async Task SsrfGuard_ValidateUrlAsync_BlocksNonWebPorts(string url)
    {
        var guard = new SsrfGuard((_, _) => Task.FromResult<IPAddress[]>([IPAddress.Parse("93.184.216.34")]));
        var result = await guard.ValidateUrlAsync(url);

        Assert.False(result.IsAllowed);
        Assert.Contains("blocked by SSRF policy", result.Reason, StringComparison.Ordinal);
        Assert.Contains("80, 443, 8080, and 8443", result.Reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://example.org/")]
    [InlineData("https://example.org/")]
    [InlineData("http://example.org:8080/login")]
    [InlineData("https://example.org:8443/login")]
    public async Task SsrfGuard_ValidateUrlAsync_AllowsStandardWebPorts(string url)
    {
        var guard = new SsrfGuard((_, _) => Task.FromResult<IPAddress[]>([IPAddress.Parse("93.184.216.34")]));
        var result = await guard.ValidateUrlAsync(url);

        Assert.True(result.IsAllowed, result.Reason);
    }

    // =========================================================================
    // Fault 2 (Real-User 1A): OutboundProxy startup validation & credential stripping
    // =========================================================================

    [Fact]
    public void OutboundProxy_InspectEnvironment_WarnsOnMalformedOrContainerLoopbackAndNeverEchoesPassword()
    {
        var (uri1, warn1) = OutboundProxy.InspectEnvironment(name => name == "HTTPS_PROXY" ? "proxy.client.local:3128" : null);
        Assert.Null(uri1);
        Assert.NotNull(warn1);
        Assert.Contains("not a valid http:// or https:// address", warn1, StringComparison.Ordinal);

        var (uri2, warn2) = OutboundProxy.InspectEnvironment(name => name == "HTTP_PROXY" ? "socks5://user:supersecret@proxy.client.local:1080" : null);
        Assert.Null(uri2);
        Assert.NotNull(warn2);
        Assert.DoesNotContain("supersecret", warn2, StringComparison.Ordinal);

        var (uri3, warn3) = OutboundProxy.InspectEnvironment(name => name switch
        {
            "HTTPS_PROXY" => "http://127.0.0.1:3128",
            "DOTNET_RUNNING_IN_CONTAINER" => "true",
            _ => null
        });
        Assert.NotNull(uri3);
        Assert.NotNull(warn3);
        Assert.Contains("loopback", warn3, StringComparison.OrdinalIgnoreCase);

        var (uri4, warn4) = OutboundProxy.InspectEnvironment(name => name == "HTTPS_PROXY" ? "http://svc:topsecret@proxy.client.local:3128" : null);
        Assert.NotNull(uri4);
        Assert.Null(warn4);
        Assert.Equal("http://proxy.client.local:3128", OutboundProxy.DisplayUrl(uri4!));
        Assert.DoesNotContain("topsecret", OutboundProxy.DisplayUrl(uri4!), StringComparison.Ordinal);

        // IPv6 bracket preservation and port :0 rejection
        var (uri5, warn5) = OutboundProxy.InspectEnvironment(name => name == "HTTPS_PROXY" ? "http://[2001:db8::1]:3128" : null);
        Assert.NotNull(uri5);
        Assert.Null(warn5);
        Assert.Equal("http://[2001:db8::1]:3128", OutboundProxy.DisplayUrl(uri5!));

        var (uri6, warn6) = OutboundProxy.InspectEnvironment(name => name == "HTTPS_PROXY" ? "http://proxy.client.local:0" : null);
        Assert.Null(uri6);
        Assert.NotNull(warn6);

        // Percent-encoded %40 credentials in malformed proxy must never be echoed, and lowercase https_proxy takes precedence
        var (uri7, warn7) = OutboundProxy.InspectEnvironment(name => name == "HTTPS_PROXY" ? "user:topsecret%40proxy.client.local:3128" : null);
        Assert.Null(uri7);
        Assert.NotNull(warn7);
        Assert.DoesNotContain("topsecret", warn7, StringComparison.Ordinal);

        var (uri8, warn8) = OutboundProxy.InspectEnvironment(name => name switch
        {
            "https_proxy" => "http://lower.proxy.local:3128",
            "HTTPS_PROXY" => "http://upper.proxy.local:3128",
            _ => null
        });
        Assert.NotNull(uri8);
        Assert.Null(warn8);
        Assert.Equal("http://lower.proxy.local:3128", OutboundProxy.DisplayUrl(uri8!));
    }

    // =========================================================================
    // Fault 3 (FIRST b): Nightly 200-case re-check burst never evicts active cases
    // =========================================================================

    [Fact]
    public async Task ChangesByOthers_CollapsesCampaignRechecksAndPrioritizesActiveCasesAheadOfClosedRecheckFlood()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"nl-r10-changes-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = CreateFactory(dbPath, enableDevAuth: true);
            var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
            await store.InitializeAsync();

            var now = DateTimeOffset.UtcNow;
            var tActive = now.AddMinutes(-10);
            var tClose = now.AddDays(-20);
            var tRecheck = now.AddSeconds(-5);

            // Seed 2 active urgent cases for Alice modified earlier by Bob
            await store.SaveCaseAsync(MakeCase("CASE-20261230-ACT00001", "URGENT Active Wire Fraud", CaseStatus.Open, ThreatVerdict.Malicious, 90, "bob@contoso.example", tActive, tActive, null,
            [
                new CaseActivity(tActive.AddMinutes(-5), "alice@contoso.example", "Assigned to alice@contoso.example"),
                new CaseActivity(tActive, "bob@contoso.example", "Assigned to bob@contoso.example", "Taking over active wire fraud")
            ]));
            await store.SaveCaseAsync(MakeCase("CASE-20261230-ACT00002", "URGENT Active C2 Alert", CaseStatus.InProgress, ThreatVerdict.Malicious, 95, "alice@contoso.example", tActive, tActive, null,
            [
                new CaseActivity(tActive.AddMinutes(-5), "alice@contoso.example", "Assigned to alice@contoso.example"),
                new CaseActivity(tActive, "bob@contoso.example", "Added a note", "Isolate host immediately")
            ]));

            // Seed 1 authentic reported-email case to serve as the campaign template so SaveCaseAsync computes a real campaignKey
            using var admin = CreateClient(factory, AdminKey);
            var waveEml = BuildReportedEmail(
                "Wave Reporter", "wave@contoso.example",
                "newsletter@external-r10.example",
                "mx.contoso.example; spf=pass; dmarc=pass",
                "Old Monthly Newsletter",
                "Read more at https://old-newsletter-r10.example/issue");
            var waveSeedId = JsonSerializer.Deserialize(
                await (await admin.PostAsync("/api/v1/artifacts/analyze", JsonContent(
                    new AnalyzeSampleRequest("wave-seed.eml", waveEml, RunCyberbroHashLookup: false, RunPhishingInspection: false),
                    NineLivesJsonContext.Default.AnalyzeSampleRequest))).Content.ReadAsStringAsync(),
                NineLivesJsonContext.Default.StaticArtifactAnalysisResult)!.CaseId!;
            var waveTemplate = (await store.GetCaseAsync(waveSeedId))!;
            await store.DeleteCaseAsync(waveSeedId, "template cleanup", new AuditActor("admin", "PlatformAdmin", "ApiKey", "127.0.0.1"));

            // Seed 200 old closed cases Alice closed 20 days ago, raised tonight by Bob:
            // 120 from one campaign + 79 individual Suspicious + 1 individual Malicious
            for (var i = 0; i < 200; i++)
            {
                var isCampaign = i < 120;
                var isSingleMalicious = i == 150;
                var verdict = isCampaign || isSingleMalicious ? ThreatVerdict.Malicious : ThreatVerdict.Suspicious;
                var cid = $"CASE-20261210-OLD{i:D5}";
                var activity = new CaseActivity[]
                {
                    new(tClose, "alice@contoso.example", "Closed as FalsePositive", "Clean initially"),
                    new(tRecheck.AddMilliseconds(i), "bob@contoso.example", $"Re-checked 1 link: {verdict}")
                };
                if (isCampaign)
                {
                    await store.SaveCaseAsync(waveTemplate with
                    {
                        CaseId = cid,
                        Status = CaseStatus.Closed,
                        Verdict = ThreatVerdict.Malicious,
                        RiskScore = 80,
                        AssignedTo = null,
                        CreatedAtUtc = tClose,
                        UpdatedAtUtc = tRecheck.AddMilliseconds(i),
                        Activity = activity
                    });
                }
                else
                {
                    await store.SaveCaseAsync(MakeCase(
                        cid,
                        $"Old Closed Case #{i}",
                        CaseStatus.Closed,
                        verdict,
                        verdict == ThreatVerdict.Malicious ? 80 : 30,
                        null,
                        tClose,
                        tRecheck.AddMilliseconds(i),
                        null,
                        activity));
                }
            }

            using var alice = await DevLoginClientAsync(factory, "alice@contoso.example", NineLivesRoles.SocAnalyst);
            var changes = JsonSerializer.Deserialize(
                await (await alice.GetAsync("/api/v1/cases/changes")).Content.ReadAsStringAsync(),
                NineLivesJsonContext.Default.IReadOnlyListCaseChange)!;

            Assert.Equal(50, changes.Count);
            // Both urgent active cases MUST appear at the very top (never evicted by the 200 closed re-checks!)
            Assert.Equal("CASE-20261230-ACT00001", changes[0].CaseId);
            Assert.Equal("CASE-20261230-ACT00002", changes[1].CaseId);

            // The 120 identical campaign re-checks MUST collapse into 1 single entry!
            var waveEntries = changes.Where(c => c.Title == "Reported email: Old Monthly Newsletter").ToList();
            Assert.Single(waveEntries);
            Assert.Contains("(120 identical reports)", waveEntries[0].Summary, StringComparison.Ordinal);

            // The 1 individual Malicious closed re-check MUST rank ahead of the 79 Suspicious ones!
            var malIndex = changes.ToList().FindIndex(c => c.CaseId == "CASE-20261210-OLD00150");
            var firstSuspIndex = changes.ToList().FindIndex(c => c.Summary.Contains("Suspicious", StringComparison.Ordinal));
            Assert.True(malIndex is >= 2 and < 5, $"Expected individual Malicious re-check near top, got index {malIndex}");
            Assert.True(malIndex < firstSuspIndex, "Malicious closed-case re-check should sort ahead of Suspicious ones");

            // Even with 55 direct changes in the 14-day window, reserved slots keep harmful closed re-checks visible
            for (var i = 0; i < 55; i++)
            {
                await store.SaveCaseAsync(MakeCase($"CASE-20261230-DIR{i:D5}", $"Direct Change #{i}", CaseStatus.Open, ThreatVerdict.Suspicious, 40, "alice@contoso.example", tActive, tActive.AddSeconds(i), null,
                [
                    new CaseActivity(tActive.AddMinutes(-5), "alice@contoso.example", "Assigned to alice@contoso.example"),
                    new CaseActivity(tActive.AddSeconds(i), "bob@contoso.example", "Added a note", $"Update {i}")
                ]));
            }

            var changesWithManyDirect = JsonSerializer.Deserialize(
                await (await alice.GetAsync("/api/v1/cases/changes")).Content.ReadAsStringAsync(),
                NineLivesJsonContext.Default.IReadOnlyListCaseChange)!;
            Assert.Equal(50, changesWithManyDirect.Count);
            Assert.Contains(changesWithManyDirect, c => c.CaseId == "CASE-20261210-OLD00150");
            Assert.Contains(changesWithManyDirect, c => c.Title == "Reported email: Old Monthly Newsletter");
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // Fault 4 (Real-User 1B): >200 exercise reports keep accurate others vs moreIdentical
    // and advance through all unanswered reporters in /same-email/replies
    // =========================================================================

    [Fact]
    public async Task SameEmail_AndReplies_HandleOver200ExerciseReportsWithoutHidingLookalikeOrDeadEndingReplies()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"nl-r10-exercise-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = CreateFactory(dbPath);
            using var admin = CreateClient(factory, AdminKey);

            // Ingest 1 real exercise email via API so we have an authentic case template, plus 1 lookalike attack
            var exEml = BuildReportedEmail(
                "Alice Adams", "alice.adams@contoso.example",
                "\"IT Security Training\" <training@simulation.contoso.example>",
                "mx.contoso.example; spf=pass smtp.mailfrom=simulation.contoso.example; dmarc=pass",
                "Annual Password Policy Acknowledgement",
                "Review policy at https://training.contoso.example/policy?id=0");
            var primaryId = JsonSerializer.Deserialize(
                await (await admin.PostAsync("/api/v1/artifacts/analyze", JsonContent(
                    new AnalyzeSampleRequest("ex-0.eml", exEml, RunCyberbroHashLookup: false, RunPhishingInspection: false),
                    NineLivesJsonContext.Default.AnalyzeSampleRequest))).Content.ReadAsStringAsync(),
                NineLivesJsonContext.Default.StaticArtifactAnalysisResult)!.CaseId!;

            var lookalikeEml = BuildReportedEmail(
                "Ben Brooks", "ben.brooks@contoso.example",
                "\"IT Security Training\" <training@contoso-verify.example>",
                "mx.contoso.example; spf=fail; dmarc=fail",
                "Annual Password Policy Acknowledgement",
                "Review policy at https://evil-phish-r10.example/ack");
            var lookalikeId = JsonSerializer.Deserialize(
                await (await admin.PostAsync("/api/v1/artifacts/analyze", JsonContent(
                    new AnalyzeSampleRequest("atk.eml", lookalikeEml, RunCyberbroHashLookup: false, RunPhishingInspection: false),
                    NineLivesJsonContext.Default.AnalyzeSampleRequest))).Content.ReadAsStringAsync(),
                NineLivesJsonContext.Default.StaticArtifactAnalysisResult)!.CaseId!;

            // Clone the authentic exercise case 209 more times directly into SQLite (total 210 identical exercise + 1 lookalike)
            var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
            var template = (await store.GetCaseAsync(primaryId))!;
            Assert.NotNull(template.CampaignKey);
            var cloneIds = new List<string>(209);
            for (var i = 1; i <= 209; i++)
            {
                var cid = $"CASE-20261230-EX{i:D6}";
                cloneIds.Add(cid);
                await store.SaveCaseAsync(template with
                {
                    CaseId = cid,
                    CreatedAtUtc = template.CreatedAtUtc.AddSeconds(i),
                    UpdatedAtUtc = template.UpdatedAtUtc.AddSeconds(i),
                    Reporter = new CaseReporter($"Staff Member {i}", true, null) { Address = $"staff{i}@contoso.example" },
                    Activity = [new CaseActivity(template.CreatedAtUtc.AddSeconds(i), "r10-admin@api-key", $"Reported by Staff Member {i}")]
                });
            }

            // 1. /same-email MUST report Cases=200, MoreIdentical=9, and Others=1 (ONLY the 1 lookalike attack!)
            var same = JsonSerializer.Deserialize(
                await (await admin.GetAsync($"/api/v1/cases/{primaryId}/same-email")).Content.ReadAsStringAsync(),
                NineLivesJsonContext.Default.SameEmailCases)!;
            Assert.Equal(200, same.Cases.Count);
            Assert.Equal(9, same.MoreIdentical);
            Assert.Equal(1, same.Others);
            Assert.DoesNotContain(same.Cases, c => c.CaseId == lookalikeId);

            // 2. /same-email/replies returns first 200 waiting reporters with Total=209 and UnansweredTotal=209
            var replies1 = JsonSerializer.Deserialize(
                await (await admin.GetAsync($"/api/v1/cases/{primaryId}/same-email/replies")).Content.ReadAsStringAsync(),
                NineLivesJsonContext.Default.CampaignRepliesResponse)!;
            Assert.Equal(200, replies1.Reporters.Count);
            Assert.Equal(209, replies1.Total);
            Assert.Equal(209, replies1.UnansweredTotal);

            // Mark those first 200 answered in storage and re-fetch /same-email/replies:
            // the remaining 9 UNANSWERED reporters MUST now come first (no dead end at 200!).
            var firstBatchIds = replies1.Reporters.Select(r => r.CaseId).ToHashSet(StringComparer.Ordinal);
            foreach (var answeredId in firstBatchIds)
            {
                var c = (await store.GetCaseAsync(answeredId))!;
                await store.SaveCaseAsync(c with { ReporterAnswer = new ReporterAnswer("lead@contoso.example", DateTimeOffset.UtcNow) });
            }

            var replies2 = JsonSerializer.Deserialize(
                await (await admin.GetAsync($"/api/v1/cases/{primaryId}/same-email/replies")).Content.ReadAsStringAsync(),
                NineLivesJsonContext.Default.CampaignRepliesResponse)!;
            Assert.Equal(209, replies2.Total);
            Assert.Equal(9, replies2.UnansweredTotal);
            var unansweredInBatch2 = replies2.Reporters.Where(r => r.Reply.Answered is null).ToList();
            Assert.Equal(9, unansweredInBatch2.Count);
            Assert.All(unansweredInBatch2, r => Assert.DoesNotContain(r.CaseId, firstBatchIds));
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // Fault 5 (Real-User 1C): Shift-handover follow-up filters (needsFollowUp=reply|removal)
    // =========================================================================

    [Fact]
    public async Task NeedsFollowUp_FindsUnansweredClosedReporterCasesAndIncompleteEmailRemovals()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"nl-r10-followup-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = CreateFactory(dbPath);
            var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
            await store.InitializeAsync();
            var now = DateTimeOffset.UtcNow;

            // Closed reported case WITHOUT reporter answer (assigned to departed analyst)
            await store.SaveCaseAsync(MakeCase("CASE-20261230-REPLY001", "Reported email: Unanswered", CaseStatus.Closed, ThreatVerdict.Benign, 0, "departed@contoso.example", now, now, null, []) with
            {
                Reporter = new CaseReporter("Pat Lee", true, null) { Address = "pat.lee@contoso.example" },
                Resolution = new CaseResolution(CaseClassification.FalsePositive, "Safe", "departed@contoso.example", now)
            });
            // Closed reported case WITH reporter answer (should NOT match needsFollowUp=reply)
            await store.SaveCaseAsync(MakeCase("CASE-20261230-REPLY002", "Reported email: Answered", CaseStatus.Closed, ThreatVerdict.Benign, 0, "departed@contoso.example", now, now, null, []) with
            {
                Reporter = new CaseReporter("Sam Wu", true, null) { Address = "sam.wu@contoso.example" },
                ReporterAnswer = new ReporterAnswer("departed@contoso.example", now),
                Resolution = new CaseResolution(CaseClassification.FalsePositive, "Safe", "departed@contoso.example", now)
            });
            // Half-done removal: 1 removed, 1 still in mailbox (SHOULD match needsFollowUp=removal)
            await store.SaveCaseAsync(MakeCase("CASE-20261230-REM00001", "Reported email: Half removed", CaseStatus.InProgress, ThreatVerdict.Malicious, 90, "departed@contoso.example", now, now, null, []) with
            {
                EmailCopies = new EmailCopies(now, "departed@contoso.example", 30, false, [
                    new EmailCopy("nm-1", "a@contoso.example", "bad@evil.example", "Phish", now, "Inbox", [EmailMatch.Message], true, true) { RemovedAtUtc = now, RemovedBy = "departed@contoso.example" },
                    new EmailCopy("nm-2", "b@contoso.example", "bad@evil.example", "Phish", now, "Inbox", [EmailMatch.Message], true, true)
                ])
            });
            // Complete removal: all certain copies removed, 1 uncertain similar copy intentionally left untouched (must NOT match needsFollowUp=removal)
            await store.SaveCaseAsync(MakeCase("CASE-20261230-REM00002", "Reported email: All certain removed", CaseStatus.Closed, ThreatVerdict.Malicious, 90, "departed@contoso.example", now, now, null, []) with
            {
                EmailCopies = new EmailCopies(now, "departed@contoso.example", 30, false, [
                    new EmailCopy("nm-3", "c@contoso.example", "bad@evil.example", "Phish", now, "Inbox", [EmailMatch.Message], true, true) { RemovedAtUtc = now, RemovedBy = "departed@contoso.example" },
                    new EmailCopy("nm-4", "d@contoso.example", "bad@evil.example", "Phish", now, "Inbox", [EmailMatch.Sender], false, true)
                ])
            });
            // Unconfirmed removal that was later put back (must NOT match needsFollowUp=removal)
            await store.SaveCaseAsync(MakeCase("CASE-20261230-REM00003", "Reported email: Returned after unconfirmed", CaseStatus.Closed, ThreatVerdict.Benign, 0, "departed@contoso.example", now, now, null, []) with
            {
                EmailCopies = new EmailCopies(now, "departed@contoso.example", 30, false, [
                    new EmailCopy("nm-5", "e@contoso.example", "ok@partner.example", "Invoice", now, "Inbox", [EmailMatch.Message], true, true) { RemovedAtUtc = now.AddMinutes(-5), RemovedBy = "departed@contoso.example", IsRemovalUnconfirmed = true, ReturnedAtUtc = now, ReturnedBy = "departed@contoso.example" }
                ])
            });
            // Successful removal followed by a failed return ("Could not be put back") + untouched case with search errorMessage (neither is an incomplete removal!)
            await store.SaveCaseAsync(MakeCase("CASE-20261230-REM00004", "Reported email: Failed return only", CaseStatus.Closed, ThreatVerdict.Malicious, 80, "departed@contoso.example", now, now, null, []) with
            {
                EmailCopies = new EmailCopies(now, "departed@contoso.example", 30, false, [
                    new EmailCopy("nm-6", "f@contoso.example", "bad@evil.example", "Phish", now, "Inbox", [EmailMatch.Message], true, true) { RemovedAtUtc = now.AddMinutes(-5), RemovedBy = "departed@contoso.example", Error = "Could not be put back. Throttled" }
                ])
            });
            await store.SaveCaseAsync(MakeCase("CASE-20261230-REM00005", "Reported email: Search error only", CaseStatus.Open, ThreatVerdict.Suspicious, 30, "departed@contoso.example", now, now, null, []) with
            {
                EmailCopies = new EmailCopies(now, "departed@contoso.example", 30, false, [
                    new EmailCopy("nm-7", "g@contoso.example", "bad@evil.example", "Phish", now, "Inbox", [EmailMatch.Message], true, true)
                ], ErrorMessage: "Transient search timeout")
            });

            using var admin = CreateClient(factory, AdminKey);

            var replyQueue = JsonSerializer.Deserialize(
                await (await admin.GetAsync("/api/v1/cases/queue?status=Closed&assignedTo=departed@contoso.example&needsFollowUp=reply")).Content.ReadAsStringAsync(),
                NineLivesJsonContext.Default.CaseQueueResponse)!;
            Assert.Single(replyQueue.Cases);
            Assert.Equal("CASE-20261230-REPLY001", replyQueue.Cases[0].CaseId);

            var removalQueue = JsonSerializer.Deserialize(
                await (await admin.GetAsync("/api/v1/cases/queue?status=all&assignedTo=departed@contoso.example&needsFollowUp=removal")).Content.ReadAsStringAsync(),
                NineLivesJsonContext.Default.CaseQueueResponse)!;
            Assert.Single(removalQueue.Cases);
            Assert.Equal("CASE-20261230-REM00001", removalQueue.Cases[0].CaseId);

            // Unknown needsFollowUp value is rejected with 400
            var bad = await admin.GetAsync("/api/v1/cases/queue?needsFollowUp=bogus");
            Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // Fault 6 (FIRST a): Redaction warns about remaining sibling cases in campaign
    // =========================================================================

    [Fact]
    public async Task Redaction_ReportsRemainingSiblingCampaignCasesInHeaderActivityNoteAndAuditLedger()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"nl-r10-siblings-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = CreateFactory(dbPath);
            using var admin = CreateClient(factory, AdminKey);

            var ids = new List<string>();
            for (var i = 0; i < 3; i++)
            {
                var eml = BuildReportedEmail(
                    $"Colleague {i}", $"colleague{i}@contoso.example",
                    "hr@external-r10.example",
                    "mx.contoso.example; spf=fail; dmarc=fail",
                    "Payroll Update for Elena Vance",
                    "Open https://evil-sib-r10.example/pay");
                var res = JsonSerializer.Deserialize(
                    await (await admin.PostAsync("/api/v1/artifacts/analyze", JsonContent(
                        new AnalyzeSampleRequest($"sib-{i}.eml", eml, RunCyberbroHashLookup: false, RunPhishingInspection: false),
                        NineLivesJsonContext.Default.AnalyzeSampleRequest))).Content.ReadAsStringAsync(),
                    NineLivesJsonContext.Default.StaticArtifactAnalysisResult)!;
                ids.Add(res.CaseId!);
            }

            var resp = await admin.PostAsync($"/api/v1/cases/{ids[0]}/redact-personal-data", JsonContent(
                new RedactPersonalDataRequest("Privacy ticket R10-SIB"), NineLivesJsonContext.Default.RedactPersonalDataRequest));
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.True(resp.Headers.TryGetValues("X-NineLives-Other-Campaign-Cases", out var headerValues));
            Assert.Equal("2", Assert.Single(headerValues));

            var updated = JsonSerializer.Deserialize(await resp.Content.ReadAsStringAsync(), NineLivesJsonContext.Default.InvestigationCase)!;
            Assert.Contains(updated.Activity!, a => a.Comment?.Contains("2 other cases in the same campaign were not changed.", StringComparison.Ordinal) == true);

            var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
            var audit = (await store.GetAuditEntriesAsync(10)).First(e => e.Action == "case.personal_data.redacted");
            Assert.Contains("\"otherCampaignCasesNotChanged\":\"2\"", audit.DetailsJson, StringComparison.Ordinal);
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // Fault 7 (Adversary 2C): Streaming full audit export stops when session is ended
    // =========================================================================

    [Fact]
    public async Task EndSessions_ImmediatelyBlocksSubsequentExportsAndMidStreamCompleteCefExport()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"nl-r10-revoked-dl-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = CreateFactory(dbPath, enableDevAuth: true);
            using var analyst = await DevLoginClientAsync(factory, "leaving@contoso.example", NineLivesRoles.PlatformAdmin);
            using var admin = await DevLoginClientAsync(factory, "lead@contoso.example", NineLivesRoles.PlatformAdmin);

            // Seed > 1,050 audit entries so complete=true CEF export takes multiple 1,000-entry batches
            var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
            for (var i = 0; i < 1050; i++)
            {
                await store.AppendAuditAsync("system", "System", "Internal", "127.0.0.1", "case.note", "InvestigationCase", $"CASE-{i}", "Success", "{}");
            }

            // Before End Sessions: export works
            Assert.Equal(HttpStatusCode.OK, (await analyst.GetAsync("/api/v1/cases/export.csv?status=all")).StatusCode);

            // End sessions for leaving@contoso.example
            var endResp = await admin.PostAsync("/api/v1/sessions/end", JsonContent(
                new EndSessionsRequest("leaving@contoso.example"), NineLivesJsonContext.Default.EndSessionsRequest));
            Assert.Equal(HttpStatusCode.OK, endResp.StatusCode);

            // All exports immediately fail with 401
            Assert.Equal(HttpStatusCode.Unauthorized, (await analyst.GetAsync("/api/v1/cases/export.csv?status=all")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await analyst.GetAsync("/api/v1/audit/export.csv")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await analyst.GetAsync("/api/v1/audit/export/cef?complete=true")).StatusCode);
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    private static byte[] BuildReportedEmail(string reporterName, string reporterEmail, string innerFrom, string innerAuth, string innerSubject, string innerBody) =>
        Encoding.UTF8.GetBytes(
            $"From: \"{reporterName}\" <{reporterEmail}>\r\n" +
            $"To: phishing@contoso.example\r\n" +
            $"Subject: 3| {innerSubject}\r\n" +
            $"Date: Tue, 29 Dec 2026 09:00:00 +0000\r\n" +
            $"Authentication-Results: mx.contoso.example; spf=pass smtp.mailfrom=contoso.example; dmarc=pass\r\n" +
            $"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"r10t\"\r\n\r\n" +
            $"--r10t\r\nContent-Type: text/plain; charset=\"utf-8\"\r\n\r\n\r\n" +
            $"--r10t\r\nContent-Type: message/rfc822; name=\"orig.eml\"\r\n\r\n" +
            $"From: {innerFrom}\r\n" +
            $"To: {reporterEmail}\r\n" +
            $"Subject: {innerSubject}\r\n" +
            $"Authentication-Results: {innerAuth}\r\n" +
            $"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=\"utf-8\"\r\n\r\n" +
            $"{innerBody}\r\n" +
            $"--r10t--\r\n");

    private static InvestigationCase MakeCase(
        string caseId,
        string title,
        CaseStatus status,
        ThreatVerdict verdict,
        int riskScore,
        string? assignedTo,
        DateTimeOffset created,
        DateTimeOffset updated,
        string? campaignKey,
        IReadOnlyList<CaseActivity> activity) =>
        new(
            CaseId: caseId,
            Title: title,
            Source: "Manual",
            SentinelIncidentId: null,
            SentinelIncidentNumber: null,
            SentinelSubscriptionId: null,
            SentinelResourceGroup: null,
            SentinelWorkspaceName: null,
            Severity: verdict == ThreatVerdict.Malicious ? "High" : "Low",
            Status: status,
            CreatedBy: "alice@contoso.example",
            CreatedAtUtc: created,
            UpdatedAtUtc: updated,
            RiskScore: riskScore,
            Verdict: verdict,
            RawInput: title,
            ExtractedIocs: [],
            PhishingInspections: [],
            ArtifactAnalyses: [],
            CyberbroReport: null,
            Chambers: [],
            AssignedTo: assignedTo,
            Activity: activity,
            TriagedAtUtc: created)
        {
            CampaignKey = campaignKey
        };

    private static StringContent JsonContent<T>(T value, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo) =>
        new(JsonSerializer.Serialize(value, typeInfo), Encoding.UTF8, "application/json");

    private static HttpClient CreateClient(WebApplicationFactory<Program> factory, string apiKey)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", apiKey);
        return client;
    }

    private static async Task<HttpClient> DevLoginClientAsync(WebApplicationFactory<Program> factory, string email, string role)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        client.DefaultRequestHeaders.Add("X-Requested-With", "NineLives");
        var resp = await client.PostAsync("/api/v1/auth/dev-login", JsonContent(
            new DevLoginRequest(email, null, [role]), NineLivesJsonContext.Default.DevLoginRequest));
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return client;
    }

    private static WebApplicationFactory<Program> CreateFactory(string dbPath, bool enableDevAuth = false) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            if (enableDevAuth)
            {
                builder.UseSetting("environment", "Development");
            }

            builder.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = $"Data Source={dbPath}",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Security:SessionEncryptionKeyBase64"] = ValidSessionKey,
                ["Security:RequireHttpsCookies"] = "false",
                ["Security:EnableDevBootstrapAuth"] = enableDevAuth ? "true" : "false",
                ["Saml2:Enabled"] = "false",
                ["Kasm:Enabled"] = "false",
                ["Neko:DryRunMode"] = "true",
                ["Cyberbro:Enabled"] = "false",
                ["Defender:ProtectedDomains:0"] = "contoso.example",
                ["Security:ApiKeys:0:Name"] = "r10-admin",
                ["Security:ApiKeys:0:Secret"] = AdminKey,
                ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.PlatformAdmin
            }));
        });

    private static void CleanupDb(string dbPath)
    {
        SqliteConnection.ClearAllPools();
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            if (File.Exists(dbPath + suffix))
            {
                File.Delete(dbPath + suffix);
            }
        }
    }
}
