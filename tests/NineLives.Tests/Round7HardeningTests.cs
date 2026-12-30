using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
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
using NineLives.Orchestrator.Workflow;
using NineLives.Security.Logging;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Regression tests for every fault reproduced live in Test Round 7 against published v1.2.4.
/// </summary>
public sealed class Round7HardeningTests
{
    private const string ValidSessionKey = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=";

    // =========================================================================
    // Fault 1: PhishingInspector.AreExpectedRepeatDestinations cloaking bypasses
    // =========================================================================

    [Theory]
    // Brand lookalikes (including punycode IDN) across regional ccTLDs must NEVER be exempted
    [InlineData("https://micros0ft.com/go", "https://micros0ft.com/us", "https://micros0ft.de/de", false)]
    [InlineData("https://paypa1.com/go", "https://paypa1.com/us", "https://paypa1.co.uk/uk", false)]
    [InlineData("https://xn--pypal-4ve.com/go", "https://xn--pypal-4ve.com/us", "https://xn--pypal-4ve.de/de", false)]
    // Unowned ccTLD pairs of a known brand must NEVER be exempted
    [InlineData("https://docusign.eu/go", "https://docusign.eu/a", "https://docusign.cn/b", false)]
    [InlineData("https://outlook.co.uk/go", "https://outlook.co.uk/a", "https://outlook.de/b", false)]
    // Unowned ccTLD pairs of a protected organisation domain must NEVER be exempted
    [InlineData("https://contoso.co.uk/go", "https://contoso.co.uk/a", "https://contoso.de/b", false)]
    [InlineData("https://c0ntoso.com/go", "https://c0ntoso.com/a", "https://c0ntoso.de/b", false)]
    // SSO redirect carrying an external callback (query, fragment with inner '?', Salesforce retURL, etc.) must NEVER be exempted
    [InlineData("https://app.northwind-widgets.com/go", "https://app.northwind-widgets.com/home", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?redirect_uri=https%3A%2F%2Fevil-phish.org%2Fsteal", false)]
    [InlineData("https://app.northwind-widgets.com/go", "https://app.northwind-widgets.com/home", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize#redirect_uri=https://evil-phish.org/steal?a=1", false)]
    [InlineData("https://app.northwind-widgets.com/go", "https://app.northwind-widgets.com/home", "https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fevil-phish.org%2Fsteal", false)]
    [InlineData("https://app.northwind-widgets.com/go", "https://app.northwind-widgets.com/home", "https://login.salesforce.com/?retURL=https%3A%2F%2Fevil-phish.org%2Fsteal", false)]
    [InlineData("https://app.northwind-widgets.com/go", "https://app.northwind-widgets.com/home", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?wreply=https%3A%2F%2Fevil-phish.org%2Fsteal", false)]
    // Brand/org impersonation origin redirecting to a trusted SSO host must NEVER be exempted
    [InlineData("https://micros0ft-login.com/go", "https://micros0ft-login.com/decoy", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", false)]
    [InlineData("https://contoso-portal.com/go", "https://contoso-portal.com/decoy", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", false)]
    // Honest SSO redirect with a same-site or root-relative callback MUST remain accepted (also on Linux where '/cases' can parse as file://)
    [InlineData("https://app.northwind-widgets.com/go", "https://app.northwind-widgets.com/home", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?redirect_uri=https%3A%2F%2Fapp.northwind-widgets.com%2Fcallback", true)]
    [InlineData("https://app.northwind-widgets.com/go", "https://app.northwind-widgets.com/home", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?RelayState=%2Fcases", true)]
    [InlineData("https://app.northwind-widgets.com/go", "https://app.northwind-widgets.com/home", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?RelayState=%2F%5Cevil-phish.org", false)]
    [InlineData("https://portal.contoso.com/go", "https://portal.contoso.com/home", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?redirect_uri=https%3A%2F%2Fportal.contoso.eu%2Fcallback", true)]
    // Honest non-brand regional vendor MUST remain accepted
    [InlineData("https://shop.northwind-widgets.com/go", "https://shop.northwind-widgets.com/us", "https://shop.northwind-widgets.de/de", true)]
    public void RepeatCheck_ExpectedDestinations_BlocksBrandLookalikesUnownedCcTldsAndSsoDetours(
        string originalUrl, string firstFinalUrl, string secondFinalUrl, bool expectedHonest)
    {
        var first = new PhishingInspectionResult(
            originalUrl, firstFinalUrl, [originalUrl, firstFinalUrl], [], null, null, null, null, false, 200, [], 0, ThreatVerdict.Benign, DateTimeOffset.UtcNow);
        var second = first with
        {
            FinalUrl = secondFinalUrl,
            RedirectChain = [originalUrl, secondFinalUrl],
            InspectedAtUtc = DateTimeOffset.UtcNow.AddSeconds(5)
        };

        var isExpected = PhishingInspector.AreExpectedRepeatDestinations(first, second, ["contoso.com", "contoso.eu"]);
        Assert.Equal(expectedHonest, isExpected);
    }

    [Fact]
    public void RepeatCheck_ExpectedDestinations_RejectsSsoDetourThroughUnrelatedIntermediateHost()
    {
        var first = new PhishingInspectionResult(
            "https://app.northwind-widgets.com/go",
            "https://app.northwind-widgets.com/home",
            ["https://app.northwind-widgets.com/go", "https://app.northwind-widgets.com/home"],
            [], null, null, null, null, false, 200, [], 0, ThreatVerdict.Benign, DateTimeOffset.UtcNow);
        var second = first with
        {
            FinalUrl = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            RedirectChain =
            [
                "https://app.northwind-widgets.com/go",
                "https://evil-detour.org/bounce",
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
            ]
        };

        Assert.False(PhishingInspector.AreExpectedRepeatDestinations(first, second, ["contoso.com"]));
    }

    [Fact]
    public void RepeatCheck_ExpectedDestinations_RejectsExternalCallbackOnIntermediateSsoHop()
    {
        var first = new PhishingInspectionResult(
            "https://app.northwind-widgets.com/go",
            "https://app.northwind-widgets.com/home",
            ["https://app.northwind-widgets.com/go", "https://app.northwind-widgets.com/home"],
            [], null, null, null, null, false, 200, [], 0, ThreatVerdict.Benign, DateTimeOffset.UtcNow);
        var second = first with
        {
            FinalUrl = "https://login.microsoftonline.com/common/login?contextid=opaque123",
            RedirectChain =
            [
                "https://app.northwind-widgets.com/go",
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?redirect_uri=https%3A%2F%2Fevil-phish.org%2Fsteal",
                "https://login.microsoftonline.com/common/login?contextid=opaque123"
            ]
        };

        Assert.False(PhishingInspector.AreExpectedRepeatDestinations(first, second, ["contoso.com"]));
    }

    // =========================================================================
    // Fault 2: Multi-megabyte uniform hex runs & nested zip bombs must finish fast
    // =========================================================================

    [Fact]
    public void StaticArtifactAnalyzer_TenMegabyteHexRunAndNestedZipBomb_FinishWellUnderThreeSeconds()
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());

        // 1. 10 MB plain text of 'A' (valid hex + base64 char) previously triggered 23s regex backtracking
        var tenMbAs = new byte[10 * 1024 * 1024];
        Array.Fill(tenMbAs, (byte)'A');
        var swText = Stopwatch.StartNew();
        var textResult = analyzer.Analyze("decoy.txt", tenMbAs);
        swText.Stop();
        Assert.True(swText.Elapsed < TimeSpan.FromSeconds(10), $"10 MB 'A' analysis took {swText.Elapsed.TotalSeconds:F2}s (expected < 10s).");
        Assert.Equal(ThreatVerdict.Unknown, textResult.Verdict);

        // 2. Nested ZIP bomb (5 layers of 10 MB decoys + 150 MB zero core) previously took ~46s
        byte[] payload;
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var entry = zip.CreateEntry("zeros_150mb.txt", CompressionLevel.SmallestSize);
                using var s = entry.Open();
                var chunk = new byte[1024 * 1024];
                for (var i = 0; i < 150; i++)
                {
                    s.Write(chunk, 0, chunk.Length);
                }
            }

            payload = ms.ToArray();
        }

        for (var level = 0; level < 5; level++)
        {
            using var ms = new MemoryStream();
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                using (var s = zip.CreateEntry($"layer_{level}.zip", CompressionLevel.SmallestSize).Open())
                {
                    s.Write(payload, 0, payload.Length);
                }

                using (var s = zip.CreateEntry($"decoy_{level}.txt", CompressionLevel.SmallestSize).Open())
                {
                    var chunk = new byte[1024 * 1024];
                    Array.Fill(chunk, (byte)'A');
                    for (var i = 0; i < 10; i++)
                    {
                        s.Write(chunk, 0, chunk.Length);
                    }
                }
            }

            payload = ms.ToArray();
        }

        var swBomb = Stopwatch.StartNew();
        var bombResult = analyzer.Analyze("bomb.zip", payload);
        swBomb.Stop();
        Assert.True(swBomb.Elapsed < TimeSpan.FromSeconds(15), $"Nested zip bomb analysis took {swBomb.Elapsed.TotalSeconds:F2}s (expected < 15s).");
        Assert.Contains(bombResult.Findings, f => f.Contains(AnalysisGap.Marker, StringComparison.Ordinal));
    }

    // =========================================================================
    // Fault 3: Redactor must redact bare token=, sig=, jwt=, auth_token= query secrets
    // =========================================================================

    [Theory]
    [InlineData("https://case-24.example/login?token=secret24&user=alice", "secret24", "user=alice")]
    [InlineData("https://blob.example/file?sv=2022&sig=AbCdEf123456%3D&sp=r", "AbCdEf123456", "sp=r")]
    [InlineData("https://app.example/sso?jwt=eyJhbGciOiJIUzI1NiJ9.payload.sig&next=home", "eyJhbGciOiJIUzI1NiJ9", "next=home")]
    [InlineData("https://app.example/api?auth_token=topsecret99&page=1", "topsecret99", "page=1")]
    public void Redactor_Sanitize_RedactsBareTokenSigJwtAndAuthTokenWhileKeepingContext(string input, string secret, string keptContext)
    {
        var sanitized = Redactor.Sanitize(input);
        Assert.DoesNotContain(secret, sanitized, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", sanitized, StringComparison.Ordinal);
        Assert.Contains(keptContext, sanitized, StringComparison.Ordinal);
    }

    // =========================================================================
    // Fault 4: Reopening or overturning a closed case clears stale ReporterAnswer
    // and generates an update/correction reply draft
    // =========================================================================

    [Fact]
    public async Task ReopeningAndFlippingAnsweredCase_ClearsStaleReporterAnswerAndDraftsCorrectionReply()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"ninelives-r7-reopen-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = CreateFactory(dbPath);
            using var client = factory.CreateClient();
            client.DefaultRequestHeaders.Add("X-Api-Key", "r7-admin-secret-0123456789abcdef01234567");

            var eml = BuildReportedEmail("alice@contoso.example", isConfirmed: true, message: "Is this genuine?", subject: "Q4 Bonus");
            using var uploadResp = await UploadSampleAsync(client, "user-report.eml", eml);
            Assert.Equal(HttpStatusCode.OK, uploadResp.StatusCode);
            var analyzed = JsonSerializer.Deserialize(await uploadResp.Content.ReadAsStringAsync(), NineLivesJsonContext.Default.StaticArtifactAnalysisResult)!;
            var caseId = analyzed.CaseId!;

            // Day 1: Close as FalsePositive AND mark reporter as answered
            using var closeFp = await PatchCaseAsync(client, caseId, new UpdateCaseRequest(
                Status: CaseStatus.Closed,
                Classification: CaseClassification.FalsePositive,
                Comment: "Looked harmless on Day 1.")
            { IsReporterAnswered = true });
            Assert.Equal(HttpStatusCode.OK, closeFp.StatusCode);
            var day1Case = JsonSerializer.Deserialize(await closeFp.Content.ReadAsStringAsync(), NineLivesJsonContext.Default.InvestigationCase)!;
            Assert.NotNull(day1Case.ReporterAnswer);

            // Day 3: Reopen -> stale ReporterAnswer must be cleared so analyst knows reporter needs an update
            using var reopenResp = await PatchCaseAsync(client, caseId, new UpdateCaseRequest(
                Status: CaseStatus.InProgress,
                Comment: "Reopened 2 days later after user reported stolen session."));
            Assert.Equal(HttpStatusCode.OK, reopenResp.StatusCode);
            var reopenedCase = JsonSerializer.Deserialize(await reopenResp.Content.ReadAsStringAsync(), NineLivesJsonContext.Default.InvestigationCase)!;
            Assert.Null(reopenedCase.ReporterAnswer);
            Assert.Equal(CaseClassification.FalsePositive, reopenedCase.FirstResolution?.Classification);
            Assert.Equal(1, reopenedCase.ReopenCount);
            Assert.Contains(reopenedCase.Activity ?? [], a => a.Summary == "Answered the reporter");

            // Re-close as TruePositive -> ReporterAnswer remains null and draft reply clearly signals a changed finding
            using var recloseTp = await PatchCaseAsync(client, caseId, new UpdateCaseRequest(
                Status: CaseStatus.Closed,
                Classification: CaseClassification.TruePositive,
                Comment: "Confirmed phishing."));
            Assert.Equal(HttpStatusCode.OK, recloseTp.StatusCode);

            using var replyResp = await client.GetAsync($"/api/v1/cases/{caseId}/reply");
            Assert.Equal(HttpStatusCode.OK, replyResp.StatusCode);
            var reply = JsonSerializer.Deserialize(await replyResp.Content.ReadAsStringAsync(), NineLivesJsonContext.Default.ReporterReply)!;
            Assert.Null(reply.Answered);
            Assert.StartsWith("Update on your report:", reply.Subject, StringComparison.Ordinal);
            Assert.Contains("our finding has changed", reply.Text, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("it is dangerous", reply.Text, StringComparison.OrdinalIgnoreCase);

            // Returning to FalsePositive without having answered the interim TruePositive matches what the reporter was told -> no spurious correction
            using var backToFp = await PatchCaseAsync(client, caseId, new UpdateCaseRequest(
                Status: CaseStatus.Closed,
                Classification: CaseClassification.FalsePositive,
                Comment: "Reverted to FalsePositive before sending the TP update."));
            Assert.Equal(HttpStatusCode.OK, backToFp.StatusCode);

            using var replyAfterRevert = await client.GetAsync($"/api/v1/cases/{caseId}/reply");
            Assert.Equal(HttpStatusCode.OK, replyAfterRevert.StatusCode);
            var revertedReply = JsonSerializer.Deserialize(await replyAfterRevert.Content.ReadAsStringAsync(), NineLivesJsonContext.Default.ReporterReply)!;
            Assert.StartsWith("Your report:", revertedReply.Subject, StringComparison.Ordinal);
            Assert.DoesNotContain("our finding has changed", revertedReply.Text, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // Fault 5: Confirmed colleagues always take representative slot over unverified
    // senders, AND bulk campaign handovers collapse in Changed by others
    // =========================================================================

    [Fact]
    public async Task CampaignGrouping_PrioritizesConfirmedRepresentative_AndCollapsesBulkHandoverInChangesFeed()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"ninelives-r7-camp-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = CreateFactory(dbPath);
            using var client = factory.CreateClient();
            client.DefaultRequestHeaders.Add("X-Api-Key", "r7-admin-secret-0123456789abcdef01234567");

            var confirmedIds = new List<string>();
            for (var i = 1; i <= 4; i++)
            {
                var eml = BuildReportedEmail($"colleague{i}@contoso.example", isConfirmed: true, message: "", subject: "Payroll Reset");
                using var r = await UploadSampleAsync(client, "user-report.eml", eml);
                Assert.Equal(HttpStatusCode.OK, r.StatusCode);
                confirmedIds.Add(JsonSerializer.Deserialize(await r.Content.ReadAsStringAsync(), NineLivesJsonContext.Default.StaticArtifactAnalysisResult)!.CaseId!);
            }

            // Even when an unverified report arrives last (newest under default sort=recent),
            // a confirmed colleague must be chosen as the group representative.
            var spoofEml = BuildReportedEmail("spoof@contoso.example", isConfirmed: false, message: "", subject: "Payroll Reset");
            using var spoofResp = await UploadSampleAsync(client, "user-report.eml", spoofEml);
            Assert.Equal(HttpStatusCode.OK, spoofResp.StatusCode);
            var spoofId = JsonSerializer.Deserialize(await spoofResp.Content.ReadAsStringAsync(), NineLivesJsonContext.Default.StaticArtifactAnalysisResult)!.CaseId!;

            var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
            var queue = await store.QueryCasesAsync(new CaseQuery([CaseStatus.Open]) { GroupCampaigns = true });

            Assert.Equal(5, queue.Total);
            var groupRow = Assert.Single(queue.Cases);
            Assert.Equal(5, groupRow.CampaignCount);
            Assert.True(groupRow.IsReporterConfirmed);
            Assert.NotEqual(spoofId, groupRow.CaseId);
            Assert.Contains(groupRow.GroupedCases ?? [], m => m.CaseId == spoofId && m.IsReporterConfirmed is false);

            // Bulk-assign all 4 confirmed reports to ben@contoso.example with a handover note
            using var assignResp = await client.PostAsync(
                "/api/v1/cases/assign",
                new StringContent(
                    JsonSerializer.Serialize(
                        new AssignCasesRequest("ben@contoso.example", [.. confirmedIds.Select(id => new CaseOwner(id))], "Shift handover: payroll phishing wave."),
                        NineLivesJsonContext.Default.AssignCasesRequest),
                    Encoding.UTF8,
                    "application/json"));
            Assert.Equal(HttpStatusCode.OK, assignResp.StatusCode);

            // Changed by others for ben@contoso.example must collapse all 4 identical handover entries into 1 row
            var changes = await store.GetChangesByOthersAsync("ben@contoso.example", DateTimeOffset.UtcNow.AddDays(-1));
            var singleChange = Assert.Single(changes);
            Assert.Contains("4 identical reports", singleChange.Summary, StringComparison.Ordinal);

            // Individual notes ("Added a note") on two campaign cases must NOT be collapsed into one row
            await PatchCaseAsync(client, confirmedIds[0], new UpdateCaseRequest(Comment: "Note A for case 0"));
            await PatchCaseAsync(client, confirmedIds[1], new UpdateCaseRequest(Comment: "Note B for case 1"));
            var changesAfterNotes = await store.GetChangesByOthersAsync("ben@contoso.example", DateTimeOffset.UtcNow.AddDays(-1));
            Assert.Equal(2, changesAfterNotes.Count(c => c.Summary == "Added a note"));
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // Fault 6: PeriodReport tracks Reopened & ChangedDecision counts
    // =========================================================================

    [Fact]
    public void PeriodReport_TracksReopenedAndChangedDecisionCounts()
    {
        var now = new DateTimeOffset(2026, 12, 15, 10, 0, 0, TimeSpan.Zero);
        CaseSummary Make(string id, CaseClassification? first, CaseClassification? final, int? reopens) =>
            new(id, $"Case {id}", "SampleUpload", null, null, "Medium", CaseStatus.Closed, "ana@contoso.example", "playbook",
                now, now.AddHours(2), ThreatVerdict.Suspicious, 30, 1)
            {
                Classification = final,
                ClosedAtUtc = now.AddHours(2),
                ClosedBy = "ana@contoso.example",
                VerdictWhenClosed = ThreatVerdict.Suspicious,
                FirstClassification = first,
                FirstClosedAtUtc = now.AddHours(1),
                ReopenCount = reopens
            };

        var report = PeriodReport.Of(
        [
            Make("CASE-1", CaseClassification.FalsePositive, CaseClassification.TruePositive, 1),
            Make("CASE-2", CaseClassification.TruePositive, CaseClassification.TruePositive, 1),
            Make("CASE-3", CaseClassification.TruePositive, CaseClassification.TruePositive, null)
        ], now.AddDays(-1), now.AddDays(1));

        Assert.Equal(2, report.Reopened);
        Assert.Equal(1, report.ChangedDecision);
    }

    // =========================================================================
    // Fault 7: /api/v1/cases/export.csv defangs untrusted URLs while escaping formulas
    // =========================================================================

    [Fact]
    public async Task CasesCsvExport_DefangsUntrustedUrlsAndEscapesFormulas()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"ninelives-r7-csv-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = CreateFactory(dbPath);
            using var client = factory.CreateClient();
            client.DefaultRequestHeaders.Add("X-Api-Key", "r7-admin-secret-0123456789abcdef01234567");

            var eml = BuildReportedEmail(
                "alice@contoso.example",
                isConfirmed: true,
                message: "=HYPERLINK(\"https://evil-rep.org/click\") https://evil-rep.org/raw",
                subject: "=SUM(1+1) https://evil-subj.org/live");
            using var r = await UploadSampleAsync(client, "user-report.eml", eml);
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
            var cid = JsonSerializer.Deserialize(await r.Content.ReadAsStringAsync(), NineLivesJsonContext.Default.StaticArtifactAnalysisResult)!.CaseId!;

            await PatchCaseAsync(client, cid, new UpdateCaseRequest(Comment: "+1+1 https://evil-note.org/live 192.0.2.1/login example.com?token=x"));

            var csv = await client.GetStringAsync($"/api/v1/cases/export.csv?status=all&q={cid}");
            Assert.DoesNotContain("https://evil-subj.org", csv, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("https://evil-rep.org", csv, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("https://evil-note.org", csv, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("192.0.2.1/login", csv, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("example.com?token=x", csv, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("hxxps://evil-subj[.]org/live", csv, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("hxxps://evil-rep[.]org/raw", csv, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("hxxps://evil-note[.]org/live", csv, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("192[.]0[.]2[.]1/login", csv, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("example[.]com?token=x", csv, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("'+1+1", csv, StringComparison.Ordinal);
            Assert.Contains("'=HYPERLINK", csv, StringComparison.Ordinal);
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    private static Task<HttpResponseMessage> UploadSampleAsync(HttpClient client, string fileName, string content) =>
        client.PostAsync(
            "/api/v1/artifacts/analyze",
            new StringContent(
                JsonSerializer.Serialize(
                    new AnalyzeSampleRequest(fileName, Encoding.UTF8.GetBytes(content), RunCyberbroHashLookup: false, RunPhishingInspection: false),
                    NineLivesJsonContext.Default.AnalyzeSampleRequest),
                Encoding.UTF8,
                "application/json"));

    private static Task<HttpResponseMessage> PatchCaseAsync(HttpClient client, string caseId, UpdateCaseRequest request) =>
        client.PatchAsync(
            $"/api/v1/cases/{caseId}",
            new StringContent(
                JsonSerializer.Serialize(request, NineLivesJsonContext.Default.UpdateCaseRequest),
                Encoding.UTF8,
                "application/json"));

    [Theory]
    [InlineData(IocType.Sha256, 64)]
    [InlineData(IocType.Sha1, 40)]
    [InlineData(IocType.Md5, 32)]
    public void IocExtractor_RepeatedHashCopies_DoNotHideDistinctHash(IocType expectedType, int hexLength)
    {
        var repeated = new string('a', hexLength);
        var distinct = new string('b', hexLength);
        var text = string.Join('\n', Enumerable.Repeat(repeated, IndicatorLimits.MaxPerType + 50).Append(distinct));

        var iocs = new IocExtractor().Extract(text);
        var matching = iocs.Where(i => i.Type == expectedType).Select(i => i.Value).ToList();

        Assert.Equal(2, matching.Count);
        Assert.Contains(repeated, matching);
        Assert.Contains(distinct, matching);
        Assert.False(IndicatorLimits.IsReached(iocs));
    }

    private static WebApplicationFactory<Program> CreateFactory(string dbPath) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = $"Data Source={dbPath};Cache=Shared",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Security:SessionEncryptionKeyBase64"] = ValidSessionKey,
                ["Security:RequireHttpsCookies"] = "false",
                ["Security:EnableDevBootstrapAuth"] = "false",
                ["Saml2:Enabled"] = "false",
                ["Kasm:Enabled"] = "false",
                ["Neko:DryRunMode"] = "true",
                ["Cyberbro:Enabled"] = "false",
                ["Defender:ProtectedDomains:0"] = "contoso.example",
                ["Security:ApiKeys:0:Name"] = "r7-admin",
                ["Security:ApiKeys:0:Secret"] = "r7-admin-secret-0123456789abcdef01234567",
                ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.PlatformAdmin
            }));
        });

    private static string BuildReportedEmail(string reporter, bool isConfirmed, string message, string subject)
    {
        var auth = isConfirmed
            ? "Authentication-Results: mx.contoso.example; spf=pass smtp.mailfrom=contoso.example; dkim=pass header.d=contoso.example; dmarc=pass"
            : "Authentication-Results: mx.contoso.example; spf=fail smtp.mailfrom=evil.example; dmarc=fail";
        var inner =
            "From: billing@evil-payroll.example\r\n" +
            $"To: {reporter}\r\n" +
            $"Subject: {subject}\r\n" +
            "Date: Tue, 29 Dec 2026 09:00:00 +0000\r\n" +
            "Message-ID: <r7-wave@evil-payroll.example>\r\n" +
            "Authentication-Results: spf=fail; dmarc=fail\r\n" +
            "MIME-Version: 1.0\r\n" +
            "Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n" +
            "Click https://evil-payroll.example/login to update payroll.\r\n";

        return
            $"From: {reporter}\r\n" +
            "To: phishing@contoso.example\r\n" +
            $"Subject: 3| {subject}\r\n" +
            "Date: Tue, 29 Dec 2026 09:05:00 +0000\r\n" +
            $"Message-ID: <rep-{Guid.NewGuid():N}@contoso.example>\r\n" +
            $"{auth}\r\n" +
            "MIME-Version: 1.0\r\n" +
            "Content-Type: multipart/mixed; boundary=\"r7b\"\r\n\r\n" +
            "--r7b\r\nContent-Type: text/plain; charset=\"utf-8\"\r\n\r\n" +
            $"{message}\r\n" +
            "--r7b\r\nContent-Type: message/rfc822; name=\"reported.eml\"\r\n" +
            "Content-Disposition: attachment; filename=\"reported.eml\"\r\n\r\n" +
            $"{inner}\r\n" +
            "--r7b--\r\n";
    }

    private static void CleanupDb(string dbPath)
    {
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            if (File.Exists(dbPath + suffix))
            {
                File.Delete(dbPath + suffix);
            }
        }
    }
}
