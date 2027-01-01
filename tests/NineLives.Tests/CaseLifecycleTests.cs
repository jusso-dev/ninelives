using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Export;
using NineLives.Orchestrator.Persistence;
using NineLives.Orchestrator.Sentinel;
using Xunit;

namespace NineLives.Tests;

/// <summary>Working a case from the queue to its conclusion.</summary>
public sealed class CaseLifecycleTests : IDisposable
{
    private readonly ApiFactory _factory = new();

    [Fact]
    public async Task OpeningACase_RecordsEachReaderWithoutCopyingEvidenceOrChangingTheCase()
    {
        using var analyst = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        using var viewer = await SignInAsync("view@corp.local", NineLivesRoles.SocViewer);
        var id = await UploadAsync(analyst, "private-invoice.txt", "Restricted message and attachment text");
        var other = await SeedAsync("Private second report");
        var before = await Store.GetCaseAsync(id);
        var start = DateTimeOffset.UtcNow;
        await viewer.GetStringAsync("/api/v1/cases/queue");
        Assert.Equal(HttpStatusCode.BadRequest, (await viewer.GetAsync($"/api/v1/cases/{id}?note=private-query")).StatusCode);
        await viewer.GetStringAsync($"/api/v1/cases/{id}");
        await analyst.GetStringAsync($"/api/v1/cases/{other}");
        await viewer.GetStringAsync($"/api/v1/cases/{id}");
        await viewer.GetStringAsync("/api/v1/audit?q=case.read");

        var reads = (await Store.GetAuditEntriesAsync(100, 0)).Where(e => e.Action == "case.read").ToList();
        Assert.Equal([("view@corp.local", id), ("ana@corp.local", other), ("view@corp.local", id)],
            reads.Select(r => (r.Actor, r.ResourceId)));
        Assert.All(reads, entry =>
        {
            Assert.Equal(("InvestigationCase", "Success"), (entry.ResourceType, entry.Outcome));
            Assert.InRange(entry.TimestampUtc, start, DateTimeOffset.UtcNow);
            Assert.Equal(("", "", "", "{}"), (entry.ActorRole, entry.AuthMethod, entry.SourceIp, entry.DetailsJson));
        });
        var after = await Store.GetCaseAsync(id);
        Assert.Equal(before!.UpdatedAtUtc, after!.UpdatedAtUtc);
        Assert.Equal(before.Activity, after.Activity);
        Assert.True((await Store.VerifyAuditChainAsync()).IsValid);
    }

    [Fact]
    public async Task NoChangePatch_RecordsAReadWithoutChangingTheTimeline()
    {
        using var analyst = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var id = await SeedAsync("Private marker");
        var before = await Store.GetCaseAsync(id);
        var answer = await PatchAsync(analyst, id, new() { IsReporterAnswered = false });
        Assert.Equal("Private marker", answer.Title);
        Assert.Equal(before!.UpdatedAtUtc, answer.UpdatedAtUtc);
        Assert.Null(answer.Activity);
        var entries = await Store.GetAuditEntriesAsync();
        var read = Assert.Single(entries, e => e.Action == "case.read");
        Assert.Equal(("ana@corp.local", id, "{}"), (read.Actor, read.ResourceId, read.DetailsJson));
        Assert.DoesNotContain(entries, e => e.Action == "case.update");
    }

    [Fact]
    public async Task CaseIndicatorsAndDrafts_IdentifyTheReaderWithoutRecordingContent()
    {
        using var viewer = await SignInAsync("view@corp.local", NineLivesRoles.SocViewer);
        var id = await SeedAsync("Private marker");
        foreach (var path in new[] { "indicators", "reply", "same-email/replies", "same-email", "related" })
        {
            await viewer.GetStringAsync($"/api/v1/cases/{id}/{path}");
        }

        var reads = (await Store.GetAuditEntriesAsync(100, 0)).Where(e => e.Action == "case.read").ToList();
        Assert.Equal(["CaseIndicators", "ReporterReply", "CampaignReplies"], reads.Select(r => r.ResourceType));
        Assert.All(reads, e => Assert.Equal(("view@corp.local", id, "{}", "Success"), (e.Actor, e.ResourceId, e.DetailsJson, e.Outcome)));
    }

    [Theory]
    [InlineData("", HttpStatusCode.InternalServerError)]
    [InlineData("", HttpStatusCode.ServiceUnavailable)]
    [InlineData("/reply", HttpStatusCode.ServiceUnavailable)]
    [InlineData("/indicators", HttpStatusCode.ServiceUnavailable)]
    [InlineData("/same-email/replies", HttpStatusCode.ServiceUnavailable)]
    [InlineData(null, HttpStatusCode.ServiceUnavailable)]
    public async Task FailedReadAudit_WithholdsTheCase(string? suffix, HttpStatusCode expected)
    {
        var connectionString = $"Data Source=case_read_{Guid.NewGuid():N};Mode=Memory;Cache=Shared;Pooling=False";
        await using var db = new SqliteConnection(connectionString);
        await db.OpenAsync();
        using var factory = _factory.WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, config) =>
            config.AddInMemoryCollection(new Dictionary<string, string?> { ["Storage:SqliteConnectionString"] = connectionString })));
        using var viewer = await SignInAsync("view@corp.local", NineLivesRoles.SocViewer, factory);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var id = await SeedAsync("Private marker", store: store);
        await using var command = db.CreateCommand();
        // Limit only this in-memory database. Force SQLITE_FULL when recording the read.
        command.CommandText = expected == HttpStatusCode.ServiceUnavailable ? """
            CREATE TABLE padding (data BLOB);
            PRAGMA max_page_count=512;
            CREATE TRIGGER full_on_read BEFORE INSERT ON audit_ledger WHEN NEW.action = 'case.read'
            BEGIN INSERT INTO padding VALUES (zeroblob(8388608)); END;
            """ : """
            CREATE TRIGGER refuse_read BEFORE INSERT ON audit_ledger WHEN NEW.action = 'case.read'
            BEGIN SELECT RAISE(ABORT, 'Audit unavailable'); END;
            """;
        await command.ExecuteNonQueryAsync();

        var path = suffix is null ? "/api/v1/cases" : $"/api/v1/cases/{id}{suffix}";
        using var response = await viewer.GetAsync(path);
        Assert.Equal(expected, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("Private marker", body);
        if (expected == HttpStatusCode.ServiceUnavailable)
        {
            Assert.Contains("StorageUnavailable", body);
            Assert.Contains("The disk is full.", body);
            // Verification also detects unexpected triggers. Remove the fault before checking recovery.
            command.CommandText = "DROP TRIGGER full_on_read;";
            await command.ExecuteNonQueryAsync();
            Assert.DoesNotContain(await store.GetAuditEntriesAsync(), entry => entry.Action == "case.read");
            Assert.True((await store.VerifyAuditChainAsync()).IsValid);
            Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync(path)).StatusCode);
        }
    }

    [Fact]
    public async Task FullCaseList_RecordsOneEntryForTheSelectedIds()
    {
        using var viewer = await SignInAsync("view@corp.local", NineLivesRoles.SocViewer);
        await SeedAsync("first");
        await SeedAsync("second");
        await SeedAsync("third");
        using var cases = JsonDocument.Parse(await viewer.GetStringAsync("/api/v1/cases?limit=2"));
        var ids = cases.RootElement.EnumerateArray().Select(c => c.GetProperty("caseId").GetString()).ToList();
        Assert.Equal(2, ids.Count);

        var page = Assert.Single(await Store.GetAuditEntriesAsync(), e => e.Action == "case.read");
        Assert.Equal("Success", page.Outcome);
        Assert.Equal("InvestigationCases", page.ResourceType);
        Assert.Equal(ids, page.ResourceId.Split(", "));
        Assert.Equal("{}", page.DetailsJson);
    }

    [Fact]
    public async Task MissingCase_RecordsOnlyGeneratedIdsAtInformationalSeverity()
    {
        using var viewer = await SignInAsync("view@corp.local", NineLivesRoles.SocViewer);
        const string missing = "CASE-20270102-0123ABCD";
        Assert.Equal(HttpStatusCode.NotFound, (await viewer.GetAsync($"/api/v1/cases/{missing}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await viewer.GetAsync("/api/v1/cases/private-message.txt")).StatusCode);
        var entries = await Store.GetAuditEntriesAsync(100, 0);
        Assert.DoesNotContain(entries, e => e.ResourceId.Contains("private-message", StringComparison.Ordinal));
        var absent = Assert.Single(entries, e => e.Action == "case.read");
        Assert.Equal("NotFound", absent.Outcome);
        Assert.Equal(missing, absent.ResourceId);
        var cef = new AuditHashChain().FormatAsCef(absent);
        Assert.Contains("|case.read|case.read|3|", cef);
        Assert.DoesNotContain(" src=", cef);
        Assert.DoesNotContain(" spriv=", cef);
        Assert.DoesNotContain(" cs3=", cef);
    }

    [Fact]
    public async Task CaseIsTakenAnnotatedClosedAndReopened_WithTimelineAndAudit()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var id = await SeedAsync("Payroll lure");

        var taken = await PatchAsync(client, id, new(Status: CaseStatus.InProgress, AssignedTo: "ana@corp.local", Severity: "low"));
        await PatchAsync(client, id, new(Comment: "Sender is a known supplier."));
        var closed = await PatchAsync(client, id, new(CaseStatus.Closed, Classification: CaseClassification.BenignPositive, Comment: "Phishing test by IT."));
        var reopened = await PatchAsync(client, id, new(Status: CaseStatus.Open, AssignedTo: ""));

        Assert.Equal((CaseStatus.InProgress, "ana@corp.local", "Low"), (taken.Status, taken.AssignedTo, taken.Severity));
        Assert.Equal((CaseStatus.Closed, CaseClassification.BenignPositive, "ana@corp.local"),
            (closed.Status, closed.Resolution!.Classification, closed.Resolution.ClosedBy));
        Assert.Equal((CaseStatus.Open, null, null), (reopened.Status, reopened.AssignedTo, reopened.Resolution));
        Assert.Equal(
            ["Assigned to ana@corp.local", "Changed severity from High to Low", "Started the investigation", "Added a note",
                "Closed as BenignPositive", "Cleared the assignee", "Reopened the case"],
            reopened.Activity!.Select(a => a.Summary));

        var audited = (await Store.GetAuditEntriesAsync(100, 0)).Where(e => e.Action == "case.update").ToList();
        Assert.Equal(4, audited.Count);
        Assert.All(audited, e => Assert.Equal(("ana@corp.local", NineLivesRoles.SocAnalyst, id), (e.Actor, e.ActorRole, e.ResourceId)));
        Assert.Contains("Phishing test by IT.", audited[2].DetailsJson);
    }

    [Theory]
    [InlineData("""{}""")]
    [InlineData("""{"comment":"   "}""")]
    [InlineData("""{"status":"Closed","comment":"no classification"}""")]
    [InlineData("""{"status":"Closed","classification":"TruePositive"}""")]
    [InlineData("""{"classification":"TruePositive","comment":"not closing"}""")]
    [InlineData("""{"status":"Resolved"}""")]
    [InlineData("""{"severity":"Catastrophic"}""")]
    [InlineData("""{"assignedTo":"line\nbreak"}""")]
    public async Task InvalidChange_IsRejectedAndLeavesTheCaseAlone(string body)
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var id = await SeedAsync("Unchanged");

        using var response = await client.PatchAsync($"/api/v1/cases/{id}", new StringContent(body, Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null((await Store.GetCaseAsync(id))!.Activity);
    }

    [Fact]
    public async Task ViewersCannotChangeCases_AndUnknownCasesAreNotFound()
    {
        using var viewer = await SignInAsync("view@corp.local", NineLivesRoles.SocViewer);
        using var analyst = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var id = await SeedAsync("Read only");
        var note = JsonContent.Create(new UpdateCaseRequest(Comment: "hi"), NineLivesJsonContext.Default.UpdateCaseRequest);

        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PatchAsync($"/api/v1/cases/{id}", note)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await analyst.PatchAsync("/api/v1/cases/CASE-NONE", note)).StatusCode);
    }

    [Fact]
    public async Task ActingOnAnOutdatedCase_IsRefusedAndNamesTheColleague()
    {
        using var ana = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        using var ben = await SignInAsync("ben@corp.local", NineLivesRoles.SocAnalyst);
        var id = await SeedAsync("Contended");
        await PatchAsync(ben, id, new(CaseStatus.Closed, Classification: CaseClassification.TruePositive, Comment: "Done.", ExpectedActivityCount: 0));

        using var stale = await ana.PatchAsync($"/api/v1/cases/{id}", JsonContent.Create(
            new UpdateCaseRequest(CaseStatus.InProgress, "ana@corp.local", ExpectedActivityCount: 0), NineLivesJsonContext.Default.UpdateCaseRequest));
        var error = await stale.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse);

        Assert.Equal((HttpStatusCode.Conflict, "CaseChanged"), (stale.StatusCode, error!.Error));
        Assert.Contains("ben@corp.local", error.Message);
        Assert.Equal(CaseStatus.Closed, (await Store.GetCaseAsync(id))!.Status);
    }

    [Fact]
    public async Task ClosingACase_IsRefusedWhenNewEvidenceArrivedInTheMeantime()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var id = await SeedAsync("Looks harmless", ThreatVerdict.Benign);
        await client.PostAsJsonAsync(
            "/api/v1/artifacts/analyze",
            new AnalyzeSampleRequest("dropper.ps1", "vssadmin delete shadows /all /quiet"u8.ToArray(), id, RunCyberbroHashLookup: false),
            NineLivesJsonContext.Default.AnalyzeSampleRequest);

        using var close = await client.PatchAsync($"/api/v1/cases/{id}", JsonContent.Create(
            new UpdateCaseRequest(CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "ok", ExpectedActivityCount: 0),
            NineLivesJsonContext.Default.UpdateCaseRequest));

        Assert.Equal(HttpStatusCode.Conflict, close.StatusCode);
        Assert.Contains("Analysed dropper.ps1", (await close.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse))!.Message);
    }

    [Fact]
    public async Task LookupForACase_AddsTheAnswerToTheCase()
    {
        var lookups = new FakeLookups();
        using var factory = _factory.WithWebHostBuilder(b => b.ConfigureServices(s => s.AddSingleton<ICyberbroClient>(lookups)));
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst, factory);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var id = await SeedAsync("Beacon", ThreatVerdict.Unknown, store: store);

        Assert.Equal(HttpStatusCode.OK, await LookUpAsync(client, id));
        lookups.Completed = false;
        Assert.Equal(HttpStatusCode.OK, await LookUpAsync(client, id));

        var updated = (await store.GetCaseAsync(id))!;
        Assert.Equal(ThreatVerdict.Malicious, updated.Verdict);
        Assert.Equal("VirusTotal", Assert.Single(updated.CyberbroReport!.EngineResults).EngineName);
        Assert.Equal(
            ["Looked up 198[.]51[.]100[.]7: Malicious", "Looked up indicators: the lookup did not finish"],
            updated.Activity!.Select(a => a.Summary));
        Assert.All(updated.Activity!, a => Assert.Equal("ana@corp.local", a.Actor));

        Assert.Equal(HttpStatusCode.NotFound, await LookUpAsync(client, "CASE-MISSING"));
        Assert.Equal(2, lookups.Count);
    }

    [Fact]
    public async Task LinkInspectionForACase_AddsTheResultToTheCase()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var id = await SeedAsync("Link");

        for (var i = 0; i < 2; i++)
        {
            using var response = await client.PostAsJsonAsync(
                "/api/v1/inspect/url", new InspectUrlRequest("http://127.0.0.1/admin", id), NineLivesJsonContext.Default.InspectUrlRequest);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        var updated = (await Store.GetCaseAsync(id))!;
        Assert.Equal("http://127.0.0.1/admin", Assert.Single(updated.PhishingInspections).OriginalUrl);
        Assert.StartsWith("Inspected hxxp://127[.]0[.]0[.]1/admin: ", updated.Activity![^1].Summary);
    }

    [Fact]
    public async Task LaterCheck_NeverMakesACaseLookBetterThanItIs()
    {
        var workflow = _factory.Services.GetRequiredService<IDetonationWorkflowService>();
        var analyst = new AuthenticatedPrincipal("a", "a", "ana@corp.local", [NineLivesRoles.SocAnalyst], "Test", "s", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(1));
        PhishingInspectionResult Inspection(ThreatVerdict verdict, int risk, int http) => new(
            "https://phish.example/", null, [], [], null, null, null, null, false, http, [], risk, verdict, DateTimeOffset.UtcNow);
        CyberbroAnalysisReport Lookup(string indicator) => CyberbroAnalysisReport.FromResults(
            "a", [indicator], [new("virustotal", indicator, "completed", ThreatVerdict.Benign, "0/90")], DateTimeOffset.UtcNow);

        // The phishing page has been taken down since
        var id = await SeedAsync("Phish");
        await workflow.AddCheckToCaseAsync(id, analyst, inspection: Inspection(ThreatVerdict.Malicious, 90, 200));
        var updated = await workflow.AddCheckToCaseAsync(id, analyst, inspection: Inspection(ThreatVerdict.Unknown, 0, 0));
        Assert.Equal((ThreatVerdict.Malicious, 90), (updated!.Verdict, Assert.Single(updated.PhishingInspections).RiskScore));
        Assert.EndsWith(": Unknown", updated.Activity![^1].Summary);

        // A link to a file leaves the file with the case, once
        id = await SeedAsync("Download");
        var file = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("run.ps1", "vssadmin delete shadows /all /quiet"u8) with { ContainedIn = "https://phish.example/" };
        for (var i = 0; i < 2; i++)
        {
            updated = await workflow.AddCheckToCaseAsync(id, analyst, inspection: Inspection(ThreatVerdict.Malicious, 60, 200) with { Download = file });
        }

        Assert.Equal("run.ps1", Assert.Single(updated!.ArtifactAnalyses).FileName);
        Assert.Null(Assert.Single(updated.PhishingInspections).Download);
        Assert.Contains(updated.ExtractedIocs, i => i.Value == file.Sha256);

        // One harmless link out of two
        id = await SeedAsync("Two links", ThreatVerdict.Unknown);
        await Store.UpdateCaseAsync(id, c => c with { ExtractedIocs = [new(IocType.Url, "https://phish.example/", ""), new(IocType.Url, "https://other.example/", "")] });
        updated = await workflow.AddCheckToCaseAsync(id, analyst, inspection: Inspection(ThreatVerdict.Benign, 0, 200));
        Assert.Equal(ThreatVerdict.Unknown, updated!.Verdict);
        updated = await workflow.AddCheckToCaseAsync(id, analyst, inspection: Inspection(ThreatVerdict.Benign, 0, 200) with { OriginalUrl = "https://other.example/" });
        Assert.Equal(ThreatVerdict.Benign, updated!.Verdict);

        // One harmless indicator out of two
        id = await SeedAsync("Two indicators");
        await Store.UpdateCaseAsync(id, c => c with { ExtractedIocs = [.. c.ExtractedIocs, new(IocType.Domain, "cdn.example", "cdn[.]example"), new(IocType.Cve, "CVE-2026-1", "CVE-2026-1")] });
        updated = await workflow.AddCheckToCaseAsync(id, analyst, lookup: Lookup("cdn.example"));
        Assert.Equal((ThreatVerdict.Unknown, 1), (updated!.Verdict, updated.CyberbroReport!.SkippedIndicatorCount));
        updated = await workflow.AddCheckToCaseAsync(id, analyst, lookup: Lookup("seed.example"));
        Assert.Equal((ThreatVerdict.Benign, 0), (updated!.Verdict, updated.CyberbroReport!.SkippedIndicatorCount));
    }

    private static async Task<HttpStatusCode> LookUpAsync(HttpClient client, string caseId)
    {
        using var response = await client.PostAsJsonAsync(
            "/api/v1/enrich/cyberbro", new EnrichIocsRequest("198.51.100.7", caseId), NineLivesJsonContext.Default.EnrichIocsRequest);
        return response.StatusCode;
    }

    private sealed class FakeLookups : ICyberbroClient
    {
        public bool Completed { get; set; } = true;
        public int Count { get; private set; }

        public Task<CyberbroAnalysisReport> AnalyzeAsync(string rawText, IReadOnlyList<string>? engines = null, CancellationToken ct = default)
        {
            Count++;
            return Task.FromResult(Completed
                ? CyberbroAnalysisReport.FromResults("a1", [rawText], [new("VirusTotal", rawText, "completed", ThreatVerdict.Malicious, "9/90")], DateTimeOffset.UtcNow)
                : new CyberbroAnalysisReport(string.Empty, Completed: false, [], [], 0, 0, DateTimeOffset.UtcNow, "timeout"));
        }
    }

    [Fact]
    public async Task Search_FindsTitlesInAnyLanguage()
    {
        var id = await SeedAsync("ÜBERWEISUNG prüfen");

        Assert.Equal(id, Assert.Single((await Store.QueryCasesAsync(new CaseQuery(Search: "ÜBERWEISUNG"))).Cases).CaseId);
        Assert.Equal(id, Assert.Single((await Store.QueryCasesAsync(new CaseQuery(Search: "prüfen"))).Cases).CaseId);
    }

    /// <summary>"Have we seen this before?" is asked about closed cases, too.</summary>
    [Fact]
    public async Task Search_SaysWhatTheOtherFiltersHide_AndShowsTheExactIndicatorFirst()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var part = await CreateAsync(client, "Part", "https://other-files.garden-club.org/a");
        var exact = await CreateAsync(client, "Exact", "https://files.garden-club.org/a");
        await CreateAsync(client, "Later part", "https://my-files.garden-club.org/a");
        await PatchAsync(client, part, new(CaseStatus.Closed, Classification: CaseClassification.TruePositive, Comment: "Blocked."));

        var active = await GetQueueAsync(client, "status=active&q=files[.]garden-club[.]org");
        var all = await GetQueueAsync(client, "status=all&q=files.garden-club.org");

        Assert.Equal((2, 1), (active.Total, active.MatchesElsewhere));
        Assert.Equal((3, 0), (all.Total, all.MatchesElsewhere));
        Assert.Equal((exact, "files.garden-club.org"), (all.Cases[0].CaseId, all.Cases[0].MatchedIndicator));
        Assert.Equal(CaseClassification.TruePositive, all.Cases.Single(c => c.CaseId == part).Classification);
        Assert.Equal([part], (await GetQueueAsync(client, "status=Closed&classification=TruePositive")).Cases.Select(c => c.CaseId));
        Assert.Empty((await GetQueueAsync(client, "status=Closed&classification=FalsePositive")).Cases);
    }

    [Fact]
    public async Task NextShift_SeesWhatChangedAndTheLatestNote()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var id = await SeedAsync("Payroll lure");
        await PatchAsync(client, id, new(Comment: "First."));
        await PatchAsync(client, id, new(Comment: $"Call the user back. {new string('a', 1000)}"));
        await PatchAsync(client, id, new(Severity: "Low"));

        var changed = Assert.Single((await GetQueueAsync(client, "changedWithinHours=12")).Cases);

        Assert.StartsWith("Call the user back.", changed.LastNote);
        Assert.InRange(changed.LastNote!.Length, 100, 300);
        Assert.Empty((await Store.QueryCasesAsync(new CaseQuery { ChangedSince = DateTimeOffset.UtcNow.AddMinutes(1) })).Cases);
    }

    [Fact]
    public async Task People_AreThoseWhoSignedInOrWorkedOnACase()
    {
        using var ana = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        using var viewer = await SignInAsync("Tom@corp.local", NineLivesRoles.SocViewer);
        await PatchAsync(ana, await SeedAsync("a"), new(AssignedTo: "typo@corp.local"));

        using var response = await ana.GetAsync("/api/v1/cases/people");
        using var refused = await viewer.GetAsync("/api/v1/cases/people");

        Assert.Equal(["ana@corp.local", "Tom@corp.local"], await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.IReadOnlyListString));
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
    }

    [Fact]
    public async Task RelatedCases_ShareAFileOrAnIndicatorThatSaysSomething()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var id = await CreateAsync(client, "New", "https://files.garden-club.org/Ab https://www.microsoft.com/ 192.168.1.1");
        var same = await CreateAsync(client, "Same link", "https://files.garden-club.org/Ab");
        var capitals = await CreateAsync(client, "Same site", "https://files.garden-club.org/aB");
        await CreateAsync(client, "Only what everybody has", "https://www.microsoft.com/ 192.168.1.1");
        var first = await UploadAsync(client, "plan.txt", "The plan of the garden");
        var second = await UploadAsync(client, "copy.txt", "The plan of the garden");

        var related = await GetRelatedAsync(client, id);
        var files = await GetRelatedAsync(client, second);

        Assert.Equal([same, capitals], related.Cases.Select(r => r.CaseId));
        Assert.Contains("https://files.garden-club.org/Ab", related.Cases[0].SharedIndicators);
        Assert.Equal(["files.garden-club.org"], related.Cases[1].SharedIndicators);
        Assert.Equal(first, Assert.Single(files.Cases).CaseId);
        Assert.Equal((1, 0, 1), (files.Cases[0].SharedFiles.Count, files.Cases[0].SharedIndicators.Count, files.Cases[0].SharedCount));
        using var missing = await client.GetAsync("/api/v1/cases/CASE-0/related");
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
    }

    private static async Task<string> CreateAsync(HttpClient client, string title, string text)
    {
        using var response = await client.PostAsJsonAsync("/api/v1/cases", new CreateCaseRequest(title, text, null, null, RunCyberbro: false, RunPhishingInspection: false), NineLivesJsonContext.Default.CreateCaseRequest);
        return (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!.CaseId;
    }

    private static async Task<string> UploadAsync(HttpClient client, string name, string text)
    {
        using var response = await client.PostAsJsonAsync(
            "/api/v1/artifacts/analyze", new AnalyzeSampleRequest(name, System.Text.Encoding.UTF8.GetBytes(text), RunCyberbroHashLookup: false, RunPhishingInspection: false), NineLivesJsonContext.Default.AnalyzeSampleRequest);
        return (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!.CaseId!;
    }

    private static async Task<CaseQueueResponse> GetQueueAsync(HttpClient client, string query) =>
        (await client.GetFromJsonAsync($"/api/v1/cases/queue?{query}", NineLivesJsonContext.Default.CaseQueueResponse))!;

    /// <summary>In a large wave, the case with the same file is the one that counts, however many newer ones share a link.</summary>
    [Fact]
    public async Task RelatedCases_OfALargeWave_AreCountedAndTheSameFileComesFirst()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var links = string.Join('\n', Enumerable.Range(0, 120).Select(i => $"https://files.garden-club.org/{i}"));
        var older = await UploadAsync(client, "plan.txt", links);
        for (var i = 0; i < 25; i++)
        {
            await CreateAsync(client, $"Wave {i}", links);
        }

        var related = await GetRelatedAsync(client, await UploadAsync(client, "copy.txt", links));

        Assert.Equal((26, 20, older), (related.Total, related.Cases.Count, related.Cases[0].CaseId));
        Assert.Equal("plan.txt", Assert.Single(related.Cases[0].SharedFiles));
        Assert.All(related.Cases.Skip(1), c => Assert.Equal((121, 5), (c.SharedCount, c.SharedIndicators.Count)));
    }

    /// <summary>Nobody should learn by chance that a decision was corrected or a case has a new owner.</summary>
    [Fact]
    public async Task Changes_AreThoseOfOthersInCasesOfMine()
    {
        using var ana = await SignInAsync("Ana@corp.local", NineLivesRoles.SocAnalyst);
        using var ben = await SignInAsync("ben@corp.local", NineLivesRoles.SocAnalyst);
        var (corrected, given, answered, foreign, old) = (await SeedAsync("corrected"), await SeedAsync("given"), await SeedAsync("answered"), await SeedAsync("foreign"), await SeedAsync("old"));
        await PatchAsync(ana, corrected, new(CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "Newsletter"));
        await PatchAsync(ben, corrected, new(CaseStatus.Closed, Classification: CaseClassification.TruePositive, Comment: "It asks for a password"));
        await PatchAsync(ben, answered, new(AssignedTo: "ana@corp.local"));
        await PatchAsync(ana, answered, new(Comment: "Thank you"));
        await PatchAsync(ben, foreign, new(Comment: "Mine"));
        await PatchAsync(ana, foreign, new(Comment: "Only a hint"));
        await PatchAsync(ben, foreign, new(Comment: "Thanks"));
        await Store.UpdateCaseAsync(old, c => c with { AssignedTo = "ana@corp.local", Activity = [new CaseActivity(DateTimeOffset.UtcNow.AddDays(-15), "ben@corp.local", "Assigned to ana@corp.local")] });
        await PatchAsync(ben, given, new(AssignedTo: "ana@corp.local"));

        var changes = (await ana.GetFromJsonAsync("/api/v1/cases/changes", NineLivesJsonContext.Default.IReadOnlyListCaseChange))!;

        Assert.Equal([(given, "ben@corp.local", "Assigned to ana@corp.local"), (corrected, "ben@corp.local", "Closed as TruePositive")], changes.Select(c => (c.CaseId, c.Actor, c.Summary)));
        Assert.Empty((await ben.GetFromJsonAsync("/api/v1/cases/changes", NineLivesJsonContext.Default.IReadOnlyListCaseChange))!);
    }

    /// <summary>One line for each entry of the history: who did what.</summary>
    [Theory]
    [InlineData("lead: Assigned to Ana", "ana", "Assigned to Ana")]
    [InlineData("lead: Assigned to ana|ben: Assigned to ben|ben: Added a note|ben: Closed as TruePositive", "ben", "Assigned to ben")]
    [InlineData("lead: Assigned to ana|lead: Cleared the assignee", null, "Cleared the assignee")]
    [InlineData("lead: Assigned to ana|ben: Assigned to ben|ana: Added a note|ben: Added a note", "ben", null)]
    [InlineData("ana: Assigned to ana|ana: Started the investigation|ben: Assigned to ben", "ben", "Assigned to ben")]
    [InlineData("ana: Closed as FalsePositive|ben: Added a note", "ben", null)]
    [InlineData("ana: Closed as FalsePositive|ben: Reopened the case", null, "Reopened the case")]
    [InlineData("ana: Closed as FalsePositive|ben: Reopened the case|ben: Closed as TruePositive|ben: Added a note", "ben", "Closed as TruePositive")]
    [InlineData("ana: Added a note|ben: Closed as TruePositive", "ben", null)]
    [InlineData("ben: Added a note|ana: Added a note", "ana", null)]
    [InlineData("ben: Added a note|soar: Blocked 1 of 1 indicators in Defender", "ana", "Blocked 1 of 1 indicators in Defender")]
    [InlineData("ben: Added a note|ben: Opened an isolated Firefox|ben: Burned an isolated Firefox", "ana", "Added a note")]
    [InlineData("ben: Started an isolated Firefox|ben: Burned an isolated Firefox", "ana", "Burned an isolated Firefox")]
    [InlineData("ana: Assigned to ana|ana: Assigned to ben|ben: Assigned to carl", "carl", null)]
    [InlineData("ana: Assigned to ana|ana: Cleared the assignee|ben: Assigned to ben", "ben", null)]
    [InlineData("", "ana", null)]
    public void Change_IsWhatConcernsThePerson(string history, string? assignedTo, string? expected)
    {
        var at = DateTimeOffset.UtcNow;
        CaseActivity[] activity = [.. history.Split('|', StringSplitOptions.RemoveEmptyEntries).Select(e => e.Split(": ")).Select((e, i) => new CaseActivity(at.AddMinutes(i), e[0], e[1]))];

        Assert.Equal(expected, CaseChange.For("ana", "CASE", "Title", assignedTo, activity)?.Summary);
    }

    /// <summary>People remember who had the case and one word of its title.</summary>
    [Theory]
    [InlineData("hana mailbox", "both")]
    [InlineData("MAILBOX  Hana", "both")]
    [InlineData("hana almost needle.example.org", "both")]
    [InlineData("hana übersicht", "umlaut")]
    [InlineData("mailbox is", "both", "phrase")]
    [InlineData("hana nothing")]
    public async Task Search_FindsWordsThatAreInDifferentPlaces(string typed, params string[] expected)
    {
        using var viewer = await SignInAsync("lead@corp.local", NineLivesRoles.SocViewer);
        async Task CaseAsync(string id, string title, string person) =>
            await Store.SaveCaseAsync(NewCase(id, title, ThreatVerdict.Unknown, id == "both" ? "needle.example.org" : "other.example.org", null) with { AssignedTo = person });
        await CaseAsync("both", "Your mailbox is almost full", "hana@corp.local");
        await CaseAsync("phrase", "The mailbox is empty", "ben@corp.local");
        await CaseAsync("umlaut", "Rechnung Übersicht", "hana@corp.local");

        var queue = await GetQueueAsync(viewer, $"q={Uri.EscapeDataString(typed)}");

        Assert.Equal(expected.Order(), queue.Cases.Select(c => c.CaseId).Order());
        Assert.Equal(expected.Length, queue.Total);
    }

    [Theory]
    [InlineData(ThreatVerdict.Unknown, 0, false)]
    [InlineData(ThreatVerdict.Unknown, 15, true)]
    [InlineData(ThreatVerdict.Benign, 0, true)]
    public async Task RiskAvailability_RetainsTheApiNumberButLabelsPlaceholders(ThreatVerdict verdict, int score, bool available)
    {
        using var viewer = await SignInAsync("lead@corp.local", NineLivesRoles.SocViewer);
        var item = NewCase("CASE-1", "Sample", verdict, "file.example", null) with
        {
            RiskScore = score,
            Status = CaseStatus.Closed,
            Resolution = new CaseResolution(CaseClassification.Undetermined, "Needs review", "ana@corp.local", DateTimeOffset.UtcNow)
            {
                Verdict = verdict,
                RiskScore = score
            }
        };
        await Store.SaveCaseAsync(item);
        using var json = JsonDocument.Parse(await viewer.GetStringAsync("/api/v1/cases/CASE-1"));
        var root = json.RootElement;
        Assert.Equal(score, root.GetProperty("riskScore").GetInt32());
        Assert.Equal(available, root.GetProperty("riskScoreAvailable").GetBoolean());
        Assert.Equal(available, root.GetProperty("resolution").GetProperty("riskScoreAvailable").GetBoolean());
        using var queue = JsonDocument.Parse(await viewer.GetStringAsync("/api/v1/cases/queue?status=all"));
        Assert.Equal(available, queue.RootElement.GetProperty("cases")[0].GetProperty("riskScoreAvailable").GetBoolean());
        var table = (await viewer.GetStringAsync("/api/v1/cases/export.csv?status=all")).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.EndsWith(",Risk score available", table[0]);
        var row = table[1].Split(',');
        Assert.Equal(available ? score.ToString(CultureInfo.InvariantCulture) : "", row[7]);
        Assert.Equal(available ? "yes" : "no", row[^1]);
        var report = await viewer.GetStringAsync("/api/v1/cases/CASE-1/export/report");
        Assert.Contains(available ? $"risk {score} of 100" : "Unknown, risk unavailable", report);
    }

    [Fact]
    public async Task QueueLimit_DoesNotReduceThePeriodOrCsv()
    {
        using var viewer = await SignInAsync("lead@corp.local", NineLivesRoles.SocViewer);
        var start = new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero);
        for (var i = 0; i < 201; i++)
        {
            await Store.SaveCaseAsync(NewCase($"CASE-{i}", "Sample", ThreatVerdict.Unknown, "file.example", null) with { CreatedAtUtc = start.AddMinutes(i) });
        }

        var queue = await GetQueueAsync(viewer, "limit=200&status=all");
        Assert.Equal(201, queue.Total);
        Assert.Equal(200, queue.Cases.Count);
        var report = await viewer.GetFromJsonAsync("/api/v1/reports/period?from=2026-11-01&before=2026-11-02", NineLivesJsonContext.Default.PeriodReport);
        Assert.Equal(201, report!.Received);
        var csv = await viewer.GetStringAsync("/api/v1/cases/export.csv?status=all");
        Assert.Equal(202, csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries).Length);
    }

    [Fact]
    public async Task PeriodReport_RepliesFollowArrivalEvenWhenClosureIsInAnotherMonth()
    {
        using var viewer = await SignInAsync("lead@corp.local", NineLivesRoles.SocViewer);
        var midnight = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        foreach (var id in new[] { "before", "answered", "after" })
        {
            await Store.SaveCaseAsync(NewCase(id, id, ThreatVerdict.Unknown, "mail.example", null) with
            {
                CreatedAtUtc = id == "after" ? midnight : midnight.AddSeconds(-1),
                Status = CaseStatus.Closed,
                Reporter = new CaseReporter(id, false, null),
                ReporterAnswer = id == "answered" ? new ReporterAnswer("ana", midnight.AddHours(2)) : null,
                Resolution = new CaseResolution(CaseClassification.FalsePositive, "Reviewed", "ana", midnight.AddHours(1))
            });
        }

        var report = (await viewer.GetFromJsonAsync("/api/v1/reports/period?from=2026-11-01&before=2026-12-01", NineLivesJsonContext.Default.PeriodReport))!;
        Assert.Equal((2, 2, 1, 0), (report.Received, report.FirstCloseCount, report.RepliesDue, report.UnassignedOpen));
        var csv = await viewer.GetStringAsync("/api/v1/cases/export.csv?status=Closed&needsFollowUp=reply&createdFrom=2026-11-01&createdBefore=2026-12-01");
        Assert.Contains("before,before,", csv, StringComparison.Ordinal);
        Assert.DoesNotContain("after,after,", csv, StringComparison.Ordinal);
        Assert.DoesNotContain("answered,answered,", csv, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PeriodReport_CountsWhatCameInAndTheTimeBefore()
    {
        using var viewer = await SignInAsync("lead@corp.local", NineLivesRoles.SocViewer);
        async Task CaseAsync(string id, DateTimeOffset created, CaseClassification? outcome) => await Store.SaveCaseAsync(NewCase(id, id, ThreatVerdict.Unknown, $"{id}.example.org", null) with
        {
            CreatedAtUtc = created,
            Status = outcome is null ? CaseStatus.Open : CaseStatus.Closed,
            Resolution = outcome is { } classification ? new CaseResolution(classification, "x", "ana@corp.local", created.AddHours(4)) : null
        });
        var start = new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero);
        await CaseAsync("a", start.AddHours(1), CaseClassification.TruePositive);
        await CaseAsync("b", start.AddDays(29).AddHours(23), null);
        await CaseAsync("later", start.AddDays(30), null);
        await CaseAsync("earlier", start.AddDays(-30).AddHours(1), CaseClassification.TruePositive);
        await CaseAsync("long ago", start.AddDays(-31), null);

        var report = (await viewer.GetFromJsonAsync("/api/v1/reports/period?from=2026-11-01&before=2026-12-01", NineLivesJsonContext.Default.PeriodReport))!;

        Assert.Equal((2, 1, 1, 4d), (report.Received, report.Outcomes.TruePositive, report.Outcomes.Open, report.HoursToClose));
        Assert.Equal(new PeriodTotals(1, 1, null, 4), report.Before);
        Assert.Null(report.CasesAreDeletedAfterDays);
    }

    [Theory]
    [InlineData("")]
    [InlineData("?from=2026-11-01")]
    [InlineData("?from=2026-11-01&before=2026-11-01")]
    [InlineData("?from=2026-12-01&before=2026-11-01")]
    [InlineData("?from=2026-01-01&before=2027-01-03")]
    [InlineData("?from=01.11.2026&before=2026-12-01")]
    [InlineData("?from=0001-01-01&before=0001-02-01")]
    [InlineData("?from=2026-11-01&before=2026-12-01&person=ana")]
    public async Task PeriodReport_NeedsAPeriod(string query)
    {
        using var viewer = await SignInAsync("lead@corp.local", NineLivesRoles.SocViewer);

        using var refused = await viewer.GetAsync($"/api/v1/reports/period{query}");

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
    }

    /// <summary>The list of a lead is some minutes old when they share out what is in it.</summary>
    [Fact]
    public async Task AssigningSeveral_LeavesWhatSomebodyHasTakenOrClosed()
    {
        using var lead = await SignInAsync("lead@corp.local", NineLivesRoles.SocAnalyst);
        string[] ids = [await SeedAsync("free"), await SeedAsync("mine"), await SeedAsync("taken"), await SeedAsync("closed")];
        await PatchAsync(lead, ids[1], new(AssignedTo: "Lead@corp.local"));
        await PatchAsync(lead, ids[2], new(AssignedTo: "tom@corp.local"));
        await PatchAsync(lead, ids[3], new(CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "Newsletter"));
        CaseOwner[] listed = [new(ids[0]), new(ids[1], "lead@corp.local"), new(ids[2]), new(ids[3]), new("CASE-0"), new(ids[0], "nobody")];

        using var response = await lead.PostAsJsonAsync("/api/v1/cases/assign", new AssignCasesRequest(" chloe@corp.local ", listed), NineLivesJsonContext.Default.AssignCasesRequest);

        var result = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.AssignedCases))!;
        Assert.Equal(ids[..2], result.Assigned);
        Assert.Equal([ids[2], ids[3], "CASE-0"], result.Left);
        var cases = new List<InvestigationCase>();
        foreach (var id in ids)
        {
            cases.Add((await Store.GetCaseAsync(id))!);
        }

        Assert.Equal(["chloe@corp.local", "chloe@corp.local", "tom@corp.local", null], cases.Select(c => c.AssignedTo));

        // Nobody has opened the first one yet, and the ledger names the lead for each
        Assert.Equal([false, true], cases.Take(2).Select(c => c.FirstLookUtc is not null));
        var entries = (await Store.SearchAuditAsync(new AuditQuery(Search: "chloe@corp.local"))).Entries;
        Assert.Equal([(ids[1], "lead@corp.local"), (ids[0], "lead@corp.local")], entries.Select(e => (e.ResourceId, e.Actor)));
    }

    [Theory]
    [InlineData("""{"cases":[{"caseId":"a"}]}""")]
    [InlineData("""{"assignedTo":"ana@corp.local","cases":[]}""")]
    [InlineData("""{"assignedTo":"ana@corp.local"}""")]
    [InlineData("""{"assignedTo":"ana@corp.local","cases":[null]}""")]
    [InlineData("""{"assignedTo":"a\nb","cases":[{"caseId":"a"}]}""")]
    public async Task AssigningSeveral_NeedsAnAssigneeAndCases(string body)
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        using var viewer = await SignInAsync("lead@corp.local", NineLivesRoles.SocViewer);
        static StringContent Json(string text) => new(text, System.Text.Encoding.UTF8, "application/json");

        using var refused = await client.PostAsync("/api/v1/cases/assign", Json(body));
        using var forbidden = await viewer.PostAsync("/api/v1/cases/assign", Json("""{"assignedTo":"ana@corp.local","cases":[{"caseId":"a"}]}"""));

        Assert.Equal((HttpStatusCode.BadRequest, HttpStatusCode.Forbidden), (refused.StatusCode, forbidden.StatusCode));
    }

    /// <summary>Another case can mention this one, for example because both were closed together.</summary>
    [Fact]
    public async Task ExportedReport_HasTheLedgerEntriesOfItsCaseOnly()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var id = await UploadAsync(client, "plan.txt", "The plan of the garden");
        for (var i = 0; i < 500; i++)
        {
            await Store.AppendAuditAsync(new LedgerEntry(new AuditActor("reader", "", "", ""), "case.read", "InvestigationCase", id, "Success", new()));
        }
        await PatchAsync(client, id, new(CaseStatus.Closed, Classification: CaseClassification.TruePositive, Comment: "Real."));
        await PatchAsync(client, await SeedAsync("other"), new(Comment: $"Like {id}"));

        var report = await client.GetStringAsync($"/api/v1/cases/{id}/export/report");
        var shared = await client.GetStringAsync($"/api/v1/cases/{id}/export/report?notes=false");

        var ledger = report.Split("<h2>Entries in the audit ledger</h2>")[1].Split("</table>")[0];
        Assert.Equal(
            ["sample.analyze", "case.update\nstatus: Closed, classification: TruePositive", "case.export.report"],
            System.Text.RegularExpressions.Regex.Matches(ledger, "<td>ana@corp.local</td><td>([^<]+)</td>").Select(m => m.Groups[1].Value));
        Assert.DoesNotContain("case.read", ledger);
        Assert.Contains("Closed as true positive\nReal.", report);
        Assert.DoesNotContain("Entries in the audit ledger", shared);
    }

    /// <summary>Each copy of an email can have its own link and attachment, but its sender and its subject stay the same.</summary>
    [Fact]
    public async Task RelatedCases_HaveAnEmailOfTheSameSenderWithTheSameSubject()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var longSubject = $"Rechnung Ä {new string('a', 800)} B";
        async Task<string> ReceiveAsync(string from, string subject, string link) => await UploadAsync(client, "a.eml", $"From: {from}\nSubject: {subject}\nContent-Type: text/plain; charset=utf-8\n\nSee https://{link}/\n");
        var closed = await ReceiveAsync("Anna <Anna@mail.example>", "Your PLAN", "one.example");
        await PatchAsync(client, closed, new(CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "Known supplier"));
        await ReceiveAsync("Anna <anna@mail.example>", "Something else", "two.example");
        await ReceiveAsync("bo@mail.example", "Your plan", "three.example");
        var longer = await ReceiveAsync("bo@mail.example", longSubject, "four.example");

        var related = await GetRelatedAsync(client, await ReceiveAsync("Anna <anna@mail.example>", "Your plan", "five.example"));

        var other = Assert.Single(related.Cases);
        Assert.Equal((closed, true, 0, CaseClassification.FalsePositive, "Known supplier", 1), (other.CaseId, other.HasSameEmail, other.SharedCount, other.Classification, other.Finding, related.Total));
        Assert.Equal(longer, Assert.Single((await GetRelatedAsync(client, await ReceiveAsync("bo@mail.example", longSubject, "six.example"))).Cases).CaseId);
    }

    /// <summary>A bad email with one link of a genuine newsletter must not look as harmless as the newsletter.</summary>
    [Fact]
    public async Task RelatedCases_HaveTheSameEvidence_OnlyWhenNothingIsNew()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        async Task<string> CloseAsync(string id)
        {
            await PatchAsync(client, id, new(CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "Genuine"));
            return id;
        }

        async Task<bool?> IsSameAsync(string id, string closed) => (await GetRelatedAsync(client, id)).Cases.SingleOrDefault(c => c.CaseId == closed)?.HasSameEvidence;
        async Task<string> ReceiveAsync(string text, string from = "News <news@garden-club.org>") =>
            await UploadAsync(client, "a.eml", $"From: {from}\nSubject: News\nContent-Type: text/plain\n\n{text}\n");
        const string news = "Read https://news.garden-club.org/privacy today";
        var email = await CloseAsync(await ReceiveAsync(news));
        var link = await CloseAsync(await CreateAsync(client, "By hand", "https://plans.garden-club.org/a 9.9.9.8"));
        var file = await CloseAsync(await UploadAsync(client, "plan.txt", "The plan is at https://files.garden-club.org/plan"));

        Assert.Equal([true, false, false, false], new[]
        {
            await IsSameAsync(await ReceiveAsync(news), email), await IsSameAsync(await ReceiveAsync($"{news} and https://login.other.example.net/enter"), email),
            await IsSameAsync(await ReceiveAsync($"{news}. New bank details: 4711"), email), await IsSameAsync(await ReceiveAsync(news, "News <news@other-club.org>"), email)
        });
        Assert.Equal([true, false], new[] { await IsSameAsync(await CreateAsync(client, "Same", "https://plans.garden-club.org/a"), link), await IsSameAsync(await CreateAsync(client, "More", "https://plans.garden-club.org/a https://plans.garden-club.org/b"), link) });
        Assert.True(await IsSameAsync(await UploadAsync(client, "copy.txt", "The plan is at https://files.garden-club.org/plan"), file));
    }

    /// <summary>Phishing links have a parameter for each reader. On a shared platform, the parameter says whose page it is.</summary>
    [Theory]
    [InlineData("https://files.garden-club.org/Ab?for=ana", "https://files.garden-club.org/Ab?for=bo", true, true)]
    [InlineData("https://files.garden-club.org/Ab?for=ana", "https://files.garden-club.org/Ab#bo", true, true)]
    [InlineData("https://files.garden-club.org/Ab", "https://files.garden-club.org/Ab?for=bo", true, true)]
    [InlineData("https://files.garden-club.org/Ab?for=ana", "https://files.garden-club.org/aB?for=bo", true, false)]
    [InlineData("https://files.garden-club.org/Ab?for=ana", "https://files.garden-club.org/Abc?for=bo", true, false)]
    [InlineData("https://files.garden-club.org/?for=ana", "https://files.garden-club.org/?for=bo", true, false)]
    [InlineData("https://docs.google.com/forms/d/e/1FAIpQLSdK3jX/viewform?a=ana", "https://docs.google.com/forms/d/e/1FAIpQLSdK3jX/viewform?a=bo", false, false)]
    [InlineData("https://forms.office.com/Pages/ResponsePage.aspx?id=ana", "https://forms.office.com/Pages/ResponsePage.aspx?id=bo", false, false)]
    [InlineData("https://www.google.com/url?q=ana", "https://www.google.com/url?q=bo", false, false)]
    public async Task RelatedCases_CanHaveALinkWithOtherParameters(string link, string otherLink, bool isRelated, bool isSamePage)
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        await CreateAsync(client, "Other", otherLink);

        var related = await GetRelatedAsync(client, await CreateAsync(client, "New", link));

        Assert.Equal(isRelated, related.Cases.Count == 1);
        Assert.Equal(isSamePage ? [otherLink] : [], related.Cases.SelectMany(c => c.SamePages));
    }

    /// <summary>A case can have several emails, and the sender of one with the subject of another is no email that was in it.</summary>
    [Fact]
    public async Task RelatedCases_DoNotMixTheEmailsOfACase()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        static StaticArtifactAnalysisResult Email(string from, string subject) => new($"{from}.eml", 10, "", "", "", "Email", 4, false, [], [], [], 0, ThreatVerdict.Unknown, DateTimeOffset.UtcNow, new EmailSummary(from, null, subject, ""));
        await Store.SaveCaseAsync(NewCase("both", "Both", ThreatVerdict.Unknown, "one.example.org", null) with { ArtifactAnalyses = [Email("anna@mail.example", "Plan"), Email("bo@mail.example", "Bill")] });
        await Store.SaveCaseAsync(NewCase("mixed", "Mixed", ThreatVerdict.Unknown, "two.example.org", null) with { ArtifactAnalyses = [Email("anna@mail.example", "Bill")] });
        await Store.SaveCaseAsync(NewCase("same", "Same", ThreatVerdict.Unknown, "three.example.org", null) with { ArtifactAnalyses = [Email("Bo@mail.example", "bill")] });

        Assert.Empty((await GetRelatedAsync(client, "mixed")).Cases);
        Assert.Equal("both", Assert.Single((await GetRelatedAsync(client, "same")).Cases).CaseId);
    }

    /// <summary>The cases of an older version do not have the time of the first look, but their history has it.</summary>
    [Fact]
    public async Task FirstLook_OfAnOldCase_ComesFromItsHistory()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var created = DateTimeOffset.UtcNow.AddDays(-21);
        async Task<DateTimeOffset?> LookAsync(string id, params CaseActivity[] activity)
        {
            await Store.SaveCaseAsync(NewCase(id, id, ThreatVerdict.Unknown, $"{id}.example.org", null) with { CreatedAtUtc = created, Activity = activity });
            await PatchAsync(client, id, new(Comment: "Late"));
            return (await Store.GetCaseAsync(id))!.FirstLookUtc;
        }

        Assert.Equal(created.AddHours(2), await LookAsync(
            "old", new(created, "soar@automation.ninelives.local", "Added a note"), new(created.AddHours(1), "lead@corp.local", "Assigned to tom@corp.local"), new(created.AddHours(2), "tom@corp.local", "Closed as TruePositive")));
        Assert.Equal(created.AddHours(1), await LookAsync("taken", new CaseActivity(created.AddHours(1), "tom@corp.local", "Assigned to Tom@corp.local")));
        Assert.InRange((await LookAsync("new", new CaseActivity(created, "soar@automation.ninelives.local", "Finished automated triage")))!.Value, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow);
    }

    /// <summary>An outsider can send an email with hundreds of links in which each one begins like the next.</summary>
    [Fact]
    public async Task RelatedCases_AreNotSlowedDownByLinksThatContainEachOther()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        IReadOnlyList<ExtractedIoc> links = [.. Enumerable.Range(1, 500).Select(i => new ExtractedIoc(IocType.Url, $"https://files.garden-club.org/{new string('a', i)}", ""))];
        for (var i = 0; i < 60; i++)
        {
            await Store.SaveCaseAsync(NewCase($"wave{i}", "Wave", ThreatVerdict.Unknown, "x.example.org", null) with { ExtractedIocs = [.. links.Select(l => l with { Value = $"{l.Value}{i}" })] });
        }

        await Store.SaveCaseAsync(NewCase("new", "New", ThreatVerdict.Unknown, "x.example.org", null) with { ExtractedIocs = links });

        // The best of three, because a busy machine can stop for seconds
        var fastest = TimeSpan.MaxValue;
        for (var i = 0; i < 3; i++)
        {
            var watch = System.Diagnostics.Stopwatch.StartNew();
            Assert.Equal(0, (await GetRelatedAsync(client, "new")).Total);
            fastest = TimeSpan.FromTicks(Math.Min(fastest.Ticks, watch.ElapsedTicks * TimeSpan.TicksPerSecond / System.Diagnostics.Stopwatch.Frequency));
        }

        Assert.InRange(fastest.TotalSeconds, 0, 2);
    }

    private static async Task<RelatedCases> GetRelatedAsync(HttpClient client, string id) =>
        (await client.GetFromJsonAsync($"/api/v1/cases/{id}/related", NineLivesJsonContext.Default.RelatedCases))!;

    [Fact]
    public async Task UrgentOrder_KeepsUntouchedHighRiskCasesOnTop()
    {
        var low = await SeedAsync("low", risk: 10);
        var assigned = await SeedAsync("assigned", risk: 95);
        var high = await SeedAsync("high", risk: 80);
        await Store.UpdateCaseAsync(assigned, c => c with { AssignedTo = "ana@corp.local" });
        await Store.UpdateCaseAsync(low, c => c);
        var written = await SeedAsync("written", risk: 10);
        await Store.UpdateCaseAsync(written, c => c with { Severity = "Low", Reporter = new CaseReporter("Bo", true, "I have entered my password!") });

        var urgent = await Store.QueryCasesAsync(new CaseQuery(MostUrgentFirst: true));
        var recent = await Store.QueryCasesAsync(new CaseQuery());

        Assert.Equal([high, written, low, assigned], urgent.Cases.Select(c => c.CaseId));
        Assert.Equal([null, true, null, null], urgent.Cases.Select(c => c.IsReporterConfirmed));

        // What a person has decided comes before what was computed, in both directions
        await Store.UpdateCaseAsync(low, c => c with { Severity = "High", IsSeverityChosen = true });
        await Store.UpdateCaseAsync(high, c => c with { Severity = "Low", IsSeverityChosen = true });
        Assert.Equal([low, written, high, assigned], (await Store.QueryCasesAsync(new CaseQuery(MostUrgentFirst: true))).Cases.Select(c => c.CaseId));

        // A colleague who has written something comes before cases that are only suspicious, until somebody has answered
        var suspicious = await SeedAsync("suspicious", risk: 45);
        Assert.Equal([low, written, suspicious, high, assigned], (await Store.QueryCasesAsync(new CaseQuery(MostUrgentFirst: true))).Cases.Select(c => c.CaseId));
        await Store.UpdateCaseAsync(written, c => c with { ReporterAnswer = new ReporterAnswer("ana@corp.local", DateTimeOffset.UtcNow) });
        Assert.Equal([low, suspicious, written, high, assigned], (await Store.QueryCasesAsync(new CaseQuery(MostUrgentFirst: true))).Cases.Select(c => c.CaseId));
        await Store.UpdateCaseAsync(suspicious, c => c with { Status = CaseStatus.Closed, RiskScore = 0, AssignedTo = "ana@corp.local" });

        // An incident that Sentinel calls high must not sink below newsletters because nothing in it could be checked
        var incident = await SeedAsync("incident", risk: 0);
        await Store.UpdateCaseAsync(incident, c => c with { Severity = "High", Source = "MicrosoftSentinel" });
        Assert.Equal([low, incident, written, high, assigned, suspicious], (await Store.QueryCasesAsync(new CaseQuery(MostUrgentFirst: true))).Cases.Select(c => c.CaseId));
        Assert.Equal([written, low, assigned, high], recent.Cases.Select(c => c.CaseId));
    }

    [Theory]
    [InlineData("High", true)]
    [InlineData(null, null)]
    public async Task SeverityThatAPersonSendsWithANewCase_CountsAsTheirJudgement(string? severity, bool? isChosen)
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        using var created = await client.PostAsJsonAsync(
            "/api/v1/cases", new CreateCaseRequest("Impossible travel", "Sign-in from two countries", null, severity, false, false), NineLivesJsonContext.Default.CreateCaseRequest);

        var stored = await created.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase);

        Assert.Equal(isChosen, stored!.IsSeverityChosen);
    }

    /// <summary>Forty reports of one email must not push another one off the overview, in which somebody has entered a password.</summary>
    [Fact]
    public async Task OnePerEmail_LeavesRoomForEverythingElse()
    {
        for (var i = 0; i < 8; i++)
        {
            await SeedAsync("Reported email: Your plan", risk: 50 + i);
        }

        var asked = await SeedAsync("Reported email: Your plan", risk: 20);
        await Store.UpdateCaseAsync(asked, c => c with { Reporter = new CaseReporter("Bo", false, "Is this real?") });
        var (other, first, second) = (await SeedAsync("Reported email: Your bill", risk: 10), await SeedAsync("Incident", risk: 5), await SeedAsync("Incident", risk: 4));

        var page = await Store.QueryCasesAsync(new CaseQuery([CaseStatus.Open], MostUrgentFirst: true, Limit: 6) { OnePerEmail = true });

        Assert.Equal(12, page.Total);
        Assert.Equal([57, 20, 10, 5, 4], page.Cases.Select(c => c.RiskScore));
        Assert.Equal([asked, other, first, second], page.Cases.Skip(1).Select(c => c.CaseId));
        Assert.Equal([9, 9, null, null, null], page.Cases.Select(c => c.OpenReportCount));

        // Anybody can send a report with this subject, so it must not take the place of a colleague
        var colleagues = new List<string>();
        for (var i = 0; i < 4; i++)
        {
            colleagues.Add(await SeedAsync("Reported email: Your plan", risk: i));
            await Store.UpdateCaseAsync(colleagues[i], c => c with { Verdict = ThreatVerdict.Unknown, Reporter = new CaseReporter($"C{i}", true, "I have entered my password") });
        }

        await Store.UpdateCaseAsync(asked, c => c with { RiskScore = 99 });
        page = await Store.QueryCasesAsync(new CaseQuery([CaseStatus.Open], MostUrgentFirst: true, Limit: 6) { OnePerEmail = true });
        Assert.Equal([asked, colleagues[0], colleagues[1], colleagues[2]], page.Cases.Take(4).Select(c => c.CaseId));
        Assert.Equal([57, 10], page.Cases.Skip(4).Select(c => c.RiskScore));
    }

    [Fact]
    public async Task Queue_FiltersSearchesAndPagesAcrossEveryCase()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        for (var i = 0; i < 5; i++)
        {
            // Queue search includes case IDs. Keep the incident number out of every ID.
            var verdict = i < 3 ? ThreatVerdict.Malicious : ThreatVerdict.Benign;
            await Store.SaveCaseAsync(NewCase($"CASE-00000000000{i}", $"Campaign {i}", verdict, "seed.example", null));
        }

        const string special = "CASE-000000000005";
        await Store.SaveCaseAsync(NewCase(special, "O'Brien 100% \"quoted\"", ThreatVerdict.Suspicious, "login.evil-c2.net", 4242));
        await PatchAsync(client, special, new(Status: CaseStatus.InProgress, AssignedTo: "Ana@corp.local"));
        const string done = "CASE-000000000006";
        await Store.SaveCaseAsync(NewCase(done, "Finished", ThreatVerdict.Suspicious, "seed.example", null));
        await PatchAsync(client, done, new(CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "ok"));

        async Task<CaseQueueResponse> Queue(string query) =>
            (await client.GetFromJsonAsync($"/api/v1/cases/queue?{query}", NineLivesJsonContext.Default.CaseQueueResponse))!;
        async Task<string> OnlyMatch(string query) => Assert.Single((await Queue(query)).Cases).CaseId;

        Assert.Equal(7, (await Queue("status=all")).Total);
        Assert.Equal(6, (await Queue("status=active")).Total);
        Assert.Equal(done, await OnlyMatch("status=closed"));
        Assert.Equal(special, await OnlyMatch("assignedTo=me"));
        Assert.Equal(5, (await Queue("status=active&assignedTo=none")).Total);

        // Counts for the other verdicts stay visible while one is selected
        var malicious = await Queue("verdict=Malicious&q=campaign");
        Assert.Equal((3, 3, 2), (malicious.Total, malicious.VerdictCounts["Malicious"], malicious.VerdictCounts["Benign"]));

        foreach (var search in new[] { "o'brien 100%", "%", "\"QUOTED\"", "evil-c2", "login[.]evil-c2[.]net", "4242", special })
        {
            Assert.Equal(special, await OnlyMatch($"q={Uri.EscapeDataString(search)}"));
        }

        Assert.Empty((await Queue("q=" + Uri.EscapeDataString("' OR 1=1 --"))).Cases);

        var paged = new List<string>();
        for (var offset = 0; offset < 7; offset += 3)
        {
            paged.AddRange((await Queue($"status=all&limit=3&offset={offset}")).Cases.Select(c => c.CaseId));
        }

        Assert.Equal(7, paged.Distinct().Count());
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync("/api/v1/cases/queue?status=nonsense")).StatusCode);
    }

    [Fact]
    public void FalsePositive_IsNeverPresentedAsMaliciousElsewhere()
    {
        var policy = new IndicatorPolicy(new SsrfGuard(), Options.Create(new DefenderOptions()), Options.Create(new SentinelOptions()));
        var harmless = NewCase("CASE-1", "t", ThreatVerdict.Malicious, "evil-c2.net", null) with
        {
            Status = CaseStatus.Closed,
            Resolution = new CaseResolution(CaseClassification.FalsePositive, "Newsletter [link](http://x)", "ana@corp.local", DateTimeOffset.UtcNow)
        };

        Assert.False(harmless.AssertsMaliciousActivity);
        Assert.DoesNotContain("\"indicator\"", Encoding.UTF8.GetString(StixBundleBuilder.Build(harmless, policy)));
        var comment = SentinelSoarClient.BuildIncidentCommentMarkdown(harmless, null);
        Assert.Contains("**Closed as FalsePositive** by ana@corp.local: Newsletter", comment);
        Assert.DoesNotContain("[link]", comment);
    }

    /// <summary>For a report. The title comes from the sender of an email, and a spreadsheet runs formulas.</summary>
    [Fact]
    public async Task Queue_CanBeTakenAlongAsATable()
    {
        using var client = await SignInAsync("lead@corp.local", NineLivesRoles.SocViewer);
        var created = new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
        await Store.SaveCaseAsync(NewCase("CASE-1", "=HYPERLINK(\"https://evil.example\",\"Übersicht\")", ThreatVerdict.Malicious, "evil.example", null) with
        {
            CreatedAtUtc = created,
            Status = CaseStatus.Closed,
            Resolution = new CaseResolution(CaseClassification.TruePositive, "Blocked", "ana@corp.local", created.AddHours(2.5)) { Verdict = ThreatVerdict.Benign, RiskScore = 0 }
        });
        await Store.SaveCaseAsync(NewCase("CASE-2", "Plan", ThreatVerdict.Benign, "garden.example", null));

        using var response = await client.GetAsync("/api/v1/cases/export.csv?status=Closed");
        var bytes = await response.Content.ReadAsByteArrayAsync();
        var lines = Encoding.UTF8.GetString(bytes).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);

        Assert.Equal("text/csv", response.Content.Headers.ContentType!.MediaType);
        Assert.StartsWith("ninelives-cases-", response.Content.Headers.ContentDisposition!.FileName!.Trim('"'));
        Assert.Equal(Encoding.UTF8.Preamble.ToArray(), bytes[..3]);
        Assert.Equal(2, lines.Length);
        Assert.StartsWith("CASE-1,\"'=HYPERLINK(\"\"hxxps://evil[.]example\"\",\"\"Übersicht\"\")\",", lines[1]);
        Assert.Contains(",TruePositive,", lines[1]);
        Assert.Contains(",2026-12-01 10:30:00,ana@corp.local,Benign,2.5,", lines[1]);
        Assert.Contains(await Store.GetAuditEntriesAsync(50, 0), e => e.Action == "case.export" && e.Actor == "lead@corp.local");
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync("/api/v1/cases/export.csv?status=nonsense")).StatusCode);
        using var nobody = _factory.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.GetAsync("/api/v1/cases/export.csv")).StatusCode);
    }

    [Fact]
    public async Task Csv_PreservesShortFirstLookAndClosingTimes()
    {
        using var analyst = await SignInAsync("lead@office.example", NineLivesRoles.SocAnalyst);
        var id = await SeedAsync("Short review");
        await PatchAsync(analyst, id, new(Status: CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "Checked"));
        await Store.UpdateCaseAsync(id, c => c with
        {
            FirstLookUtc = c.CreatedAtUtc.AddSeconds(9),
            Resolution = c.Resolution! with { ClosedAtUtc = c.CreatedAtUtc.AddSeconds(19) }
        });

        var csv = await analyst.GetStringAsync("/api/v1/cases/export.csv?status=all");
        var lines = csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        var row = lines[0].Split(',').Zip(lines[1].Split(',')).ToDictionary(p => p.First, p => p.Second);
        Assert.Equal("0.0025", row["Hours until first look"]);
        Assert.Equal("0.005278", row["Hours until closed"]);
    }

    /// <summary>A colleague who corrects a decision weeks later must not make the month look slow, or hide who decided first.</summary>
    [Fact]
    public async Task CorrectedCase_KeepsItsFirstDecisionAndItsTimes()
    {
        using var hana = await SignInAsync("hana@corp.local", NineLivesRoles.SocAnalyst);
        using var lead = await SignInAsync("lead@corp.local", NineLivesRoles.SocAnalyst);
        var id = await SeedAsync("Reported email");
        var created = (await Store.QueryCasesAsync(new CaseQuery())).Cases.Single(c => c.CaseId == id).CreatedAtUtc;
        await PatchAsync(hana, id, new(AssignedTo: "hana@corp.local"));
        await PatchAsync(hana, id, new(Status: CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "Newsletter"));

        // Hana took two hours. The lead corrects it twice, once without opening it.
        await Store.UpdateCaseAsync(id, c => c with { FirstLookUtc = created.AddHours(1), Resolution = c.Resolution! with { ClosedAtUtc = created.AddHours(2) } });
        await PatchAsync(lead, id, new(Status: CaseStatus.Closed, Classification: CaseClassification.Undetermined, Comment: "Not sure"));
        await PatchAsync(lead, id, new(Status: CaseStatus.InProgress));
        await PatchAsync(lead, id, new(Status: CaseStatus.Closed, Classification: CaseClassification.TruePositive, Comment: "It was real"));

        async Task<CaseSummary?> FindAsync(DateTimeOffset? from, DateTimeOffset? before) => (await Store.QueryCasesAsync(new CaseQuery { ClosedFrom = from, ClosedBefore = before })).Cases.SingleOrDefault(c => c.CaseId == id);
        var summary = (await FindAsync(created, created.AddHours(3)))!;
        Assert.Equal((CaseClassification.FalsePositive, "hana@corp.local", created.AddHours(2)), (summary.FirstClassification, summary.FirstClosedBy, summary.FirstClosedAtUtc));
        Assert.Equal((CaseClassification.TruePositive, "lead@corp.local", 1, created.AddHours(1)), (summary.Classification, summary.ClosedBy, summary.ReopenCount, summary.FirstLookUtc));
        Assert.Equal((null, null), (await FindAsync(created.AddHours(3), null), await FindAsync(null, created.AddHours(2))));

        var table = (await lead.GetStringAsync($"/api/v1/cases/export.csv?status=all&closedFrom={Uri.EscapeDataString(created.ToString("O"))}")).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, table.Length);
        var row = table[0].Split(',').Zip(table[1].Split(',')).ToDictionary(p => p.First, p => p.Second);
        Assert.Equal(("2.0", "1.0", "hana@corp.local", "FalsePositive", "1", "TruePositive"), (row["Hours until closed"], row["Hours until first look"], row["First closed by"], row["First classification"], row["Times reopened"], row["Classification"]));
    }

    /// <summary>A lead shares out the work, and looks for what was forgotten.</summary>
    [Fact]
    public async Task Workload_SaysWhoHasHowManyAndWhatWaits()
    {
        using var viewer = await SignInAsync("lead@corp.local", NineLivesRoles.SocViewer);
        async Task CaseAsync(string id, string? person, CaseStatus status, int hoursOld) => await Store.SaveCaseAsync(
            NewCase(id, id, ThreatVerdict.Unknown, $"{id}.example.org", null) with { AssignedTo = person, Status = status, CreatedAtUtc = DateTimeOffset.UtcNow.AddHours(-hoursOld) });
        await CaseAsync("a", "chloe@corp.local", CaseStatus.InProgress, 1);
        await CaseAsync("b", "Chloe@corp.local", CaseStatus.Open, 50);
        await CaseAsync("c", "ben@corp.local", CaseStatus.Closed, 90);
        await CaseAsync("d", null, CaseStatus.Open, 30);
        await CaseAsync("e", null, CaseStatus.Open, 2);
        await CaseAsync("f", null, CaseStatus.Open, 1);

        var workload = (await viewer.GetFromJsonAsync("/api/v1/cases/workload", NineLivesJsonContext.Default.IReadOnlyListCaseWorkload))!;

        Assert.Equal([(null, 3, 3, 1), ("chloe@corp.local", 2, 1, 1)], workload.Select(w => (w.Person?.ToLowerInvariant(), w.Active, w.NotStarted, w.OverADay)));
        Assert.InRange((DateTimeOffset.UtcNow - workload[1].OldestCreatedAtUtc).TotalHours, 49.9, 50.1);
    }

    /// <summary>The night has written two notes, and the morning has brought thirty reports.</summary>
    [Fact]
    public async Task Handover_ShowsTheNotesFirst()
    {
        var noted = await SeedAsync("noted");
        await Store.UpdateCaseAsync(noted, c => c.WithActivity("night@corp.local", "Added a note", "Waiting for the answer of the bank"));
        var old = await SeedAsync("old");
        await Store.UpdateCaseAsync(old, c => c with { Activity = [new CaseActivity(DateTimeOffset.UtcNow.AddDays(-2), "a", "Added a note", "Long ago")] });
        var fresh = await SeedAsync("fresh");

        var handover = await Store.QueryCasesAsync(new CaseQuery { ChangedSince = DateTimeOffset.UtcNow.AddHours(-12) });

        Assert.Equal([noted, fresh, old], handover.Cases.Select(c => c.CaseId));
    }

    /// <summary>A playbook that assigns a case has not looked at it.</summary>
    [Fact]
    public async Task FirstLook_IsThatOfAPerson()
    {
        await using var factory = _factory.WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Security:ApiKeys:0:Name"] = "playbook",
            ["Security:ApiKeys:0:Secret"] = new string('k', 40),
            ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.SoarAutomation
        })));
        using var playbook = factory.CreateClient();
        playbook.DefaultRequestHeaders.Add("X-Api-Key", new string('k', 40));
        using var analyst = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst, factory);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        await store.SaveCaseAsync(NewCase("CASE-1", "Report", ThreatVerdict.Unknown, "x.example", null));

        await PatchAsync(playbook, "CASE-1", new(AssignedTo: "ana@corp.local"));
        var before = (await store.GetCaseAsync("CASE-1"))!.FirstLookUtc;
        await PatchAsync(analyst, "CASE-1", new(Comment: "Looking"));

        Assert.Null(before);
        Assert.NotNull((await store.GetCaseAsync("CASE-1"))!.FirstLookUtc);
    }

    /// <summary>An auditor asks who did what in a month, and must not get less without being told.</summary>
    [Fact]
    public async Task LedgerExport_HasTheEntriesOfTheChosenTime()
    {
        using var client = await SignInAsync("lead@corp.local", NineLivesRoles.SocAnalyst);
        await Store.AppendAuditAsync("=cmd", "SocAnalyst", "SAML2", "203.0.113.7", "test.entry", "Case", "CASE-1", "Success", """{"note":"a,b"}""");
        var (today, tomorrow) = (DateTimeOffset.UtcNow.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), DateTimeOffset.UtcNow.AddDays(1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));

        using var response = await client.GetAsync($"/api/v1/audit/export.csv?from={today}&before={tomorrow}&q=test.entry");
        var lines = (await response.Content.ReadAsStringAsync()).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);

        Assert.Equal((HttpStatusCode.OK, 2), (response.StatusCode, lines.Length));
        Assert.Contains(",'=cmd,SocAnalyst,SAML2,203.0.113.7,test.entry,Case,CASE-1,Success,\"{\"\"note\"\":\"\"a,b\"\"}\",", lines[1]);
        var entry = (await Store.GetAuditEntriesAsync(1))[0];
        Assert.Equal(("audit.export", "csv"), (entry.Action, entry.ResourceId));
        Assert.Contains($"from={today}", entry.DetailsJson);
        Assert.Single((await client.GetStringAsync($"/api/v1/audit/export.csv?from={tomorrow}")).Split("\r\n", StringSplitOptions.RemoveEmptyEntries));
        Assert.Contains("\"totalMatching\":0", await client.GetStringAsync($"/api/v1/audit?from={tomorrow}"));
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync("/api/v1/audit?from=31.12.2026")).StatusCode);
        foreach (var filter in new[] { $"from={today}", "q=x", "actor=x", "outcome=Success" })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync($"/api/v1/audit?afterSequenceId=0&{filter}")).StatusCode);
        }

        // An auditor needs no role that can change something. The name of the file leads to its entry, and names are readable.
        await Store.AppendAuditAsync(new LedgerEntry(AuditActor.System("test"), "test.name", "Case", "CASE-2", "Success", new() { ["name"] = "J\u00FCrgen <M\u00FCller>" }));
        using var viewer = await SignInAsync("viewer@corp.local", NineLivesRoles.SocViewer);
        using var file = await viewer.GetAsync("/api/v1/audit/export.csv?q=test.name");
        var number = (await Store.GetAuditEntriesAsync(1))[0].SequenceId;
        Assert.EndsWith($"-entry-{number}.csv", file.Content.Headers.ContentDisposition!.FileName!.Trim('"'), StringComparison.Ordinal);
        Assert.Contains("J\u00FCrgen <M\u00FCller>", await file.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Unknown", "0", "no")]
    [InlineData("Unknown", "15", "yes")]
    [InlineData("Benign", "0", "yes")]
    public async Task Ledger_CsvDistinguishesPlaceholderScoresWithoutRewritingEvidence(string verdict, string score, string available)
    {
        using var viewer = await SignInAsync("lead@corp.local", NineLivesRoles.SocViewer);
        var details = $$"""{"verdict":"{{verdict}}","riskScore":"{{score}}"}""";
        var entry = await Store.AppendAuditAsync("ana", "SocAnalyst", "SAML2", "local", "test.score", "Case", "CASE-1", "Success", details);
        var table = await viewer.GetStringAsync("/api/v1/audit/export.csv?q=test.score");
        Assert.EndsWith($",{entry.EntryHash},{available}", table.TrimEnd());
        Assert.Equal(details, (await Store.GetAuditEntriesAsync(1, entry.SequenceId - 1))[0].DetailsJson);
    }

    /// <summary>A search for a name also finds what others have done with it, and people whose name is part of another.</summary>
    [Fact]
    public async Task Ledger_ShowsWhatOnePersonHasDone()
    {
        using var client = await SignInAsync("lead@corp.local", NineLivesRoles.SocAnalyst);
        async Task Add(string actor, string details) => await Store.AppendAuditAsync(actor, "SocAnalyst", "SAML2", "203.0.113.7", "test.entry", "Case", "CASE-1", "Success", details);
        await Add("Ana@corp.local", "{}");
        await Add("juliana@corp.local", "{}");
        await Add("bob@corp.local", /*lang=json*/ "{\"assignedTo\":\"ana@corp.local\"}");

        using var found = JsonDocument.Parse(await client.GetStringAsync("/api/v1/audit?actor=ana@corp.local"));
        var table = await client.GetStringAsync("/api/v1/audit/export.csv?actor=ana@corp.local&q=test.entry");

        Assert.Equal(["Ana@corp.local"], found.RootElement.GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("actor").GetString()!));
        Assert.Equal(1, found.RootElement.GetProperty("totalMatching").GetInt64());
        Assert.Equal(2, table.Split("\r\n", StringSplitOptions.RemoveEmptyEntries).Length);
        Assert.Contains("\"totalMatching\":0", await client.GetStringAsync("/api/v1/audit?actor=corp.local"), StringComparison.Ordinal);
    }

    /// <summary>Only what is closed, and nothing without an entry in the ledger. The content must be gone from the file, too.</summary>
    [Fact]
    public async Task OldClosedCases_AreDeletedWhenTheOperatorAsksForIt()
    {
        var folder = Directory.CreateTempSubdirectory("ninelives-");
        var path = Path.Combine(folder.FullName, "nl.db");
        try
        {
            var clock = new Tomorrow(DateTimeOffset.UtcNow.AddDays(40));
            SqliteAuditAndCaseStore Open(int days) => new(
                Options.Create(new StorageOptions { SqliteConnectionString = $"Data Source={path};Pooling=False", AuditLogExportPath = string.Empty, DeleteClosedCasesAfterDays = days }), new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance);

            // A case is written anew with every change, and the earlier copies are only marked as free. Here, nobody has asked for the deletion yet.
            var old = NewCase("old", "garden-secret-old", ThreatVerdict.Benign, "old.example.org", null) with { RawInput = string.Join(' ', Enumerable.Range(0, 2000).Select(i => $"garden-secret-old-{i:D4}")) };
            using (var before = Open(days: 0))
            {
                await before.SaveCaseAsync(old);
                await before.UpdateCaseAsync("old", c => c.WithActivity("ana", "Note", "garden-secret-old-note"));
            }

            using (var store = Open(days: 30))
            {
                await store.UpdateCaseAsync("old", c => c.WithActivity("ana", "Another note") with { Status = CaseStatus.Closed });
                await store.SaveCaseAsync((await store.GetCaseAsync("old"))! with { UpdatedAtUtc = clock.GetUtcNow().AddDays(-31) });
                InvestigationCase Case(string id, CaseStatus status, int daysOld) =>
                    NewCase(id, $"garden-secret-{id}", ThreatVerdict.Benign, $"{id}.example.org", null) with { Status = status, UpdatedAtUtc = clock.GetUtcNow().AddDays(-daysOld) };
                static DefenderIndicatorBlock Block(int days) => new("x.example", IocType.Domain, true, "1", "Block", DateTimeOffset.UtcNow.AddDays(days), "a", DateTimeOffset.UtcNow);
                DetonationChamber Chamber(string id, string caseId, ChamberStatus status, int daysOld) =>
                    new(id, caseId, "x", "x", NekoBrowserProfile.Firefox, $"https://garden-secret-{id}.example.org/", null, 0, 0, "", "", "", status, "a", clock.GetUtcNow().AddDays(-daysOld), clock.GetUtcNow().AddDays(-daysOld));
                foreach (var stored in new[] { Case("open", CaseStatus.Open, 31), Case("new", CaseStatus.Closed, 29), Case("running", CaseStatus.Closed, 31), Case("blocked", CaseStatus.Closed, 31) with { DefenderBlocks = [Block(1)] }, Case("expired", CaseStatus.Closed, 31) with { DefenderBlocks = [Block(-1)] } })
                {
                    await store.SaveCaseAsync(stored);
                }

                foreach (var chamber in new[]
                {
                    Chamber("chm-old", "old", ChamberStatus.Burned, 32), Chamber("chm-alone", "CASE-CLEANROOM", ChamberStatus.Failed, 32), Chamber("chm-open", "open", ChamberStatus.Burned, 32),
                    Chamber("chm-running", "running", ChamberStatus.Terminating, 32), Chamber("chm-recent", "CASE-CLEANROOM", ChamberStatus.Burned, 1)
                })
                {
                    await store.SaveChamberAsync(chamber);
                }

                using var service = new CaseRetentionService(store, Options.Create(new StorageOptions()), clock, NullLogger<CaseRetentionService>.Instance);

                Assert.Equal(4, await service.DeleteOldCasesAsync(30, CancellationToken.None));
                Assert.Equal(0, await service.DeleteOldCasesAsync(30, CancellationToken.None));

                Assert.Equal(["blocked", "new", "open", "running"], (await store.QueryCasesAsync(new CaseQuery())).Cases.Select(c => c.CaseId).Order());
                Assert.Empty((await store.QueryCasesAsync(new CaseQuery { Search = "old.example.org" })).Cases);
                Assert.Equal(["chm-open", "chm-recent", "chm-running"], (await store.ListChambersAsync()).Select(c => c.ChamberId).Order());
                var entry = Assert.Single(await store.GetAuditEntriesAsync(10, 0));
                Assert.Equal(("system:case-retention", "case.delete"), (entry.Actor, entry.Action));
                Assert.Contains("\"caseCount\":\"2\"", entry.DetailsJson);
                Assert.Matches("\"cases\":\"(old, expired|expired, old)\"", entry.DetailsJson);
                Assert.True((await store.VerifyAuditChainAsync()).IsValid);
            }

            var content = string.Concat(Directory.GetFiles(folder.FullName).Select(file => Encoding.Latin1.GetString(File.ReadAllBytes(file))));
            Assert.Contains("garden-secret-open", content);
            Assert.DoesNotContain("garden-secret-old", content);
            Assert.DoesNotContain("garden-secret-chm-alone", content);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>A confidential file that was uploaded by mistake must be gone, also what earlier changes left in the file of the database.</summary>
    [Fact]
    public async Task SingleCase_IsDeletedForGood()
    {
        var folder = Directory.CreateTempSubdirectory("ninelives-");
        var path = Path.Combine(folder.FullName, "nl.db");
        string Content() => string.Concat(Directory.GetFiles(folder.FullName).Select(file => Encoding.Latin1.GetString(File.ReadAllBytes(file))));
        try
        {
            SqliteAuditAndCaseStore Open() => new(
                Options.Create(new StorageOptions { SqliteConnectionString = $"Data Source={path};Pooling=False", AuditLogExportPath = string.Empty }), new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance);
            var secret = NewCase("secret", "garden-secret", ThreatVerdict.Benign, "secret.example.org", null) with { RawInput = string.Join(' ', Enumerable.Range(0, 2000).Select(i => $"garden-secret-{i:D4}")) };
            var admin = AuditActor.System("root");
            using (var store = Open())
            {
                await store.SaveCaseAsync(secret);
                await store.SaveCaseAsync(NewCase("other", "garden-open", ThreatVerdict.Benign, "other.example.org", null));
                for (var i = 0; i < 5; i++)
                {
                    await store.UpdateCaseAsync("secret", c => c.WithActivity("ana", "Note", $"garden-secret-note-{i}"));
                }

                static DefenderIndicatorBlock Block(int days) => new("x.example", IocType.Domain, true, "1", "Block", DateTimeOffset.UtcNow.AddDays(days), "a", DateTimeOffset.UtcNow);
                DetonationChamber Chamber(ChamberStatus status) => new("chm-1", "secret", "x", "x", NekoBrowserProfile.Firefox, "https://garden-secret-link.example.org/", null, 0, 0, "", "", "", status, "a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);
                async Task<string> RefusalAsync() => (await Assert.ThrowsAsync<InvalidOperationException>(() => store.DeleteCaseAsync("secret", "mistake", admin))).Message;
                await store.SaveChamberAsync(Chamber(ChamberStatus.Running));
                Assert.StartsWith("A chamber of this case is still running.", await RefusalAsync());
                await store.SaveChamberAsync(Chamber(ChamberStatus.Burned));
                await store.UpdateCaseAsync("secret", c => c with { DefenderBlocks = [Block(1)] });
                Assert.StartsWith("Defender still blocks", await RefusalAsync());
                await store.UpdateCaseAsync("secret", c => c with { DefenderBlocks = [Block(-1)], EmailCopies = new EmailCopies(DateTimeOffset.UtcNow, "a", 30, false, [new("n", "a@b.example", "", "", null, null, [], true, true) { RemovedAtUtc = DateTimeOffset.UtcNow }]) });
                Assert.StartsWith("Emails were removed", await RefusalAsync());
                await store.UpdateCaseAsync("secret", c => c with { EmailCopies = null });
                Assert.Empty(await store.GetAuditEntriesAsync(10, 0));

                Assert.True(await store.DeleteCaseAsync("secret", "mistake", admin));
                Assert.False(await store.DeleteCaseAsync("secret", "mistake", admin));

                Assert.Null(await store.GetCaseAsync("secret"));
                Assert.Empty((await store.QueryCasesAsync(new CaseQuery { Search = "secret.example.org" })).Cases);
                Assert.Empty(await store.ListChambersAsync());
                var entry = Assert.Single(await store.GetAuditEntriesAsync(10, 0));
                Assert.Equal(("case.delete", "secret", "system:root"), (entry.Action, entry.ResourceId, entry.Actor));
                Assert.Contains("\"reason\":\"mistake\"", entry.DetailsJson);
                Assert.Contains("chm-1", entry.DetailsJson);
            }

            using (var next = Open())
            {
                Assert.NotNull(await next.GetCaseAsync("other"));
                Assert.True((await next.VerifyAuditChainAsync()).IsValid);
            }

            Assert.Contains("garden-open", Content());
            Assert.DoesNotContain("garden-secret", Content());
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task DeletingACase_IsForAdministratorsAndNeedsAReason()
    {
        using var admin = await SignInAsync("root@corp.local", NineLivesRoles.PlatformAdmin);
        using var analyst = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var id = await SeedAsync("Uploaded by mistake");
        Task<HttpResponseMessage> DeleteAsync(HttpClient client, string reason, string? caseId = null) => client.PostAsJsonAsync($"/api/v1/cases/{caseId ?? id}/delete", new DeleteCaseRequest(reason), NineLivesJsonContext.Default.DeleteCaseRequest);

        Assert.Equal(
            [HttpStatusCode.Forbidden, HttpStatusCode.BadRequest, HttpStatusCode.NotFound, HttpStatusCode.NoContent, HttpStatusCode.NotFound],
            [(await DeleteAsync(analyst, "x")).StatusCode, (await DeleteAsync(admin, " ")).StatusCode, (await DeleteAsync(admin, "x", "CASE-NONE")).StatusCode, (await DeleteAsync(admin, "Request 4711")).StatusCode, (await DeleteAsync(admin, "x")).StatusCode]);
        Assert.Null(await Store.GetCaseAsync(id));
    }

    private sealed class Tomorrow(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    [Fact]
    public async Task Cases_AreKeptByDefault()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        var service = Assert.Single(_factory.Services.GetServices<IHostedService>().OfType<CaseRetentionService>());

        // It has ended at once, because it has nothing to do
        Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task ChamberAudit_RecordsWhoActedAndFromWhere()
    {
        using var client = await SignInAsync("root@corp.local", NineLivesRoles.PlatformAdmin);
        var id = await SeedAsync("Audit identity");
        using var launched = await client.PostAsJsonAsync(
            "/api/v1/chambers/launch", new LaunchChamberRequest(id, null, null), NineLivesJsonContext.Default.LaunchChamberRequest);
        var chamber = (await launched.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber))!.ChamberId;
        await client.PostAsync($"/api/v1/chambers/{chamber}/quarantine", null);
        await client.PostAsync($"/api/v1/chambers/{chamber}/burn", null);

        var entries = (await Store.GetAuditEntriesAsync(100, 0)).Where(e => e.ResourceId == chamber).ToList();

        Assert.Equal(["chamber.launch", "chamber.quarantine", "chamber.burn"], entries.Select(e => e.Action));
        Assert.All(entries, e => Assert.Equal(("root@corp.local", NineLivesRoles.PlatformAdmin, "DevBootstrap"), (e.Actor, e.ActorRole, e.AuthMethod)));
        Assert.All(entries, e => Assert.NotEqual("127.0.0.1", e.SourceIp));
    }

    [Fact]
    public async Task OversizedInput_IsRejected()
    {
        using var client = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);

        using var response = await client.PostAsJsonAsync(
            "/api/v1/cases",
            new CreateCaseRequest("Big", new string('x', 1024 * 1024 + 1), null, null, RunCyberbro: false, RunPhishingInspection: false),
            NineLivesJsonContext.Default.CreateCaseRequest);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public void CasesStoredBeforeThisRelease_StillLoad()
    {
        var stored = JsonSerializer.Serialize(NewCase("CASE-OLD", "t", ThreatVerdict.Benign, "x.net", null), NineLivesJsonContext.Default.InvestigationCase);
        Assert.Contains("\"status\":\"Open\"", stored);

        var loaded = JsonSerializer.Deserialize(stored, NineLivesJsonContext.Default.InvestigationCase)!;

        Assert.Equal((CaseStatus.Open, null, null), (loaded.Status, loaded.AssignedTo, loaded.Resolution));
    }

    [Fact]
    public async Task PrivacySearch_FindsEmployeeInDefenderSightingsEmailCopiesAndReporter()
    {
        var folder = Directory.CreateTempSubdirectory("ninelives-sar-");
        try
        {
            var path = Path.Combine(folder.FullName, "ninelives.db");
            SqliteAuditAndCaseStore Open() => new(
                Options.Create(new StorageOptions { SqliteConnectionString = $"Data Source={path};Pooling=False", AuditLogExportPath = string.Empty }),
                new AuditHashChain(),
                NullLogger<SqliteAuditAndCaseStore>.Instance);

            var now = DateTimeOffset.UtcNow;
            var huntedId = "CASE-20261230-SAR001";
            var reporterOnlyId = "CASE-20261230-SAR002";

            using (var store = Open())
            {
                await store.SaveCaseAsync(NewCase(huntedId, "All-staff phishing campaign", ThreatVerdict.Malicious, "evil.example", null));
                await store.UpdateCaseAsync(huntedId, c => c with
                {
                    Exposure = new DefenderExposure(now, "ana@contoso.example", 30, 2, 1, false,
                        [
                            new DefenderSighting("Email", "LAPTOP-JANE-01", "jane.doe@contoso.example", "evil.example", 2, now, now),
                            new DefenderSighting("Web", "LAPTOP-SIGHT-02", "sighting.only@contoso.example", "evil.example", 1, now, now)
                        ]),
                    EmailCopies = new EmailCopies(now, "ana@contoso.example", 30, false,
                        [
                            new EmailCopy("netmsg-1", "jane.doe@contoso.example", "phish@evil.example", "All-staff notice", now, "Inbox", ["subject"], true, true),
                            new EmailCopy("netmsg-2", "marcus.lee@contoso.example", "phish@evil.example", "All-staff notice", now, "Inbox", ["subject"], true, true)
                        ]),
                    Reporter = new CaseReporter("jane.doe@contoso.example", true, null)
                });
                await store.SaveCaseAsync(NewCase(reporterOnlyId, "Reported mail", ThreatVerdict.Benign, "vendor.example", null) with
                {
                    Reporter = new CaseReporter("Priya Patel", true, null)
                });

                var byUniqueSightingUser = await store.QueryCasesAsync(new CaseQuery { Search = "sighting.only@contoso.example" });
                Assert.Contains(byUniqueSightingUser.Cases, c => c.CaseId == huntedId);

                var byOverlappingUser = await store.QueryCasesAsync(new CaseQuery { Search = "jane.doe@contoso.example" });
                Assert.Contains(byOverlappingUser.Cases, c => c.CaseId == huntedId);

                var byDevice = await store.QueryCasesAsync(new CaseQuery { Search = "LAPTOP-JANE-01" });
                Assert.Contains(byDevice.Cases, c => c.CaseId == huntedId);

                var byEmailCopyRecipient = await store.QueryCasesAsync(new CaseQuery { Search = "marcus.lee@contoso.example" });
                Assert.Contains(byEmailCopyRecipient.Cases, c => c.CaseId == huntedId);

                var byReporterName = await store.QueryCasesAsync(new CaseQuery { Search = "Priya Patel" });
                Assert.Contains(byReporterName.Cases, c => c.CaseId == reporterOnlyId);
            }

            // Simulate an upgrade rebuild of case_values when the same employee appears in sightings, emailCopies, and reporter on one case
            await using (var raw = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path};Pooling=False"))
            {
                await raw.OpenAsync();
                await using var drop = raw.CreateCommand();
                drop.CommandText = "DROP TRIGGER IF EXISTS case_values_added;";
                await drop.ExecuteNonQueryAsync();
            }

            using (var reopened = Open())
            {
                var found = await reopened.QueryCasesAsync(new CaseQuery { Search = "jane.doe@contoso.example" });
                Assert.Contains(found.Cases, c => c.CaseId == huntedId);
            }
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task RepeatLinkInspection_ChangingDestinationHost_FlagsCloakingAndRaisesBenignVerdict()
    {
        var workflow = _factory.Services.GetRequiredService<IDetonationWorkflowService>();
        var caseId = await SeedAsync("Cloaked redirect test", ThreatVerdict.Benign, "https://tracker.example/go", risk: 0);
        var principal = new AuthenticatedPrincipal("ana@contoso.example", "Ana", "ana@contoso.example", [NineLivesRoles.SocAnalyst], "SAML2", "sid-1", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(1));

        var firstCheck = new PhishingInspectionResult(
            "https://tracker.example/go",
            "https://cdn1.safe-decoy.example/promo",
            ["https://tracker.example/go", "https://cdn1.safe-decoy.example/promo"],
            [], null, null, null, null, false, 200, [], 0, ThreatVerdict.Benign, DateTimeOffset.UtcNow);
        await workflow.AddCheckToCaseAsync(caseId, principal, inspection: firstCheck);

        // Same registrable domain CDN switch must stay Benign
        var sameDomainCheck = firstCheck with
        {
            FinalUrl = "https://cdn2.safe-decoy.example/promo",
            RedirectChain = ["https://tracker.example/go", "https://cdn2.safe-decoy.example/promo"],
            InspectedAtUtc = DateTimeOffset.UtcNow.AddSeconds(5)
        };
        var afterSameDomain = await workflow.AddCheckToCaseAsync(caseId, principal, inspection: sameDomainCheck);
        Assert.NotNull(afterSameDomain);
        Assert.Equal(ThreatVerdict.Benign, afterSameDomain!.Verdict);

        // Transient timeout / network failure (HttpStatusCode = 0) at hop 0 must NOT falsely flag cloaking
        var timeoutCheck = firstCheck with
        {
            FinalUrl = "https://tracker.example/go",
            RedirectChain = ["https://tracker.example/go"],
            HttpStatusCode = 0,
            Verdict = ThreatVerdict.Unknown,
            Findings = ["Request timed out after 10s at hop 0."],
            InspectedAtUtc = DateTimeOffset.UtcNow.AddSeconds(7)
        };
        var afterTimeout = await workflow.AddCheckToCaseAsync(caseId, principal, inspection: timeoutCheck);
        Assert.NotNull(afterTimeout);
        Assert.Equal(ThreatVerdict.Benign, afterTimeout!.Verdict);
        Assert.DoesNotContain(afterTimeout.PhishingInspections.Single().Findings, f => f.Contains("cloaking", StringComparison.OrdinalIgnoreCase));

        // Unicode vs Punycode IDN equivalence must NOT falsely flag cloaking
        var idnCaseId = await SeedAsync("IDN repeat check", ThreatVerdict.Benign, "https://münchen.example/page", risk: 0);
        var idnUnicode = new PhishingInspectionResult(
            "https://münchen.example/page", "https://münchen.example/page", ["https://münchen.example/page"],
            [], null, null, null, null, false, 200, [], 0, ThreatVerdict.Benign, DateTimeOffset.UtcNow);
        var idnPunycode = idnUnicode with { FinalUrl = "https://xn--mnchen-3ya.example/page", InspectedAtUtc = DateTimeOffset.UtcNow.AddSeconds(5) };
        await workflow.AddCheckToCaseAsync(idnCaseId, principal, inspection: idnUnicode);
        var afterIdn = await workflow.AddCheckToCaseAsync(idnCaseId, principal, inspection: idnPunycode);
        Assert.NotNull(afterIdn);
        Assert.Equal(ThreatVerdict.Benign, afterIdn!.Verdict);
        Assert.DoesNotContain(afterIdn.PhishingInspections.Single().Findings, f => f.Contains("cloaking", StringComparison.OrdinalIgnoreCase));

        // Unfinished redirect chain (hop 0 returned 302, hop 1 timed out leaving HttpStatusCode=302 and Unknown) must NOT falsely flag cloaking
        var unfinishedRedirectCheck = firstCheck with
        {
            FinalUrl = "https://intermediate-hop.net/step",
            RedirectChain = ["https://tracker.example/go", "https://intermediate-hop.net/step"],
            HttpStatusCode = 302,
            Verdict = ThreatVerdict.Unknown,
            Findings = ["Request timed out after 10s at hop 1."],
            InspectedAtUtc = DateTimeOffset.UtcNow.AddSeconds(8)
        };
        var afterUnfinished = await workflow.AddCheckToCaseAsync(caseId, principal, inspection: unfinishedRedirectCheck);
        Assert.NotNull(afterUnfinished);
        Assert.Equal(ThreatVerdict.Benign, afterUnfinished!.Verdict);
        Assert.DoesNotContain(afterUnfinished.PhishingInspections.Single().Findings, f => f.Contains("cloaking", StringComparison.OrdinalIgnoreCase));

        // Different registrable domain on repeat check must raise Benign -> Suspicious and note cloaking
        var switchedDomainCheck = firstCheck with
        {
            FinalUrl = "https://different-landing.net/login",
            RedirectChain = ["https://tracker.example/go", "https://different-landing.net/login"],
            InspectedAtUtc = DateTimeOffset.UtcNow.AddSeconds(10)
        };
        var afterSwitch = await workflow.AddCheckToCaseAsync(caseId, principal, inspection: switchedDomainCheck);
        Assert.NotNull(afterSwitch);
        Assert.Equal(ThreatVerdict.Suspicious, afterSwitch!.Verdict);
        Assert.True(afterSwitch.RiskScore >= 25);
        Assert.Contains(afterSwitch.PhishingInspections.Single().Findings, f => f.Contains("cloaking", StringComparison.OrdinalIgnoreCase));

        // A third higher-risk check on the same second domain must preserve the historical cloaking finding
        var thirdHigherRiskCheck = switchedDomainCheck with
        {
            RiskScore = 40,
            Verdict = ThreatVerdict.Suspicious,
            Findings = ["Credential harvesting hint"],
            InspectedAtUtc = DateTimeOffset.UtcNow.AddSeconds(15)
        };
        var afterThird = await workflow.AddCheckToCaseAsync(caseId, principal, inspection: thirdHigherRiskCheck);
        Assert.NotNull(afterThird);
        Assert.Equal(40, afterThird!.RiskScore);
        Assert.Contains(afterThird.PhishingInspections.Single().Findings, f => f.Contains("cloaking", StringComparison.OrdinalIgnoreCase));
    }

    public void Dispose() => _factory.Dispose();

    private IAuditAndCaseStore Store => _factory.Services.GetRequiredService<IAuditAndCaseStore>();

    private async Task<string> SeedAsync(
        string title,
        ThreatVerdict verdict = ThreatVerdict.Suspicious,
        string ioc = "seed.example",
        int? incidentNumber = null,
        int risk = 90,
        IAuditAndCaseStore? store = null)
    {
        var id = $"CASE-{Guid.NewGuid().ToString("N")[..12]}";
        await (store ?? Store).SaveCaseAsync(NewCase(id, title, verdict, ioc, incidentNumber) with { RiskScore = risk });
        return id;
    }

    private static InvestigationCase NewCase(string id, string title, ThreatVerdict verdict, string ioc, int? incidentNumber) => new(
        id, title, "Manual", null, incidentNumber, null, null, null, "High", CaseStatus.Open, "seed@corp.local",
        DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 90, verdict, "raw", [new(IocType.Domain, ioc, ioc)], [], [], null, []);

    private static async Task<InvestigationCase> PatchAsync(HttpClient client, string id, UpdateCaseRequest change)
    {
        using var response = await client.PatchAsync(
            $"/api/v1/cases/{id}", JsonContent.Create(change, NineLivesJsonContext.Default.UpdateCaseRequest));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!;
    }

    /// <summary>Somebody who has left is signed out of every browser at once, and nobody else is.</summary>
    [Fact]
    public async Task EndingTheSessionsOfAPerson_SignsThemOutEverywhere()
    {
        using var first = await SignInAsync("Lee@corp.local", NineLivesRoles.SocAnalyst);
        using var second = await SignInAsync("lee@corp.local", NineLivesRoles.SocAnalyst);
        using var colleague = await SignInAsync("ana@corp.local", NineLivesRoles.SocAnalyst);
        using var admin = await SignInAsync("root@corp.local", NineLivesRoles.PlatformAdmin);
        static async Task<HttpStatusCode> StatusAsync(HttpClient client) => (await client.GetAsync("/api/v1/cases/queue")).StatusCode;
        static Task<HttpResponseMessage> EndAsync(HttpClient client, string person) => client.PostAsJsonAsync("/api/v1/sessions/end", new EndSessionsRequest(person), NineLivesJsonContext.Default.EndSessionsRequest);

        var before = (await admin.GetFromJsonAsync("/api/v1/sessions", NineLivesJsonContext.Default.IReadOnlyListSignedInSession))!;
        Assert.Equal(["root@corp.local", "ana@corp.local", "lee@corp.local", "Lee@corp.local"], before.Select(s => s.Person));
        Assert.Equal([NineLivesRoles.SocAnalyst], before[^1].Roles);
        Assert.Equal((HttpStatusCode.Forbidden, HttpStatusCode.Forbidden, HttpStatusCode.BadRequest), ((await EndAsync(colleague, "lee@corp.local")).StatusCode, (await colleague.GetAsync("/api/v1/sessions")).StatusCode, (await EndAsync(admin, " ")).StatusCode));

        using var response = await EndAsync(admin, "LEE@corp.local");

        Assert.Equal(2, (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.EndSessionsResult))!.Ended);
        Assert.Equal([HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.OK], [await StatusAsync(first), await StatusAsync(second), await StatusAsync(colleague)]);
        var entry = (await Store.GetAuditEntriesAsync(1))[0];
        Assert.Equal(("session.end", "LEE@corp.local", "root@corp.local"), (entry.Action, entry.ResourceId, entry.Actor));
        Assert.All(before.Where(s => s.Person.Equals("lee@corp.local", StringComparison.OrdinalIgnoreCase)), s => Assert.Contains(s.SessionId, entry.DetailsJson));

        // They come back with the role that the identity provider gives them then
        using var again = await SignInAsync("lee@corp.local", NineLivesRoles.SocViewer);
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(again));
        Assert.Equal([NineLivesRoles.SocViewer], (await admin.GetFromJsonAsync("/api/v1/sessions", NineLivesJsonContext.Default.IReadOnlyListSignedInSession))![0].Roles);
    }

    /// <summary>With just-in-time administration, the role must not last longer than its activation.</summary>
    [Theory]
    [InlineData(480, 0, 480, 480)]
    [InlineData(480, 60, 60, 480)]
    [InlineData(480, 1, 5, 480)]
    [InlineData(30, 60, 30, 30)]
    [InlineData(9999, 0, 1440, 1440)]
    public void SessionOfAnAdministrator_CanBeShorter(int minutes, int adminMinutes, int forAdmin, int forAnalyst)
    {
        var options = new NineLivesSecurityOptions { SessionTtlMinutes = minutes, AdminSessionTtlMinutes = adminMinutes };

        Assert.Equal((forAdmin, forAnalyst), ((int)options.SessionLifetime([NineLivesRoles.SocAnalyst, NineLivesRoles.PlatformAdmin]).TotalMinutes, (int)options.SessionLifetime([NineLivesRoles.SocAnalyst]).TotalMinutes));
    }

    private async Task<HttpClient> SignInAsync(string email, string role, WebApplicationFactory<Program>? factory = null)
    {
        var client = (factory ?? _factory).CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var response = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login", new DevLoginRequest(email, null, [role]), NineLivesJsonContext.Default.DevLoginRequest);
        var body = await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", body!["token"]);
        return client;
    }

    private sealed class ApiFactory : WebApplicationFactory<Program>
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
                ["Security:EnableDevBootstrapAuth"] = "true"
            }));
        }
    }
}
