using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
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
using NineLives.Security.Auth;
using Xunit;

namespace NineLives.Tests;

/// <summary>What the documentation says and the service once did not do.</summary>
public sealed class DocumentedBehaviourTests
{
    private const string ApiKey = "documented-behaviour-0123456789abcdef";
    private const string HmacSecret = "documented-behaviour-of-the-webhook-0123456789";

    [Fact]
    public async Task Refusals_AreInTheLedger()
    {
        using var factory = new ApiFactory();
        using var viewer = await SignInAsync(factory, NineLivesRoles.SocViewer);
        using var stranger = factory.CreateClient();
        stranger.DefaultRequestHeaders.Add("X-Api-Key", "guessed");

        using var denied = await viewer.PostAsJsonAsync("/api/v1/cases", new CreateCaseRequest("a", null, null, null), NineLivesJsonContext.Default.CreateCaseRequest);
        using var rejected = await stranger.GetAsync("/api/v1/cases");
        using var anonymous = await factory.CreateClient().GetAsync("/api/v1/cases");

        Assert.Equal([HttpStatusCode.Forbidden, HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized], new[] { denied, rejected, anonymous }.Select(r => r.StatusCode));
        var entries = await EntriesAsync(factory, "auth.", expected: 2);
        Assert.Equal(
            // They are written after the answer, so the second can be there first
            [("auth.api_key.rejected", "anonymous", "cases:read", "Denied"), ("auth.permission.denied", "ana@contoso.example", "cases:create", "Denied")],
            entries.Where(e => e.Outcome == "Denied").OrderBy(e => e.Action, StringComparer.Ordinal).Select(e => (e.Action, e.Actor, e.ResourceId, e.Outcome)));
    }

    /// <summary>
    /// What somebody enters is an attempt, and so is a link to the passwords of a cloud. A link to the own wiki in an email is
    /// neither, and an alert for each would bury the others.
    /// </summary>
    [Fact]
    public async Task BlockedLinksOfACase_AreInTheLedger()
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);

        var created = await CreateAsync(analyst, new CreateCaseRequest("a", "http://10.1.1.1/a and http://192.168.7.7/share", null, null) { RunCyberbro = false });
        var email = $"From: a@garden-club.org\r\nTo: ana@contoso.example\r\nSubject: Plan\r\nContent-Type: text/html\r\n\r\n<a href=\"http://169.254.169.254/latest\">Plan</a><a href=\"http://10.2.2.2/wiki\">Wiki</a>";
        using var analysed = await analyst.PostAsJsonAsync(
            "/api/v1/artifacts/analyze", new AnalyzeSampleRequest("a.eml", Encoding.UTF8.GetBytes(email), null) { RunCyberbroHashLookup = false }, NineLivesJsonContext.Default.AnalyzeSampleRequest);

        analysed.EnsureSuccessStatusCode();
        var entries = await EntriesAsync(factory, "phishing.inspect.blocked_ssrf", expected: 3);
        Assert.Equal(3, entries.Count);
        Assert.Equal(2, entries.Count(e => e.ResourceId == created.CaseId));
        Assert.DoesNotContain(entries, e => e.DetailsJson.Contains("wiki", StringComparison.Ordinal));
        Assert.All(["http://10.1.1.1/a", "http://192.168.7.7/share", "http://169.254.169.254/latest"], url => Assert.Contains(entries, e => e.DetailsJson.Contains(url, StringComparison.Ordinal)));
    }

    /// <summary>An email or a shortcut is as harmless as the pages behind its links, and a page that nobody opened can be anything.</summary>
    [Theory]
    [InlineData("a.eml", "https://garden-club.org/a", true, ThreatVerdict.Benign, 1)]
    [InlineData("a.eml", "https://garden-club.org/a", false, ThreatVerdict.Unknown, 0)]
    [InlineData("a.url", "https://garden-club.org/a", true, ThreatVerdict.Benign, 1)]
    [InlineData("a.url", "https://garden-club.org/a", false, ThreatVerdict.Unknown, 0)]
    [InlineData("a.webloc", "https://garden-club.org/a", true, ThreatVerdict.Benign, 1)]
    [InlineData("a.desktop", "https://garden-club.org/a", false, ThreatVerdict.Unknown, 0)]
    [InlineData("a.txt", "https://garden-club.org/a", true, ThreatVerdict.Benign, 0)]
    [InlineData("a.eml", "https://www.google.com/url?q=https://garden-club.org/a", false, ThreatVerdict.Unknown, 0)]
    [InlineData("a.eml", "https://www.google.com/maps", false, ThreatVerdict.Benign, 0)]
    [InlineData("text.eml", "www.garden-club.org/a", false, ThreatVerdict.Unknown, 0)]
    [InlineData("text.eml", "garden-club.org/a", false, ThreatVerdict.Unknown, 0)]
    [InlineData("text.eml", "www.garden-club.org/a", true, ThreatVerdict.Benign, 1)]
    public async Task EmailOrShortcut_IsAsHarmlessAsItsLinks(string name, string link, bool visits, ThreatVerdict expected, int visited)
    {
        var inspector = new CalmInspector();
        using var factory = new ApiFactory() { Inspector = inspector };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var text = Path.GetExtension(name) switch
        {
            ".eml" when name.StartsWith("text", StringComparison.Ordinal) => $"From: a@garden-club.org\r\nTo: ana@contoso.example\r\nSubject: Plan\r\n\r\nThe plan is at {link} today.",
            ".eml" => $"From: a@garden-club.org\r\nTo: ana@contoso.example\r\nSubject: Plan\r\nContent-Type: text/html\r\n\r\n<a href=\"{link}\">Plan</a>",
            ".url" => $"[InternetShortcut]\r\nURL={link}\r\n",
            ".webloc" => $"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>URL</key><string>{link}</string></dict></plist>",
            ".desktop" => $"[Desktop Entry]\nType=Link\nName=Plan\nURL={link}\n",
            _ => $"The plan is at {link}"
        };

        var stored = await UploadAsync(analyst, factory, name, text, visits);

        Assert.Equal((expected, visited), (stored.Verdict, inspector.Asked.Count));
    }

    /// <summary>A newsletter has more links than are visited. One page of a site stands for the others, and not for another site.</summary>
    [Theory]
    [InlineData(5, ThreatVerdict.Benign)]
    [InlineData(15, ThreatVerdict.Unknown)]
    public async Task ManyLinks_AreSeenWithOnePageOfEverySite(int sites, ThreatVerdict expected)
    {
        var inspector = new CalmInspector();
        using var factory = new ApiFactory() { Inspector = inspector };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var links = string.Concat(Enumerable.Range(1, 30).Select(i => $"<a href=\"https://garden-{i % sites}.org/plan/{i}\">Plan</a>"));

        var stored = await UploadAsync(analyst, factory, "a.eml", $"From: a@garden-club.org\r\nTo: ana@contoso.example\r\nSubject: Plan\r\nContent-Type: text/html\r\n\r\n{links}", visits: true);

        Assert.Equal(10, inspector.Asked.Count);
        Assert.Equal(expected, stored.Verdict);
    }

    /// <summary>The same goes for links that somebody enters, and for those of an incident.</summary>
    [Theory]
    [InlineData(10, ThreatVerdict.Benign)]
    [InlineData(11, ThreatVerdict.Unknown)]
    public async Task LinksWithoutAFile_AreHarmlessOnlyWhenEverySiteWasSeen(int sites, ThreatVerdict expected)
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector() };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        using var soar = factory.CreateClient();
        soar.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        var links = Enumerable.Range(1, sites).Select(i => $"https://garden-{i}.org/plan").ToList();

        var entered = await CreateAsync(analyst, new CreateCaseRequest("a", string.Join('\n', links), null, null, RunCyberbro: false));
        using var answer = await soar.PostAsJsonAsync("/api/v1/sentinel/incidents/ingest",
            new SentinelIncidentWebhookPayload("inc-1", 1, "Links", null, "Low", null, null, null, [.. links.Select(l => new SentinelEntityDto("Url", l))], WriteBackToSentinel: false),
            NineLivesJsonContext.Default.SentinelIncidentWebhookPayload);
        var incident = await answer.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.SentinelIngestResponse);

        Assert.Equal((expected, expected), (entered.Verdict, incident!.Case.Verdict));
    }

    /// <summary>A name that is ignored can be the one that protects something, or that selects a few cases instead of all.</summary>
    [Theory]
    [InlineData("PATCH", "/api/v1/cases/CASE-1", """{"assignedTo":"bo@contoso.example","expectedActivityCont":0}""", "There is no field 'expectedActivityCont'.")]
    [InlineData("PATCH", "/api/v1/cases/CASE-1", """{"status":"Finished"}""", "The field 'status' does not accept this value.")]
    [InlineData("PATCH", "/api/v1/cases/CASE-1", "{\"comment\":\n\"a\" b}", "The JSON is not valid at line 2, character 5.")]
    [InlineData("POST", "/api/v1/artifacts/analyze", """{"fileName":"a.txt","contentBase64":"YQ==","runPhishingInspecton":false}""", "There is no field 'runPhishingInspecton'.")]
    [InlineData("POST", "/api/v1/artifacts/analyze?caseId=CASE-1", """{"fileName":"a.txt","contentBase64":"YQ=="}""", "With a JSON body, everything belongs into the body")]
    [InlineData("POST", "/api/v1/sentinel/incidents/ingest", """{"incidentId":"1","title":"t","severity":"Low","entites":[]}""", "There is no field 'entites'.")]
    [InlineData("POST", "/api/v1/sentinel/incidents/ingest", """{"incidentId":"1","title":"t","severity":"Low","entities":[{"kind":"Url","properties":{"url":"https://a.example"}}]}""", "There is no field 'properties'.")]
    [InlineData("POST", "/api/v1/sentinel/incidents/ingest", """{"incidentId":"1","title":"t","severity":"Low","browserProfile":"Safari"}""", "The field 'browserProfile' does not accept this value.")]
    [InlineData("GET", "/api/v1/cases/queue?state=Closed", null, "There is no parameter 'state' at this address. It has assignedTo, changedAfter, changedAfterId, changedWithinHours, classification, closedBefore, closedFrom, createdAfter, createdBefore, createdFrom, groupCampaigns, limit, needsFollowUp, needsRecheck, offset, onePerEmail, q, sort, status, verdict.")]
    [InlineData("GET", "/api/v1/cases/export.csv?severity=High", null, "There is no parameter 'severity'")]
    [InlineData("GET", "/api/v1/cases/queue?limit=ten", null, "The parameter 'limit' does not accept this value.")]
    [InlineData("GET", "/api/v1/cases/queue?limit=500", null, "The parameter 'limit' must be from 1 to 200.")]
    [InlineData("GET", "/api/v1/cases/queue?offset=-1", null, "The parameter 'offset' must be 0 or more.")]
    [InlineData("GET", "/api/v1/cases/queue?changedWithinHours=0", null, "The parameter 'changedWithinHours' must be from 1 to 8784.")]
    [InlineData("GET", "/api/v1/cases/export.csv?changedWithinHours=-1", null, "The parameter 'changedWithinHours' must be from 1 to 8784.")]
    [InlineData("GET", "/api/v1/cases/queue?changedAfter=yesterday", null, "Unknown status")]
    [InlineData("GET", "/api/v1/cases?limit=0", null, "The parameter 'limit' must be from 1 to 200.")]
    [InlineData("GET", "/api/v1/audit?limit=5000", null, "The parameter 'limit' must be from 1 to 1000.")]
    [InlineData("GET", "/api/v1/cases/people?q=a", null, "There is no parameter 'q' at this address. It has none.")]
    [InlineData("GET", "/api/v1/cases/queue?status=Open,InProgress", null, "Unknown status")]
    [InlineData("GET", "/api/v1/cases/queue?verdict=Benign,Suspicious", null, "Unknown status")]
    [InlineData("GET", "/api/v1/cases/queue?verdict=3", null, "Unknown status")]
    [InlineData("GET", "/api/v1/cases/queue?createdAfter=05/12/2026", null, "Unknown status")]
    [InlineData("GET", "/api/v1/cases/queue?createdBefore=10:00", null, "Unknown status")]
    [InlineData("POST", "/api/v1/cases", "[]", "The body must be a JSON object.")]
    [InlineData("POST", "/api/v1/cases", null, "The request has no body.")]
    public async Task NameThatDoesNotExist_IsRefused(string method, string address, string? body, string message)
    {
        using var factory = new ApiFactory();
        using var soar = factory.CreateClient();
        soar.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        using var request = new HttpRequestMessage(new HttpMethod(method), address) { Content = body is null ? null : new StringContent(body, Encoding.UTF8, "application/json") };

        using var answer = await soar.SendAsync(request);
        var error = await answer.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse);

        Assert.Equal(HttpStatusCode.BadRequest, answer.StatusCode);
        Assert.StartsWith(message, error!.Message, StringComparison.Ordinal);
        Assert.NotNull(error.CorrelationId);
    }

    /// <summary>Whoever reports a problem can quote the ID for each kind of refusal.</summary>
    [Theory]
    [InlineData("/api/v1/cases/NOPE", true, HttpStatusCode.NotFound, "NotFound")]
    [InlineData("/api/v1/rbac/matrix", true, HttpStatusCode.Forbidden, "Forbidden")]
    [InlineData("/api/v1/cases", false, HttpStatusCode.Unauthorized, "Unauthorized")]
    [InlineData("/api/v1/cases/queue?verdict=Nice", true, HttpStatusCode.BadRequest, "ValidationError")]
    public async Task EveryRefusal_HasACodeAndACorrelationId(string address, bool signsIn, HttpStatusCode status, string code)
    {
        using var factory = new ApiFactory();
        using var soar = factory.CreateClient();
        if (signsIn)
        {
            soar.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        }

        using var answer = await soar.GetAsync(address);
        var error = await answer.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse);

        Assert.Equal((status, code), (answer.StatusCode, error!.Error));
        Assert.False(string.IsNullOrEmpty(error.CorrelationId));
    }

    /// <summary>Whoever reads the closed case later has to know which verdict the analyst agreed with.</summary>
    [Fact]
    public async Task EvidenceForAClosedCase_DoesNotChangeWhatTheAnalystHadSeen()
    {
        var inspector = new CalmInspector();
        using var factory = new ApiFactory() { Inspector = inspector };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var id = (await CreateAsync(analyst, new CreateCaseRequest("a", "https://garden-club.org/plan", null, null, RunCyberbro: false))).CaseId;

        using var closing = await analyst.PatchAsJsonAsync($"/api/v1/cases/{id}",
            new UpdateCaseRequest(CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "Nothing there"), NineLivesJsonContext.Default.UpdateCaseRequest);
        inspector.Verdict = ThreatVerdict.Malicious;
        using var inspecting = await analyst.PostAsJsonAsync("/api/v1/inspect/url", new InspectUrlRequest("https://flowers.example.org/", id), NineLivesJsonContext.Default.InspectUrlRequest);
        var stored = (await analyst.GetFromJsonAsync($"/api/v1/cases/{id}", NineLivesJsonContext.Default.InvestigationCase))!;

        Assert.Equal((ThreatVerdict.Malicious, ThreatVerdict.Benign, 0), (stored.Verdict, stored.Resolution!.Verdict, stored.Resolution.RiskScore));
        var entry = Assert.Single(await EntriesAsync(factory, "case.update", expected: 1));
        Assert.Contains("\"verdict\":\"Benign\"", entry.DetailsJson, StringComparison.Ordinal);
        Assert.Contains("\"previousStatus\":\"Open\"", entry.DetailsJson, StringComparison.Ordinal);
    }

    /// <summary>A playbook that asked for a chamber would otherwise believe that somebody has looked at the page.</summary>
    [Fact]
    public async Task ChamberOfAnIncidentThatDoesNotStart_IsReported()
    {
        using var factory = new ApiFactory(("Kasm:MaxConcurrentChambers", "1")) { Inspector = new CalmInspector() };
        using var soar = factory.CreateClient();
        soar.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        async Task<SentinelIngestResponse> IngestAsync(string id)
        {
            using var answer = await soar.PostAsJsonAsync("/api/v1/sentinel/incidents/ingest",
                new SentinelIncidentWebhookPayload(id, 1, "Links", null, "Low", null, null, null, [new SentinelEntityDto("Url", "https://1.1.1.1/")], AutoLaunchDetonation: true, WriteBackToSentinel: false),
                NineLivesJsonContext.Default.SentinelIncidentWebhookPayload);
            return (await answer.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.SentinelIngestResponse))!;
        }

        var first = await IngestAsync("inc-1");
        var second = await IngestAsync("inc-2");

        // The retry of a playbook gets the chamber once there is room, and the severity has no part in what is a retry
        var retried = await IngestAsync("inc-2");
        using var burned = await soar.PostAsJsonAsync($"/api/v1/chambers/{first.Case.Chambers[0].ChamberId}/burn", new BurnChamberRequest("done"), NineLivesJsonContext.Default.BurnChamberRequest);
        var last = await IngestAsync("inc-2");

        Assert.Equal((false, true, true), (second.Existing, retried.Existing, last.Existing));
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var before = await store.SearchAuditAsync(new AuditQuery("case.read"));
        await IngestAsync("inc-2");
        var reads = await store.SearchAuditAsync(new AuditQuery("case.read"));
        Assert.Equal(before.TotalMatching + 1, reads.TotalMatching);
        Assert.Equal(last.Case.CaseId, reads.Entries[0].ResourceId);
        Assert.Equal((second.Case.CaseId, 0, 1), (last.Case.CaseId, retried.Case.Chambers.Count, last.Case.Chambers.Count));
        Assert.Equal((second.DetonationError, null), (retried.DetonationError, last.DetonationError));
        Assert.Equal((1, null), (first.Case.Chambers.Count, first.DetonationError));
        Assert.Contains("All 1 places are taken: ", second.DetonationError);
        Assert.Contains(second.Case.Activity!, a => a.Summary == "The isolated browser was not started" && a.Comment == second.DetonationError);
        Assert.Contains(await EntriesAsync(factory, "chamber.launch", expected: 2), e => e.Outcome == "Failed" && e.DetailsJson.Contains(second.Case.CaseId) && e.DetailsJson.Contains("https://1.1.1.1/"));
    }

    /// <summary>Whoever sends an incident again seldom sends it to the letter.</summary>
    [Theory]
    [InlineData("Another title", "https://a.example.org/|https://b.example.org/", true)]
    [InlineData("Links", "https://b.example.org/|https://a.example.org/", true)]
    [InlineData("Links", "https://a.example.org/", true)]
    [InlineData("Links", "https://a.example.org/|https://c.example.org/", false)]
    [InlineData("Links", "", false)]
    public async Task IncidentThatArrivesAgain_IsKnownByItsIndicators(string title, string links, bool existing)
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector() };
        using var soar = factory.CreateClient();
        soar.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        async Task<SentinelIngestResponse> IngestAsync(string name, string urls)
        {
            using var answer = await soar.PostAsJsonAsync("/api/v1/sentinel/incidents/ingest",
                new SentinelIncidentWebhookPayload("inc-1", 1, name, null, "low", null, null, null, [.. urls.Split('|').Select(l => new SentinelEntityDto("Url", l))], WriteBackToSentinel: false),
                NineLivesJsonContext.Default.SentinelIncidentWebhookPayload);
            return (await answer.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.SentinelIngestResponse))!;
        }

        var first = await IngestAsync("Links", "https://a.example.org/|https://b.example.org/");
        var second = await IngestAsync(title, links);

        Assert.Equal((false, "Low"), (first.Existing, first.Case.Severity));
        Assert.Equal((existing, existing), (second.Existing, second.Case.CaseId == first.Case.CaseId));
        Assert.Equal(links.Length == 0 ? 1 : 0, second.IgnoredEntityCount);
    }

    /// <summary>A script reads the queue page by page while analysts work, and one that asks again starts where it stopped.</summary>
    [Fact]
    public async Task QueueInTheOrderOfCreation_IsReadWithoutAGap()
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector() };
        using var soar = factory.CreateClient();
        soar.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        var ids = new List<string>();
        for (var i = 0; i < 7; i++)
        {
            ids.Add((await CreateAsync(soar, new CreateCaseRequest($"Case {i}", "text", null, null, RunCyberbro: false))).CaseId);
        }

        async Task<List<CaseSummary>> PageAsync(string address) => [.. (await soar.GetFromJsonAsync($"/api/v1/cases/queue?{address}", NineLivesJsonContext.Default.CaseQueueResponse))!.Cases];
        var read = new List<string>();
        for (var offset = 0; offset < 9; offset += 3)
        {
            read.AddRange((await PageAsync($"status=all&sort=created&limit=3&offset={offset}")).Select(c => c.CaseId));
            using var changed = await soar.PatchAsJsonAsync($"/api/v1/cases/{ids[5]}", new UpdateCaseRequest(Comment: "Seen"), NineLivesJsonContext.Default.UpdateCaseRequest);
        }

        var fourth = (await PageAsync("sort=created"))[3];
        var later = await PageAsync($"sort=created&createdAfter={fourth.CreatedAtUtc:O}");
        using var unknown = await soar.GetAsync("/api/v1/cases/queue?sort=oldest");

        Assert.Equal(ids, read);
        Assert.Equal(ids[4..], later.Select(c => c.CaseId));
        Assert.Empty(await PageAsync("createdBefore=2020-01-01"));
        Assert.NotNull(fourth.TriagedAtUtc);
        Assert.Equal(HttpStatusCode.BadRequest, unknown.StatusCode);
    }

    /// <summary>A script mirrors the cases to a ticket system while analysts change them. None may be missing in the end.</summary>
    [Fact]
    public async Task QueueInTheOrderOfChanges_EndsWithTheNewestStateOfEveryCase()
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector() };
        using var soar = factory.CreateClient();
        soar.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        var ids = new List<string>();
        for (var i = 0; i < 7; i++)
        {
            ids.Add((await CreateAsync(soar, new CreateCaseRequest($"Case {i}", "text", null, null, RunCyberbro: false))).CaseId);
        }

        var mirror = new Dictionary<string, DateTimeOffset>();
        var last = DateTimeOffset.UtcNow.AddMinutes(-5);
        List<CaseSummary> page;
        var rounds = 0;
        do
        {
            page = [.. (await soar.GetFromJsonAsync($"/api/v1/cases/queue?status=all&sort=changed&limit=2&changedAfter={last:O}", NineLivesJsonContext.Default.CaseQueueResponse))!.Cases];
            foreach (var found in page)
            {
                Assert.True(found.UpdatedAtUtc > last);
                mirror[found.CaseId] = last = found.UpdatedAtUtc;
            }

            if (rounds++ < 5)
            {
                // One that was read already, and one that comes later
                await Task.WhenAll(new[] { ids[0], ids[6] }.Select(id => soar.PatchAsJsonAsync($"/api/v1/cases/{id}", new UpdateCaseRequest(Comment: "Seen"), NineLivesJsonContext.Default.UpdateCaseRequest)));
            }
        }
        while (page.Count == 2);

        var stored = (await soar.GetFromJsonAsync("/api/v1/cases/queue?status=all", NineLivesJsonContext.Default.CaseQueueResponse))!.Cases;
        Assert.Equal(stored.OrderBy(c => c.CaseId).Select(c => (c.CaseId, c.UpdatedAtUtc)), mirror.OrderBy(m => m.Key).Select(m => (m.Key, m.Value)));
        Assert.Equal(7, mirror.Count);
    }

    /// <summary>A tool that gets no answer sends its alert again, perhaps hours later, and another tool can use the same numbers.</summary>
    [Fact]
    public async Task SameExternalId_IsOneCaseForEachSender()
    {
        using var factory = new ApiFactory(("Security:ApiKeys:1:Name", "other-tool"), ("Security:ApiKeys:1:Secret", $"{ApiKey}-2"), ("Security:ApiKeys:1:Roles:0", NineLivesRoles.SoarAutomation)) { Inspector = new CalmInspector() };
        using var tool = factory.CreateClient();
        using var other = factory.CreateClient();
        tool.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        other.DefaultRequestHeaders.Add("X-Api-Key", $"{ApiKey}-2");
        var alert = new CreateCaseRequest("Alert", "text", null, null, RunCyberbro: false) { ExternalId = " alert-4711 " };
        async Task<(HttpStatusCode, InvestigationCase)> SendAsync(HttpClient client, CreateCaseRequest request)
        {
            using var answer = await client.PostAsJsonAsync("/api/v1/cases", request, NineLivesJsonContext.Default.CreateCaseRequest);
            return (answer.StatusCode, (await answer.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!);
        }

        var together = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => SendAsync(tool, alert)));
        var (status, later) = await SendAsync(tool, alert with { Title = "Alert again" });
        var (_, others) = await SendAsync(other, alert);
        var found = await tool.GetFromJsonAsync("/api/v1/cases/queue?status=all&q=ALERT-4711", NineLivesJsonContext.Default.CaseQueueResponse);
        using var tooLong = await tool.PostAsJsonAsync("/api/v1/cases", alert with { ExternalId = new string('a', 201) }, NineLivesJsonContext.Default.CreateCaseRequest);
        var ledger = await factory.Services.GetRequiredService<IAuditAndCaseStore>().SearchAuditAsync(new AuditQuery("case.create"));

        Assert.Equal(1, together.Count(t => t.Item1 == HttpStatusCode.Created));
        Assert.All(together, t => Assert.Equal((later.CaseId, t.Item1 != HttpStatusCode.Created), (t.Item2.CaseId, t.Item2.Existing is true)));
        Assert.Equal((HttpStatusCode.OK, true, "Alert", "alert-4711"), (status, later.Existing, later.Title, later.ExternalId));
        Assert.NotEqual(later.CaseId, others.CaseId);
        Assert.Equal((2, "alert-4711"), (found!.Total, found.Cases[0].ExternalId));
        var reads = await factory.Services.GetRequiredService<IAuditAndCaseStore>().SearchAuditAsync(new AuditQuery("case.read"));
        Assert.Equal(6, reads.TotalMatching);
        Assert.All(reads.Entries, e => Assert.Equal(later.CaseId, e.ResourceId));
        Assert.Equal(HttpStatusCode.BadRequest, tooLong.StatusCode);
        Assert.Equal(2, ledger.TotalMatching);
    }

    /// <summary>With only the first role, what an administrator does looks like the work of an analyst.</summary>
    [Fact]
    public async Task Ledger_HasEveryRoleOfAPersonAndWhatIsInForce()
    {
        using var factory = new ApiFactory(("Saml2:GroupToRoleMap:11111111-1111-1111-1111-111111111111", NineLivesRoles.SocAnalyst), ("Security:MetricsToken", "a-token-only-for-the-tests-0123456789abcdef"));
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var signIn = await client.PostAsJsonAsync("/api/v1/auth/dev-login", new DevLoginRequest("max@contoso.example", null, [NineLivesRoles.SocAnalyst, NineLivesRoles.PlatformAdmin]), NineLivesJsonContext.Default.DevLoginRequest);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (await signIn.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString))!["token"]);
        using var script = factory.CreateClient();
        script.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        var id = (await CreateAsync(script, new CreateCaseRequest("Oops", "text", null, null, RunCyberbro: false, RunPhishingInspection: false))).CaseId;

        using var deleted = await client.PostAsJsonAsync($"/api/v1/cases/{id}/delete", new DeleteCaseRequest("Uploaded by mistake"), NineLivesJsonContext.Default.DeleteCaseRequest);
        var keys = (await client.GetFromJsonAsync("/api/v1/rbac/keys", NineLivesJsonContext.Default.IReadOnlyListAccessKey))!;
        var ledger = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var deletion = (await ledger.SearchAuditAsync(new AuditQuery("case.delete"))).Entries.Single();
        var start = (await ledger.SearchAuditAsync(new AuditQuery("platform.startup"))).Entries.Single();
        using var refused = await script.GetAsync("/api/v1/rbac/keys");

        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        Assert.Equal("SocAnalyst, PlatformAdmin", deletion.ActorRole);
        Assert.Contains("\"source\":\"Manual\",\"status\":\"Open\"", deletion.DetailsJson, StringComparison.Ordinal);
        Assert.Equal("System", start.ActorRole);
        Assert.Contains("\"groupsWithRole\":\"11111111-1111-1111-1111-111111111111 = SocAnalyst\"", start.DetailsJson, StringComparison.Ordinal);
        Assert.Contains("\"apiKeys\":\"soar (SoarAutomation)\"", start.DetailsJson, StringComparison.Ordinal);
        Assert.Equal([("soar", true), ("Metrics token", false)], keys.Select(k => (k.Name, k.LastUsedUtc is not null)));
        Assert.Equal(["/metrics"], keys[1].LimitedTo);
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
    }

    /// <summary>Whoever steals the key of a mail gateway must not get to read every case with it.</summary>
    [Fact]
    public async Task KeyThatIsLimited_CanDoThatAndNothingElse()
    {
        using var factory = new ApiFactory(
            ("Security:ApiKeys:1:Name", "gateway"), ("Security:ApiKeys:1:Secret", $"{ApiKey}-2"), ("Security:ApiKeys:1:Roles:0", NineLivesRoles.SoarAutomation),
            ("Security:ApiKeys:1:Permissions:0", "artifacts:analyze"), ("Security:ApiKeys:1:Permissions:1", "admin:system"),
            ("Security:ApiKeys:2:Name", "alerts"), ("Security:ApiKeys:2:Secret", $"{ApiKey}-3"), ("Security:ApiKeys:2:Permissions:0", "cases:create"))
        { Inspector = new CalmInspector() };
        using var gateway = factory.CreateClient();
        gateway.DefaultRequestHeaders.Add("X-Api-Key", $"{ApiKey}-2");

        using var upload = await gateway.PostAsync("/api/v1/artifacts/analyze?fileName=a.txt", new ByteArrayContent("Hello"u8.ToArray()) { Headers = { ContentType = new("application/octet-stream") } });
        var stored = (await upload.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!;
        var me = await gateway.GetFromJsonAsync("/api/v1/rbac/me", NineLivesJsonContext.Default.RbacMeResponse);
        using var read = await gateway.GetAsync($"/api/v1/cases/{stored.CaseId}");

        Assert.Equal(HttpStatusCode.OK, upload.StatusCode);
        Assert.Equal(["artifacts:analyze"], me!.Permissions);
        Assert.Equal(HttpStatusCode.Forbidden, read.StatusCode);
        Assert.StartsWith("This API key is limited to artifacts:analyze, admin:system. Required permission: 'cases:read'", (await read.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse))!.Message, StringComparison.Ordinal);
        // A repeated request leads to the case, but not to what others have written into it
        using var sender = factory.CreateClient();
        sender.DefaultRequestHeaders.Add("X-Api-Key", $"{ApiKey}-3");
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var alert = new CreateCaseRequest("Alert", "The text of the alert", null, null, RunCyberbro: false) { ExternalId = "7" };
        var created = await CreateAsync(sender, alert);
        using var noted = await analyst.PatchAsJsonAsync($"/api/v1/cases/{created.CaseId}", new UpdateCaseRequest(Comment: "Something internal"), NineLivesJsonContext.Default.UpdateCaseRequest);
        using var repeated = await sender.PostAsJsonAsync("/api/v1/cases", alert, NineLivesJsonContext.Default.CreateCaseRequest);
        var answer = await repeated.Content.ReadAsStringAsync();
        Assert.Contains(created.CaseId, answer, StringComparison.Ordinal);
        Assert.Contains("\"existing\":true", answer, StringComparison.Ordinal);
        Assert.DoesNotContain("internal", answer, StringComparison.Ordinal);
        var reads = await factory.Services.GetRequiredService<IAuditAndCaseStore>().SearchAuditAsync(new AuditQuery("case.read"));
        Assert.DoesNotContain(reads.Entries, e => e.ResourceId == created.CaseId);

        foreach (var path in new[] { "cases/queue", "audit", "system", "block-list", "chambers" })
        {
            using var refused = await gateway.GetAsync($"/api/v1/{path}");
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        }
    }

    /// <summary>The playbook marks an email as read after the upload. When that fails, the email comes again in the next run.</summary>
    [Fact]
    public async Task UploadWithTheSameExternalId_IsNotAnalysedAgain()
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector() };
        using var gateway = factory.CreateClient();
        gateway.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        async Task<StaticArtifactAnalysisResult> UploadAsync(string content)
        {
            using var body = new ByteArrayContent(Encoding.UTF8.GetBytes(content)) { Headers = { ContentType = new("message/rfc822") } };
            using var answer = await gateway.PostAsync($"/api/v1/artifacts/analyze?externalId={Uri.EscapeDataString("<1@mail.example.com>")}", body);
            Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
            return (await answer.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!;
        }

        const string email = "From: a@example.com\r\nSubject: Hello\r\nMessage-ID: <1@mail.example.com>\r\n\r\nHello";
        var first = await UploadAsync(email);
        var again = await UploadAsync(email);
        using var toACase = await gateway.PostAsync($"/api/v1/artifacts/analyze?externalId=2&caseId={first.CaseId}", new ByteArrayContent("a"u8.ToArray()) { Headers = { ContentType = new("message/rfc822") } });

        // Whoever sends an email chooses its Message-ID. Another one with the same must not get the verdict of the first.
        var other = await UploadAsync(email.Replace("Hello", "Something else", StringComparison.Ordinal));

        Assert.Null(other.Existing);
        Assert.NotEqual(first.CaseId, other.CaseId);
        Assert.Equal((null, true, first.CaseId, first.Sha256), (first.Existing, again.Existing, again.CaseId, again.Sha256));
        Assert.Equal((first.Verdict, first.RiskScore, first.CaseVerdict), (again.Verdict, again.RiskScore, again.CaseVerdict));
        Assert.Equal(first.Explanation!.NotChecked, again.Explanation!.NotChecked);
        Assert.Equal(2, (await gateway.GetFromJsonAsync("/api/v1/cases/queue?status=all", NineLivesJsonContext.Default.CaseQueueResponse))!.Total);
        Assert.Equal(HttpStatusCode.BadRequest, toACase.StatusCode);
    }

    /// <summary>A clock that is wrong looks like a wrong secret when the ledger only says "invalid".</summary>
    [Theory]
    [InlineData(-400, true, "more than five minutes away")]
    [InlineData(0, false, "does not belong to this body")]
    public async Task RefusedSignature_HasItsReasonInTheLedger(int seconds, bool isRightSecret, string expected)
    {
        using var factory = new ApiFactory(("Sentinel:WebhookHmacSecret", HmacSecret));
        using var playbook = factory.CreateClient();
        const string body = """{"incidentId":"1","title":"t","severity":"Low"}""";
        var time = DateTimeOffset.UtcNow.AddSeconds(seconds).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        var signer = new SentinelHmacValidator(Options.Create(new SentinelOptions { WebhookHmacSecret = isRightSecret ? HmacSecret : "another-secret-for-the-signature" }), NullLogger<SentinelHmacValidator>.Instance);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/sentinel/incidents/ingest") { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        request.Headers.Add("X-NineLives-Timestamp", time);
        request.Headers.Add("X-NineLives-Signature", signer.ComputeSignature(Encoding.UTF8.GetBytes(body), time));

        using var answer = await playbook.SendAsync(request);
        var entry = (await factory.Services.GetRequiredService<IAuditAndCaseStore>().SearchAuditAsync(new AuditQuery("sentinel.ingest.rejected"))).Entries.Single();

        Assert.Equal(HttpStatusCode.Unauthorized, answer.StatusCode);
        Assert.Contains(expected, entry.DetailsJson, StringComparison.Ordinal);
    }

    /// <summary>The verdict of a harmless file must not read as that of the case to which it was added.</summary>
    [Fact]
    public async Task HarmlessFileInACase_ComesWithTheVerdictOfTheCase()
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector { Verdict = ThreatVerdict.Malicious } };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var id = (await CreateAsync(analyst, new CreateCaseRequest("a", null, "https://garden-club.org/a", null, RunCyberbro: false))).CaseId;

        using var upload = await analyst.PostAsync($"/api/v1/artifacts/analyze?fileName=a.txt&caseId={id}", new ByteArrayContent("Hello"u8.ToArray()) { Headers = { ContentType = new("application/octet-stream") } });
        var result = (await upload.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!;

        Assert.Equal((ThreatVerdict.Benign, ThreatVerdict.Malicious, 90), (result.Verdict, result.CaseVerdict, result.CaseRiskScore));

        // A mail gateway that shows the answer to somebody needs no second request for what nobody has checked
        var stored = (await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetCaseAsync(id))!;
        Assert.Equal(CaseExplainer.Explain(stored, DateTimeOffset.UtcNow).NotChecked, result.Explanation!.NotChecked);
        Assert.All(stored.ArtifactAnalyses, a => Assert.Null(a.Explanation));
    }

    [Fact]
    public async Task FileThatIsTooLarge_IsRefusedAsSuch()
    {
        using var factory = new ApiFactory(("Security:MaxSampleSizeBytes", "2000"));
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);

        using var upload = await analyst.PostAsync("/api/v1/artifacts/analyze?fileName=a.txt", new ByteArrayContent(new byte[2001]) { Headers = { ContentType = new("application/octet-stream") } });

        Assert.Equal((HttpStatusCode.RequestEntityTooLarge, "SampleTooLarge"), (upload.StatusCode, (await upload.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse))!.Error));
    }

    /// <summary>A client has to know whether to wait, to correct something or to give up.</summary>
    [Theory]
    [InlineData("CASE-NOPE", null, HttpStatusCode.NotFound, "NotFound")]
    [InlineData("CASE-ADHOC", "abc", HttpStatusCode.BadRequest, "ValidationError")]
    [InlineData("CASE-ADHOC", null, HttpStatusCode.ServiceUnavailable, "ChamberLimitReached")]
    public async Task LaunchThatIsNotPossible_SaysWhatToDo(string caseId, string? sample, HttpStatusCode status, string code)
    {
        using var factory = new ApiFactory(("Kasm:MaxConcurrentChambers", "1"));
        using var soar = factory.CreateClient();
        soar.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        using var first = await soar.PostAsJsonAsync("/api/v1/chambers/launch", new LaunchChamberRequest("CASE-ADHOC", null, null), NineLivesJsonContext.Default.LaunchChamberRequest);
        first.EnsureSuccessStatusCode();

        using var second = await soar.PostAsJsonAsync("/api/v1/chambers/launch", new LaunchChamberRequest(caseId, null, sample), NineLivesJsonContext.Default.LaunchChamberRequest);

        Assert.Equal((status, code), (second.StatusCode, (await second.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse))!.Error));
        Assert.Equal(status == HttpStatusCode.ServiceUnavailable, second.Headers.RetryAfter is not null);
    }

    /// <summary>Anyone can put pages at a hoster, so one of them says nothing about the others. Neither does a short link.</summary>
    [Theory]
    [InlineData("https://storage.googleapis.com/garden-{0}/index.html")]
    [InlineData("https://forms.office.com/Pages/ResponsePage.aspx?id={0}")]
    [InlineData("https://tinyurl.com/garden{0}")]
    public async Task PagesOfAHoster_AreLookedAtOneByOne(string link)
    {
        var inspector = new CalmInspector();
        using var factory = new ApiFactory() { Inspector = inspector };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        string Email(int count) => "From: a@garden-club.org\r\nTo: ana@contoso.example\r\nSubject: Plan\r\nContent-Type: text/html\r\n\r\n" +
            string.Concat(Enumerable.Range(1, count).Select(i => $"<a href=\"{string.Format(System.Globalization.CultureInfo.InvariantCulture, link, i)}\">Plan</a>"));

        Assert.Equal(ThreatVerdict.Benign, (await UploadAsync(analyst, factory, "a.eml", Email(10), visits: true)).Verdict);
        Assert.Equal(ThreatVerdict.Unknown, (await UploadAsync(analyst, factory, "b.eml", Email(11), visits: true)).Verdict);
    }

    /// <summary>A shortcut that a link downloads is opened by whoever clicked, like one in an email.</summary>
    [Fact]
    public async Task DownloadedShortcut_LeadsToAPageThatNobodyHasSeen()
    {
        var shortcut = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("plan.url", "[InternetShortcut]\r\nURL=https://flowers.example.org/login\r\n"u8);
        using var factory = new ApiFactory() { Inspector = new CalmInspector { Download = shortcut } };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);

        var created = await CreateAsync(analyst, new CreateCaseRequest("a", "https://garden-club.org/plan.url", null, null) { RunCyberbro = false });

        Assert.Equal(ThreatVerdict.Unknown, created.Verdict);
    }

    /// <summary>
    /// Outlook sends the original as an attachment of an empty message, with numbers in its subject. The security team wants to
    /// see what was reported and by whom.
    /// </summary>
    [Theory]
    [InlineData("3|0ffdb402-ec03-42c8-5d32-08d4f37bb517|203.0.113.5|hr@garden-club.org|(Plan)", "Ana <ana@contoso.example>", "mixed", "See below", "Reported email: Your plan", "Reported by Ana <ana@contoso.example> (unverified sender): \u201CSee below\u201D")]
    [InlineData("Look at this", "Ana <ana@contoso.example>", "mixed", "", "Reported email: Your plan", "Reported by Ana <ana@contoso.example> (unverified sender): \u201CLook at this\u201D")]
    [InlineData("Fwd: Your plan", "Ana <ana@contoso.example>", "mixed", "", "Reported email: Your plan", "Reported by Ana <ana@contoso.example> (unverified sender)")]
    [InlineData("Your invoice", "Bo <bo@contoso.example>", "mixed", "Please pay the invoice. The old email is attached.", "Reported email: Your invoice", null)]
    [InlineData("Undeliverable: Your plan", "Postmaster <postmaster@contoso.example>", "mixed", "", "Reported email: Undeliverable: Your plan", null)]
    [InlineData("Undeliverable: Your plan", "Mail <noreply@mta.example.net>", "report; report-type=delivery-status", "", "Reported email: Undeliverable: Your plan", null)]
    public async Task ReportOfAnEmail_IsNamedAfterTheOriginal(string subject, string from, string type, string text, string title, string? activity)
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector() };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var email = $"From: {from}\r\nTo: reports@contoso.example\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/{type}; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n{text}\r\n" +
            "--b\r\nContent-Type: message/rfc822\r\n\r\nFrom: hr@garden-club.org\r\nTo: ana@contoso.example\r\nSubject: Your plan\r\n\r\nHello\r\n--b--\r\n";

        var stored = await UploadAsync(analyst, factory, "user-report.eml", email, visits: true);

        Assert.Equal((title, activity), (stored.Title, stored.Activity?.SingleOrDefault()?.Summary));
    }

    /// <summary>
    /// In a campaign, everybody reports the same email. Each report is a case of its own, because the sender decides how much two
    /// emails look alike, and the analyst can close those together that look the same.
    /// </summary>
    [Fact]
    public async Task SameEmailReportedAgain_IsOfferedForClosing()
    {
        var inspector = new CalmInspector();
        using var factory = new ApiFactory() { Inspector = inspector };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var first = await UploadAsync(analyst, factory, "user-report.eml", ReportedEmail("Ana"), visits: true);
        var second = await UploadAsync(analyst, factory, "user-report.eml", ReportedEmail("Bo"), visits: true);
        var written = await UploadAsync(analyst, factory, "user-report.eml", ReportedEmail("Di", "I have entered my password!"), visits: true);
        inspector.Verdict = ThreatVerdict.Malicious;
        var later = await UploadAsync(analyst, factory, "user-report.eml", ReportedEmail("Cy"), visits: true);

        var found = await SameEmailAsync(analyst, first.CaseId);

        Assert.Equal(4, new[] { first, second, written, later }.Select(c => c.CaseId).Distinct().Count());
        Assert.Equal(ThreatVerdict.Malicious, later.Verdict);
        Assert.Equal((second.CaseId, "Bo <Bo@contoso.example> (unverified sender)", 1, 2), (Assert.Single(found.Cases).CaseId, found.Cases[0].Reporter, found.Cases[0].ActivityCount, found.Others));
        Assert.EndsWith("\u201CI have entered my password!\u201D", Assert.Single(written.Activity!).Summary, StringComparison.Ordinal);
        Assert.Equal(2, (await SameEmailAsync(analyst, written.CaseId)).Cases.Count);
        var queue = (await factory.Services.GetRequiredService<IAuditAndCaseStore>().QueryCasesAsync(new CaseQuery())).Cases;
        Assert.All(queue, c => Assert.Equal(4, c.OpenReportCount));

        // The queue and the table for a spreadsheet show what somebody wrote with the report, without opening the case
        Assert.Equal(new CaseReporter("Di <Di@contoso.example>", IsConfirmed: false, "I have entered my password!") { Address = "Di@contoso.example", ReportedInteraction = true }, written.Reporter);
        Assert.Equal(("Di <Di@contoso.example>", "I have entered my password!"), queue.Where(c => c.CaseId == written.CaseId).Select(c => (c.ReportedBy, c.ReporterMessage)).Single());
        Assert.Null(queue.Single(c => c.CaseId == first.CaseId).ReporterMessage);
        Assert.Contains(",Di <Di@contoso.example> (unverified sender),I have entered my password!", await analyst.GetStringAsync("/api/v1/cases/export.csv"), StringComparison.Ordinal);

        // "What happened to the email that I reported?"
        async Task<IEnumerable<string>> FindAsync(string text) => (await factory.Services.GetRequiredService<IAuditAndCaseStore>().QueryCasesAsync(new CaseQuery { Search = text })).Cases.Select(c => c.CaseId);
        Assert.Equal([second.CaseId], await FindAsync("bo@CONTOSO.example"));
        Assert.Equal(4, (await FindAsync("hr@garden-club.org")).Count());

        // Only what looks the same and has not changed since the analyst has seen it
        async Task<(string[] Closed, string[] Left)> CloseAsync(params SeenCase[] cases)
        {
            using var response = await analyst.PostAsJsonAsync($"/api/v1/cases/{first.CaseId}/same-email/close", new CloseCasesRequest(CaseClassification.TruePositive, "Blocked", cases), NineLivesJsonContext.Default.CloseCasesRequest);
            response.EnsureSuccessStatusCode();
            var answer = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ClosedCases))!;
            return ([.. answer.Closed], [.. answer.Left]);
        }

        Assert.Equivalent((Array.Empty<string>(), new[] { second.CaseId, written.CaseId, later.CaseId, "CASE-NONE" }), await CloseAsync(new(second.CaseId, 0), new(written.CaseId, 1), new(later.CaseId, 1), new("CASE-NONE", 1)), strict: true);
        Assert.Equivalent((new[] { second.CaseId }, Array.Empty<string>()), await CloseAsync(new SeenCase(second.CaseId, 1)), strict: true);
        var after = (await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetCaseAsync(second.CaseId))!;
        Assert.Equal((CaseStatus.Closed, CaseClassification.TruePositive, "Blocked"), (after.Status, after.Resolution!.Classification, after.Resolution.Comment));
        Assert.Empty((await SameEmailAsync(analyst, first.CaseId)).Cases);

        using var viewer = await SignInAsync(factory, NineLivesRoles.SocViewer);
        using var refused = await viewer.PostAsJsonAsync($"/api/v1/cases/{first.CaseId}/same-email/close", new CloseCasesRequest(CaseClassification.TruePositive, "Blocked", [new(later.CaseId, 1)]), NineLivesJsonContext.Default.CloseCasesRequest);
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
    }

    /// <summary>An analyst with two tabs must not be locked out by the console itself, but a script gets what is set.</summary>
    [Fact]
    public async Task RequestsPerMinute_AreThreeTimesAsManyForAPerson()
    {
        using var factory = new ApiFactory(("Security:RateLimitRequestsPerMinute", "4"));
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        using var script = factory.CreateClient();
        script.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);

        async Task<int> CountAsync(HttpClient client)
        {
            for (var count = 0; count < 50; count++)
            {
                using var response = await client.GetAsync("/api/v1/rbac/me");
                if (response.StatusCode == HttpStatusCode.TooManyRequests)
                {
                    return count;
                }
            }

            return int.MaxValue;
        }

        Assert.Equal((12, 4), (await CountAsync(analyst), await CountAsync(script)));
    }

    /// <summary>A script with a wrong key must not look like an outage to the reverse proxy or to the monitoring.</summary>
    [Fact]
    public async Task ProbesAndMetrics_AreNotStoppedByWhatOthersAsk()
    {
        const string token = "a-token-only-for-the-tests-0123456789abcdef";
        using var factory = new ApiFactory(("Security:RateLimitRequestsPerMinute", "4"), ("Security:MetricsToken", token));
        using var unknown = factory.CreateClient();
        var answers = new List<HttpStatusCode>();
        for (var i = 0; i < 6; i++)
        {
            using var response = await unknown.GetAsync("/api/v1/rbac/me");
            answers.Add(response.StatusCode);
        }

        using var healthy = await unknown.GetAsync("/healthz");
        using var ready = await unknown.GetAsync("/readyz");
        using var request = new HttpRequestMessage(HttpMethod.Get, "/metrics") { Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) } };
        using var metrics = await unknown.SendAsync(request);

        using var guess = new HttpRequestMessage(HttpMethod.Get, "/healthz") { Headers = { { "X-Api-Key", "a-guess" } } };
        using var guessed = await unknown.SendAsync(guess);

        Assert.Equal(HttpStatusCode.TooManyRequests, answers[^1]);
        Assert.Equal(HttpStatusCode.TooManyRequests, guessed.StatusCode);
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.OK], new[] { healthy.StatusCode, ready.StatusCode, metrics.StatusCode });
    }

    /// <summary>All tabs of a browser share one session. A page that still shows another name must not act with it.</summary>
    [Theory]
    [InlineData("socanalyst%40corp.local", HttpStatusCode.OK)]
    [InlineData("somebody.else%40corp.local", HttpStatusCode.Conflict)]
    [InlineData("%zz", HttpStatusCode.Conflict)]
    public async Task PageOfAnotherPerson_ChangesNothing(string person, HttpStatusCode expected)
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var stored = await CreateAsync(analyst, new CreateCaseRequest("a", "text", null, null) { RunCyberbro = false });
        var name = (await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetCaseAsync(stored.CaseId))!.CreatedBy;
        analyst.DefaultRequestHeaders.Add("X-NineLives-Person", person.Replace("socanalyst%40corp.local", Uri.EscapeDataString(name), StringComparison.Ordinal));

        using var response = await analyst.PatchAsJsonAsync($"/api/v1/cases/{stored.CaseId}", new UpdateCaseRequest(Comment: "noted"), NineLivesJsonContext.Default.UpdateCaseRequest);

        Assert.Equal(expected, response.StatusCode);
        Assert.Equal(expected == HttpStatusCode.Conflict, (await response.Content.ReadAsStringAsync()).Contains("SessionChanged", StringComparison.Ordinal));
        Assert.Equal(expected == HttpStatusCode.OK, (await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetCaseAsync(stored.CaseId))!.Activity?.Any(a => a.Comment == "noted") ?? false);

        // Whoever signs out wants nobody to be signed in
        Assert.Equal(HttpStatusCode.OK, (await analyst.PostAsync("/api/v1/auth/logout", null)).StatusCode);
    }

    /// <summary>Two analysts have the case open, and the reporter must not hear two different things.</summary>
    [Fact]
    public async Task AnswerToTheReporter_IsKnownToEverybody()
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        using var colleague = await SignInAsync(factory, NineLivesRoles.DetonationOperator);
        var reported = await UploadAsync(analyst, factory, "user-report.eml", ReportedEmail("Ana", "Is this real?"), visits: false);
        Task<HttpResponseMessage> AnswerAsync(HttpClient client, bool isAnswered, int seen) =>
            client.PatchAsJsonAsync($"/api/v1/cases/{reported.CaseId}", new UpdateCaseRequest(ExpectedActivityCount: seen) { IsReporterAnswered = isAnswered }, NineLivesJsonContext.Default.UpdateCaseRequest);

        using var first = await AnswerAsync(analyst, true, reported.Activity!.Count);
        using var second = await AnswerAsync(colleague, true, reported.Activity.Count);

        Assert.Equal((HttpStatusCode.OK, HttpStatusCode.Conflict), (first.StatusCode, second.StatusCode));
        Assert.Contains("Answered the reporter", await second.Content.ReadAsStringAsync());
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var reply = (await colleague.GetFromJsonAsync($"/api/v1/cases/{reported.CaseId}/reply", NineLivesJsonContext.Default.ReporterReply))!;
        Assert.Equal((await store.GetCaseAsync(reported.CaseId))!.Activity![^1].Actor, reply.Answered?.By);
        Assert.Equal(reply.Answered!.AtUtc, (await store.QueryCasesAsync(new CaseQuery())).Cases.Single(c => c.CaseId == reported.CaseId).ReporterAnsweredAtUtc);
        Assert.Contains((await store.GetAuditEntriesAsync(5)), e => e.Action == "case.update" && e.DetailsJson.Contains("\"reporterAnswered\":\"true\"", StringComparison.Ordinal));

        // Later there is a result to tell, or it was a mistake
        using var later = await AnswerAsync(colleague, true, reported.Activity.Count + 1);
        using var back = await AnswerAsync(colleague, false, reported.Activity.Count + 2);
        Assert.Equal((HttpStatusCode.OK, HttpStatusCode.OK), (later.StatusCode, back.StatusCode));
        Assert.Null((await store.GetCaseAsync(reported.CaseId))!.ReporterAnswer);

        // Somebody else writes something, and nobody has answered them
        using var again = await AnswerAsync(colleague, true, reported.Activity.Count + 3);
        again.EnsureSuccessStatusCode();
        foreach (var (person, words, isAnswered) in new[] { ("Bo", "", true), ("Cy", "I have entered my password!", false) })
        {
            using var added = await analyst.PostAsJsonAsync(
                "/api/v1/artifacts/analyze", new AnalyzeSampleRequest("user-report.eml", Encoding.UTF8.GetBytes(ReportedEmail(person, words)), reported.CaseId) { RunCyberbroHashLookup = false }, NineLivesJsonContext.Default.AnalyzeSampleRequest);
            added.EnsureSuccessStatusCode();
            Assert.Equal(isAnswered, (await store.GetCaseAsync(reported.CaseId))!.ReporterAnswer is not null);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData(true)]
    public async Task ClosingAfterAcknowledgement_RequiresFinalReplyUnlessSentWithDecision(bool? sentAtClose)
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var reported = await UploadAsync(analyst, factory, "user-report.eml", ReportedEmail("Ana", "Is this real?"), visits: false);
        var url = $"/api/v1/cases/{reported.CaseId}";
        using var receipt = await analyst.PatchAsJsonAsync(url, new UpdateCaseRequest { IsReporterAnswered = true }, NineLivesJsonContext.Default.UpdateCaseRequest);
        receipt.EnsureSuccessStatusCode();
        using var close = await analyst.PatchAsJsonAsync(url,
            new UpdateCaseRequest(CaseStatus.Closed, Classification: CaseClassification.TruePositive, Comment: "Confirmed")
            { IsReporterAnswered = sentAtClose }, NineLivesJsonContext.Default.UpdateCaseRequest);
        close.EnsureSuccessStatusCode();
        var saved = (await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetCaseAsync(reported.CaseId))!;
        Assert.Contains(saved.Activity!, entry => entry.Summary == "Answered the reporter");
        Assert.Equal(sentAtClose == true, saved.ReporterAnswer is not null);
        var queue = await analyst.GetFromJsonAsync("/api/v1/cases/queue?status=all&needsFollowUp=reply", NineLivesJsonContext.Default.CaseQueueResponse);
        Assert.Equal(sentAtClose != true, queue!.Cases.Any(c => c.CaseId == reported.CaseId));
    }

    /// <summary>Forty newsletters in a morning get one finding, but nothing is closed that has changed since somebody saw the list.</summary>
    [Fact]
    public async Task SelectedCases_AreClosedTogetherUnlessSomebodyHasChangedThem()
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        using var operatorOfChambers = await SignInAsync(factory, NineLivesRoles.DetonationOperator);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var ids = new List<string>();
        for (var i = 0; i < 4; i++)
        {
            ids.Add((await CreateAsync(analyst, new CreateCaseRequest($"Newsletter {i}", "text", null, null) { RunCyberbro = false })).CaseId);
        }

        var seen = (await store.QueryCasesAsync(new CaseQuery())).Cases.Where(c => ids.Contains(c.CaseId)).OrderBy(c => ids.IndexOf(c.CaseId)).Select(c => new SeenCase(c.CaseId, c.ActivityCount)).ToList();
        using var taken = await operatorOfChambers.PatchAsJsonAsync($"/api/v1/cases/{ids[1]}", new UpdateCaseRequest(AssignedTo: "ana@corp.local"), NineLivesJsonContext.Default.UpdateCaseRequest);
        taken.EnsureSuccessStatusCode();

        Task<HttpResponseMessage> CloseAsync(HttpClient client, CaseClassification? classification, string comment, params SeenCase[] cases) =>
            client.PostAsJsonAsync("/api/v1/cases/close", new CloseCasesRequest(classification, comment, cases), NineLivesJsonContext.Default.CloseCasesRequest);
        using var response = await CloseAsync(analyst, CaseClassification.FalsePositive, "Subscribed to it.", [.. seen.Take(3), seen[0], new SeenCase("CASE-NONE", 0)]);
        var answer = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ClosedCases))!;

        Assert.Equal(([ids[0], ids[2]], [ids[1], "CASE-NONE"]), (answer.Closed, answer.Left), (a, b) => a.Item1.SequenceEqual(b.Item1) && a.Item2.SequenceEqual(b.Item2));
        Assert.Empty(answer.AlreadyClosed);

        // The same request again, as after an answer that got lost
        using var again = await CloseAsync(analyst, CaseClassification.TruePositive, "Another finding.", [.. seen.Take(3)]);
        var second = (await again.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ClosedCases))!;
        Assert.Equal(([], [ids[1]], [ids[0], ids[2]]), (second.Closed, second.Left, second.AlreadyClosed), (a, b) => a.Item1.SequenceEqual(b.Item1) && a.Item2.SequenceEqual(b.Item2) && a.Item3.SequenceEqual(b.Item3));
        Assert.Equal([CaseStatus.Closed, CaseStatus.Open, CaseStatus.Closed, CaseStatus.Open], await Task.WhenAll(ids.Select(async id => (await store.GetCaseAsync(id))!.Status)));
        Assert.Equal("Subscribed to it.", (await store.GetCaseAsync(ids[0]))!.Resolution!.Comment);
        Assert.Equal([ids[2], ids[0]], (await store.GetAuditEntriesAsync(50)).Where(e => e.DetailsJson.Contains("FalsePositive", StringComparison.Ordinal)).Select(e => e.ResourceId));

        // A colleague decides about their own case, also when nothing has changed since
        using var own = await CloseAsync(analyst, CaseClassification.FalsePositive, "a", new SeenCase(ids[1], (await store.GetCaseAsync(ids[1]))!.Activity!.Count));
        Assert.Equal([ids[1]], (await own.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ClosedCases))!.Left);

        using var viewer = await SignInAsync(factory, NineLivesRoles.SocViewer);
        Assert.Equal(
            [HttpStatusCode.Forbidden, HttpStatusCode.BadRequest, HttpStatusCode.BadRequest, HttpStatusCode.BadRequest, HttpStatusCode.BadRequest],
            (await Task.WhenAll(
                CloseAsync(viewer, CaseClassification.FalsePositive, "a", seen[3]), CloseAsync(analyst, null, "a", seen[3]), CloseAsync(analyst, CaseClassification.FalsePositive, " ", seen[3]),
                CloseAsync(analyst, CaseClassification.FalsePositive, "a"), CloseAsync(analyst, CaseClassification.FalsePositive, "a", [.. Enumerable.Range(0, 201).Select(i => new SeenCase($"CASE-{i}", 0))]))).Select(r => r.StatusCode));
        Assert.Equal(CaseStatus.Open, (await store.GetCaseAsync(ids[3]))!.Status);
    }

    /// <summary>What an analyst closes without looking at it must have nothing new in it.</summary>
    [Theory]
    [InlineData("<p>Hello", "<p>Pay 4400 to account 12345678. Hello")]
    [InlineData("<p>Hello", "<p>\U0001D40F\U0001D41A\U0001D432 \U0001D7CF\U0001D7D0\U0001D7D1. Hello")]
    [InlineData("<p>Hello", "<p>\u8BF7\u4ED8\u6B3E Hello")]
    [InlineData("do not pay", "do pay")]
    [InlineData("111 222 333", "444 555 666")]
    [InlineData("END", "END Pay now.")]
    [InlineData("Hello Ana", "Dear Ana")]
    [InlineData("https://files.garden-club.org/plan", "https://files.garden-club.org/other")]
    [InlineData("https://bit.ly/a?b=1", "https://bit.ly/a?b=2")]
    [InlineData("client_id=1", "client_id=2")]
    [InlineData("mailto:desk@garden-club.org", "mailto:desk@flowers.example.net")]
    [InlineData("https://pictures.garden-club.org/a.png", "https://pictures.garden-club.org/b.png")]
    [InlineData("From: hr@garden-club.org", "From: it@garden-club.org")]
    [InlineData("Reply-To: a@garden-club.org", "Reply-To: b@garden-club.org")]
    [InlineData("dmarc=pass", "dmarc=fail")]
    [InlineData("AA==", "AQ==")]
    [InlineData("iVBORw0KGgo=", "iVBORw0KGgoA")]
    [InlineData("--c--", "--c\r\nContent-Type: application/octet-stream; name=d.bin\r\n\r\nA\r\n--c--")]
    [InlineData("--c--", "--c\r\nContent-Type: message/rfc822\r\n\r\nFrom: a@garden-club.org\r\nTo: b@garden-club.org\r\nSubject: Room\r\n\r\nPay 4400\r\n--c--")]
    [InlineData("Subject: 3|a|b", "Subject: I have entered my password")]
    [InlineData("Subject: 3|a|b", "Subject: Phishing: I have entered my password")]
    public async Task EmailThatIsDifferent_IsNotOffered(string text, string other)
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector() };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var email = ReportedEmail("Ana");
        var changed = email.Replace(text, other);
        Assert.NotEqual(email, changed);

        var first = await UploadAsync(analyst, factory, "user-report.eml", email, visits: true);
        await UploadAsync(analyst, factory, "user-report.eml", changed, visits: true);
        await UploadAsync(analyst, factory, "user-report.eml", ReportedEmail("Bo").Replace("Subject: 3|a|b", "Subject: FW: Your plan"), visits: true);

        var found = await SameEmailAsync(analyst, first.CaseId);
        Assert.Equal([$"Bo <Bo@contoso.example>{StaticArtifactAnalyzer.NotConfirmed}"], found.Cases.Select(c => c.Reporter));
        Assert.Equal(1, found.Others);
    }

    /// <summary>Microsoft writes the recipient into every link that it replaces, also in the plain text.</summary>
    [Fact]
    public async Task SameEmailBehindSafeLinks_IsOffered()
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector() };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        static string Wrapped(string person, string site) =>
            $"https://aus01.safelinks.protection.outlook.com/?url=https%3A%2F%2F{site}%2Fplan%3Ffor%3D{person}&data=05%7C02%7C{person}%40contoso.example%7C{person.Length}a&sdata={person}xyz%3D{new string('a', 2500)}&reserved=0";
        static string Email(string person, string site = "files.garden-club.org") => ReportedEmail(person).Replace("The plain text for", $"The plan: {Wrapped(person, site)} for")
            .Replace($"https://files.garden-club.org/plan?for={person}", Wrapped(person, site).Replace("&", "&amp;"));

        var first = await UploadAsync(analyst, factory, "user-report.eml", Email("Ana"), visits: true);
        var second = await UploadAsync(analyst, factory, "user-report.eml", Email("Bo"), visits: true);
        await UploadAsync(analyst, factory, "user-report.eml", Email("Cy", "sign-in.example.net"), visits: true);

        var found = await SameEmailAsync(analyst, first.CaseId);
        Assert.Equal((second.CaseId, 1), (Assert.Single(found.Cases).CaseId, found.Others));
    }

    /// <summary>A note of a colleague, or somebody who has taken the case, is a reason to look at it.</summary>
    [Fact]
    public async Task CaseThatSomebodyWorksOn_IsNotOffered()
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector() };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var first = await UploadAsync(analyst, factory, "user-report.eml", ReportedEmail("Ana"), visits: true);
        foreach (var change in (UpdateCaseRequest[])[new(Comment: "Reset the password first"), new(AssignedTo: "bo@contoso.example"), new(CaseStatus.InProgress)])
        {
            var other = await UploadAsync(analyst, factory, "user-report.eml", ReportedEmail("Bo"), visits: true);
            Assert.Contains((await SameEmailAsync(analyst, first.CaseId)).Cases, c => c.CaseId == other.CaseId);
            using var changed = await analyst.PatchAsync($"/api/v1/cases/{other.CaseId}", JsonContent.Create(change, NineLivesJsonContext.Default.UpdateCaseRequest));
            changed.EnsureSuccessStatusCode();
        }

        var found = await SameEmailAsync(analyst, first.CaseId);
        Assert.Equal((0, 3), (found.Cases.Count, found.Others));
        foreach (var body in (string[])["{}", "{\"comment\":\"a\",\"cases\":[{\"caseId\":\"CASE-1\",\"activityCount\":1}]}", "{\"classification\":\"TruePositive\",\"comment\":\"a\",\"cases\":[null]}", "{\"classification\":\"TruePositive\",\"comment\":\"a\",\"cases\":[{}]}"])
        {
            using var refused = await analyst.PostAsync($"/api/v1/cases/{first.CaseId}/same-email/close", new StringContent(body, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        }
    }

    private static async Task<SameEmailCases> SameEmailAsync(HttpClient client, string caseId) =>
        (await client.GetFromJsonAsync($"/api/v1/cases/{caseId}/same-email", NineLivesJsonContext.Default.SameEmailCases))!;

    private static string ReportedEmail(string person, string text = "") =>
        $"From: {person} <{person}@contoso.example>\r\nTo: reports@contoso.example\r\nSubject: 3|a|b\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\nContent-Type: text/plain\r\n\r\n{text}\r\n--a\r\nContent-Type: message/rfc822\r\n\r\n" +
        $"Received: from x by mx.contoso.example for {person}\r\nAuthentication-Results: mx.contoso.example; dmarc=pass\r\nFrom: hr@garden-club.org\r\nReply-To: a@garden-club.org\r\nTo: {person} <{person}@contoso.example>\r\nSubject: Your plan\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n" +
        $"--c\r\nContent-Type: text/plain\r\n\r\nThe plain text for {person.ToLowerInvariant()}@contoso.example\r\n--c\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hello {person}, do not pay to 111 222 333.</p><a href=\"https://files.garden-club.org/plan?for={person}\">Plan</a>" +
        $"<a href=\"https://bit.ly/a?b=1\">More</a><p>The plan of the club for this week is ready at https://files.garden-club.org/plan?me={person} and everybody can have a look at it.</p><a href=\"mailto:desk@garden-club.org\">Desk</a><a href=\"https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=1&amp;scope=openid\">Sign in</a><img src=\"https://pictures.garden-club.org/a.png\"><p>{string.Concat(Enumerable.Repeat("The garden. ", 500))}END</p>\r\n" +
        "--c\r\nContent-Type: image/png; name=logo.png\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n--c\r\nContent-Type: application/octet-stream; name=b.bin\r\nContent-Transfer-Encoding: base64\r\n\r\nAA==\r\n--c--\r\n--a--\r\n";

    [Fact]
    public void ReporterFromTheOwnOrganisation_IsConfirmed()
    {
        const string email = "Received: from a by b.eurprd04.prod.outlook.com with HTTPS; Mon, 21 Dec 2026 15:20:15 +0000\r\nX-MS-Exchange-Organization-AuthAs: Internal\r\nFrom: Ana <ana@contoso.com>\r\nTo: reports@contoso.com\r\nSubject: Phishing: Your plan\r\nMIME-Version: 1.0\r\nContent-Type: message/rfc822\r\n\r\n" +
            "From: hr@garden-club.org\r\nTo: undisclosed-recipients:;\r\nSubject: Your plan\r\n\r\nHello ana@contoso.com";

        var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email));

        Assert.Equal(("Your plan", "Ana <ana@contoso.com>"), (StaticArtifactAnalyzer.FindReportedEmail(result)?.Email?.Subject, StaticArtifactAnalyzer.FindReporter(result)?.Name));
        Assert.Equal((true, null), (result.Email!.IsFromColleague, StaticArtifactAnalyzer.FindReportedEmail(result)!.Email!.IsFromColleague));
        Assert.Equal(["hr@garden-club.org", "garden-club.org"], result.CarvedIocs.Where(i => i.Type is IocType.Email or IocType.Domain).Select(i => i.Value));
    }

    /// <summary>Automation reads the answer and not the case.</summary>
    [Theory]
    [InlineData(ThreatVerdict.Malicious, true, ThreatVerdict.Malicious, "Its links and threat intelligence make this Malicious.")]
    [InlineData(ThreatVerdict.Benign, false, ThreatVerdict.Unknown, "Not every link was opened")]
    [InlineData(ThreatVerdict.Benign, true, ThreatVerdict.Benign, "")]
    public async Task AnswerToAnUpload_KnowsWhatTheCaseKnows(ThreatVerdict page, bool visits, ThreatVerdict expected, string finding)
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector { Verdict = page } };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var existing = await CreateAsync(analyst, new CreateCaseRequest("a", "text", null, null) { RunCyberbro = false });
        foreach (var caseId in new[] { null, existing.CaseId })
        {
            using var response = await analyst.PostAsJsonAsync(
                "/api/v1/artifacts/analyze", new AnalyzeSampleRequest("a.url", "[InternetShortcut]\r\nURL=https://garden-club.org/a\r\n"u8.ToArray(), caseId) { RunCyberbroHashLookup = false, RunPhishingInspection = visits },
                NineLivesJsonContext.Default.AnalyzeSampleRequest);
            var result = await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult);

            Assert.Equal((expected, true), (result!.Verdict, result.Findings.Any(f => f.Contains(finding, StringComparison.Ordinal))));
            Assert.Contains(await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetAuditEntriesAsync(1), e => e.Action == "sample.analyze" && e.DetailsJson.Contains($"\"{expected}\"", StringComparison.Ordinal));
        }

        var stored = await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetCaseAsync(existing.CaseId);
        Assert.Contains(stored!.Activity!, a => a.Summary == $"Analysed a.url: {expected}");
    }

    /// <summary>People leave out what a browser adds. Without it, a harmless address looked like an attack.</summary>
    [Theory]
    [InlineData("suspicious-login[.]example/verify", "https://suspicious-login.example/verify")]
    [InlineData("garden-club.org", "https://garden-club.org")]
    [InlineData("hxxp://garden-club[.]org", "http://garden-club.org")]
    [InlineData("ask Lena about it", null)]
    public async Task TargetLink_CanBeWrittenAsPeopleDo(string target, string? opened)
    {
        var inspector = new CalmInspector();
        using var factory = new ApiFactory() { Inspector = inspector };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);

        using var response = await analyst.PostAsJsonAsync("/api/v1/cases", new CreateCaseRequest("a", null, target, null) { RunCyberbro = false }, NineLivesJsonContext.Default.CreateCaseRequest);

        Assert.Equal(opened is null ? HttpStatusCode.BadRequest : HttpStatusCode.Created, response.StatusCode);
        Assert.Equal(opened is null ? [] : [opened], inspector.Asked);
    }

    /// <summary>The one who starts a browser is not always the one who looks, and a report must not name the wrong person.</summary>
    [Fact]
    public async Task Case_SaysWhoStartedOpenedAndBurnedAChamber()
    {
        using var factory = new ApiFactory();
        using var ana = await SignInAsync(factory, NineLivesRoles.DetonationOperator);
        using var otto = await SignInAsync(factory, NineLivesRoles.DetonationOperator, "otto@contoso.example");
        var created = await CreateAsync(ana, new CreateCaseRequest("a", "hxxps://1[.]1[.]1[.]1/login?a=1&b=2", null, null) { RunCyberbro = false, RunPhishingInspection = false });
        using var launch = await ana.PostAsJsonAsync(
            "/api/v1/chambers/launch", new LaunchChamberRequest(created.CaseId, "hxxps://1[.]1[.]1[.]1/login?a=1&b=2", null, NekoBrowserProfile.Firefox, 10), NineLivesJsonContext.Default.LaunchChamberRequest);
        var id = (await launch.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber))!.ChamberId;
        async Task<string> ReportAsync() => await ana.GetStringAsync($"/api/v1/cases/{created.CaseId}/export/report");
        var before = await ReportAsync();
        foreach (var path in new[] { "token", "token", "burn" })
        {
            using var done = await otto.PostAsync($"/api/v1/chambers/{id}/{path}", null);
            Assert.True(done.IsSuccessStatusCode);
        }

        const string browser = "an isolated Firefox with hxxps://1[.]1[.]1[.]1/login?a=1&b=2";
        var stored = (await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetCaseAsync(created.CaseId))!;
        Assert.Equal(
            [("ana@contoso.example", $"Started {browser}"), ("otto@contoso.example", $"Opened {browser}"), ("otto@contoso.example", $"Burned {browser}")],
            stored.Activity!.Where(a => a.Summary.Contains("isolated")).Select(a => (a.Actor, a.Summary)));
        Assert.Contains("The link was not opened.", before);
        Assert.Contains("Nobody opened it.", before);
        var after = await ReportAsync();
        Assert.DoesNotContain("The link was not opened.", after);
        Assert.Contains("Opened by otto@contoso.example on ", after);

        // In the console it is copied without a link that works, and with an "&" that the ledger writes in another way
        foreach (var typed in new[] { "hxxps://1[.]1[.]1[.]1/login?a=1&b=2", "https://1.1.1.1/login?a=1&b=2" })
        {
            var found = await ana.GetFromJsonAsync($"/api/v1/audit?q={Uri.EscapeDataString(typed)}", NineLivesJsonContext.Default.AuditQueryResponse);
            Assert.Equal(["chamber.access_token.issued", "chamber.access_token.issued", "chamber.launch"], found!.Entries.Select(e => e.Action));
        }
    }

    /// <summary>What an administrator does with a browser must not hide a colleague's note, or stop an analyst who closes the case.</summary>
    [Fact]
    public async Task ChamberInTheHistory_HidesNoNoteAndStopsNobody()
    {
        using var factory = new ApiFactory();
        using var ana = await SignInAsync(factory, NineLivesRoles.DetonationOperator);
        using var root = await SignInAsync(factory, NineLivesRoles.PlatformAdmin, "root@contoso.example");
        var id = (await CreateAsync(ana, new CreateCaseRequest("a", "https://1.1.1.1/login", null, null) { RunCyberbro = false, RunPhishingInspection = false })).CaseId;
        using var noted = await ana.PatchAsJsonAsync($"/api/v1/cases/{id}", new UpdateCaseRequest(Comment: "Waiting for the user"), NineLivesJsonContext.Default.UpdateCaseRequest);
        var seen = (await noted.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!.Activity!.Count;
        using var launch = await ana.PostAsJsonAsync("/api/v1/chambers/launch", new LaunchChamberRequest(id, "https://1.1.1.1/other", null, NekoBrowserProfile.Firefox, 10), NineLivesJsonContext.Default.LaunchChamberRequest);
        var chamber = (await launch.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber))!.ChamberId;
        foreach (var (client, path) in new[] { (ana, "token"), (root, "quarantine"), (root, "release") })
        {
            using var reason = path == "quarantine" ? new StringContent("""{"reason":"It downloads something"}""", Encoding.UTF8, "application/json") : null;
            using var done = await client.PostAsync($"/api/v1/chambers/{chamber}/{path}", reason);
            Assert.True(done.IsSuccessStatusCode);
        }

        var queue = await ana.GetFromJsonAsync("/api/v1/cases/queue", NineLivesJsonContext.Default.CaseQueueResponse);
        var stored = await ana.GetFromJsonAsync($"/api/v1/cases/{id}", NineLivesJsonContext.Default.InvestigationCase);
        using var closed = await ana.PatchAsJsonAsync(
            $"/api/v1/cases/{id}", new UpdateCaseRequest(CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "Fine", ExpectedActivityCount: seen), NineLivesJsonContext.Default.UpdateCaseRequest);

        Assert.Equal("Waiting for the user", Assert.Single(queue!.Cases).LastNote);
        Assert.Equal(["Started", "Opened", "Quarantined", "Released"], stored!.Activity!.Where(a => a.IsAboutChamber).Select(a => a.Summary.Split(' ')[0]));

        // The link that somebody has opened is not the one in the case
        Assert.Contains("The link was not opened.", stored.Explanation!.NotChecked);
        Assert.Equal(HttpStatusCode.OK, closed.StatusCode);
    }

    /// <summary>Nobody should have to start again because the time ran out in the middle of a page.</summary>
    [Fact]
    public async Task ChamberCanGetMoreTime_AsLongAsItRuns()
    {
        using var factory = new ApiFactory();
        using var ana = await SignInAsync(factory, NineLivesRoles.DetonationOperator);
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        using var launch = await ana.PostAsJsonAsync("/api/v1/chambers/launch", new LaunchChamberRequest(DetonationChamber.WithoutCase, null, null, NekoBrowserProfile.Firefox, 10), NineLivesJsonContext.Default.LaunchChamberRequest);
        var chamber = (await launch.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber))!;
        async Task<(HttpStatusCode Status, double Minutes)> ExtendAsync(HttpClient client, int? minutes)
        {
            using var response = await client.PostAsJsonAsync($"/api/v1/chambers/{chamber.ChamberId}/extend", new ExtendChamberRequest(minutes), NineLivesJsonContext.Default.ExtendChamberRequest);
            var stored = (await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetChamberAsync(chamber.ChamberId))!;
            return (response.StatusCode, Math.Round((stored.ExpiresAtUtc - chamber.CreatedAtUtc).TotalMinutes));
        }

        Assert.Equal((HttpStatusCode.OK, 25), await ExtendAsync(ana, null));
        Assert.Equal((HttpStatusCode.Forbidden, 25), await ExtendAsync(analyst, 5));
        Assert.Equal((HttpStatusCode.OK, 60), await ExtendAsync(ana, 500));
        Assert.Equal((HttpStatusCode.BadRequest, 60), await ExtendAsync(ana, 0));

        // Others wait for its place
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        await store.SaveChamberAsync((await store.GetChamberAsync(chamber.ChamberId))! with { CreatedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-470), ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(5) });
        Assert.Equal(HttpStatusCode.OK, (await ExtendAsync(ana, 15)).Status);
        Assert.InRange(((await store.GetChamberAsync(chamber.ChamberId))!.ExpiresAtUtc - DateTimeOffset.UtcNow).TotalMinutes, 9, 10);
        Assert.Equal(HttpStatusCode.Conflict, (await ExtendAsync(ana, 15)).Status);
        using var burned = await ana.PostAsync($"/api/v1/chambers/{chamber.ChamberId}/burn", null);
        Assert.Equal(HttpStatusCode.Conflict, (await ExtendAsync(ana, 5)).Status);
        Assert.Equal(3, (await EntriesAsync(factory, "chamber.extend", 3)).Count);
    }

    [Theory]
    [InlineData("https://1.1.1.1/a https://1.1.1.1/b", "These are several links.")]
    [InlineData("hxxps://1[.]1[.]1[.]1/a, hxxps://1[.]1[.]1[.]1/b", "These are several links.")]
    [InlineData("https://bank.example@1.1.1.1/login", "Without it, the link leads to hxxps://1[.]1[.]1[.]1/login")]
    [InlineData("https://a:b@1.1.1.1:8443/login", "Without it, the link leads to hxxps://1[.]1[.]1[.]1:8443/login")]
    public async Task ChamberForALinkThatIsNotOne_SaysWhatToDo(string target, string expected)
    {
        using var factory = new ApiFactory();
        using var ana = await SignInAsync(factory, NineLivesRoles.DetonationOperator);

        using var refused = await ana.PostAsJsonAsync(
            "/api/v1/chambers/launch", new LaunchChamberRequest(DetonationChamber.WithoutCase, target, null, NekoBrowserProfile.Firefox, 10), NineLivesJsonContext.Default.LaunchChamberRequest);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains(expected, (await refused.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse))!.Message);
    }

    /// <summary>The console shows links in a form that nobody can click, and that is what an analyst copies.</summary>
    [Fact]
    public async Task ChamberForACopiedLink_OpensItAndIsPartOfTheHistory()
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory, NineLivesRoles.DetonationOperator);
        var created = await CreateAsync(analyst, new CreateCaseRequest("a", "text", null, null) { RunCyberbro = false });

        using var response = await analyst.PostAsJsonAsync(
            "/api/v1/chambers/launch", new LaunchChamberRequest(created.CaseId, " hxxps://1[.]1[.]1[.]1/login ", null, NekoBrowserProfile.Firefox, 10), NineLivesJsonContext.Default.LaunchChamberRequest);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("https://1.1.1.1/login", (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber))!.TargetUrl);
        var stored = await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetCaseAsync(created.CaseId);
        Assert.Contains(stored!.Activity!, a => a is { Actor: "ana@contoso.example", Summary: "Started an isolated Firefox with hxxps://1[.]1[.]1[.]1/login" });
    }

    [Fact]
    public async Task FailedLaunch_LeavesTheCase()
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory, NineLivesRoles.DetonationOperator);

        using var response = await analyst.PostAsJsonAsync(
            "/api/v1/cases", new CreateCaseRequest("a", null, "http://10.1.1.1/a", null) { RunCyberbro = false, LaunchDetonationChamber = true }, NineLivesJsonContext.Default.CreateCaseRequest);
        var created = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!;
        var stored = await analyst.GetFromJsonAsync($"/api/v1/cases/{created.CaseId}", NineLivesJsonContext.Default.InvestigationCase);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Contains("This link is not opened.", created.DetonationError);
        Assert.Null(stored!.DetonationError);
        Assert.Contains(stored.Activity!, a => a.Comment == created.DetonationError);
    }

    /// <summary>Whatever is added to a case, its links stay unopened.</summary>
    [Theory]
    [InlineData(ThreatVerdict.Benign, 1)]
    [InlineData(ThreatVerdict.Unknown, 11)]
    public async Task HarmlessFile_DoesNotVouchForLinksThatNobodyOpened(ThreatVerdict expected, int sites)
    {
        using var factory = new ApiFactory() { Inspector = new CalmInspector() };
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var id = (await CreateAsync(analyst, new CreateCaseRequest("a", string.Join('\n', Enumerable.Range(1, sites).Select(i => $"https://garden-{i}.org/")), null, null, RunCyberbro: false))).CaseId;

        using var upload = await analyst.PostAsync($"/api/v1/artifacts/analyze?fileName=note.txt&caseId={id}", new ByteArrayContent("Hello"u8.ToArray()) { Headers = { ContentType = new("application/octet-stream") } });
        var result = (await upload.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!;

        Assert.Equal((ThreatVerdict.Benign, expected), (result.Verdict, result.CaseVerdict));
    }

    [Fact]
    public async Task SwitchedOffSignIn_AcceptsNoResponse()
    {
        using var factory = new ApiFactory(("Saml2:Enabled", "false"), ("Saml2:AllowIdpInitiated", "true"));
        using var client = factory.CreateClient();

        using var response = await client.PostAsync("/saml/acs", new FormUrlEncodedContent([new("SAMLResponse", "PGEvPg==")]));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
    }

    /// <summary>Whoever names the services that may see an indicator does not want the others to see it as well.</summary>
    [Fact]
    public void ListsInTheConfiguration_ReplaceTheDefaults()
    {
        using var configured = new ApiFactory(("Cyberbro:DefaultEngines:0", "reverse_dns"), ("Security:TrustedProxyCidrs:0", "10.9.0.0/24"), ("Security:TrustedProxyCidrs:1", ""));
        using var plain = new ApiFactory();
        using var none = new ApiFactory(("Cyberbro:DefaultEngines", ""), ("Security:TrustedProxyCidrs", ""));

        Assert.Empty(none.Services.GetRequiredService<IOptions<CyberbroOptions>>().Value.DefaultEngines);
        Assert.Empty(none.Services.GetRequiredService<IOptions<NineLivesSecurityOptions>>().Value.TrustedProxyCidrs);
        Assert.Equal(["reverse_dns"], configured.Services.GetRequiredService<IOptions<CyberbroOptions>>().Value.DefaultEngines);
        Assert.Equal(["10.9.0.0/24"], configured.Services.GetRequiredService<IOptions<NineLivesSecurityOptions>>().Value.TrustedProxyCidrs);
        Assert.Equal(8, plain.Services.GetRequiredService<IOptions<CyberbroOptions>>().Value.DefaultEngines.Count);
        Assert.Equal(3, plain.Services.GetRequiredService<IOptions<NineLivesSecurityOptions>>().Value.TrustedProxyCidrs.Count);
    }

    [Fact]
    public async Task ParameterThatCannotBeRead_IsExplained()
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);

        foreach (var (method, path, status, name) in new[]
        {
            (HttpMethod.Get, "/api/v1/audit?limit=abc", HttpStatusCode.BadRequest, "InvalidRequest"),
            (HttpMethod.Get, "/api/v1/nothing", HttpStatusCode.NotFound, "NotFound"),
            (HttpMethod.Put, "/api/v1/cases", HttpStatusCode.MethodNotAllowed, "MethodNotAllowed")
        })
        {
            using var request = new HttpRequestMessage(method, path);
            using var response = await analyst.SendAsync(request);
            var error = await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse);

            Assert.Equal((status, name), (response.StatusCode, error!.Error));
            Assert.NotEmpty(error.CorrelationId!);
        }
    }

    /// <summary>The same address leads somewhere else in every network, so nobody can use it as an indicator.</summary>
    [Theory]
    [InlineData(IocType.Url, "http://192.168.7.7/share")]
    [InlineData(IocType.Url, "http://[::1]/a")]
    [InlineData(IocType.Url, "http://intranet/x")]
    [InlineData(IocType.Url, "http://fileserver.local/y")]
    [InlineData(IocType.Domain, "fileserver.corp")]
    public void AddressesInsideANetwork_AreNotPublished(IocType type, string value)
    {
        var policy = new IndicatorPolicy(new SsrfGuard(), Options.Create(new DefenderOptions()), Options.Create(new SentinelOptions()));

        Assert.Equal("private or reserved address", policy.GetRefusal(new ExtractedIoc(type, value, value)));
        Assert.Null(policy.GetRefusal(new ExtractedIoc(IocType.Url, "https://files.sign-in.example.net/a", "https://files.sign-in.example.net/a")));
        Assert.Null(policy.GetRefusal(new ExtractedIoc(IocType.Url, "http://45.13.7.9/a", "http://45.13.7.9/a")));
    }

    private static async Task<InvestigationCase> UploadAsync(HttpClient client, ApiFactory factory, string name, string text, bool visits)
    {
        using var response = await client.PostAsJsonAsync(
            "/api/v1/artifacts/analyze", new AnalyzeSampleRequest(name, Encoding.UTF8.GetBytes(text)) { RunCyberbroHashLookup = false, RunPhishingInspection = visits }, NineLivesJsonContext.Default.AnalyzeSampleRequest);
        response.EnsureSuccessStatusCode();
        var result = await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult);
        return (await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetCaseAsync(result!.CaseId!))!;
    }

    private static async Task<InvestigationCase> CreateAsync(HttpClient client, CreateCaseRequest request)
    {
        using var response = await client.PostAsJsonAsync("/api/v1/cases", request, NineLivesJsonContext.Default.CreateCaseRequest);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!;
    }

    /// <summary>Refusals are written after the answer, so the last one can take a moment.</summary>
    private static async Task<List<AuditEntry>> EntriesAsync(ApiFactory factory, string action, int expected)
    {
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        for (var tries = 0; ; tries++)
        {
            var found = (await store.GetAuditEntriesAsync(100)).Where(e => e.Action.StartsWith(action, StringComparison.Ordinal)).ToList();
            if (found.Count(e => e.Outcome == "Denied") >= expected || tries == 50)
            {
                return found;
            }

            await Task.Delay(50);
        }
    }

    private static async Task<HttpClient> SignInAsync(ApiFactory factory, string role, string email = "ana@contoso.example")
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var response = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login", new DevLoginRequest(email, null, [role]), NineLivesJsonContext.Default.DevLoginRequest);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString))!["token"]);
        return client;
    }

    /// <summary>Every page is harmless, and nothing is really asked for.</summary>
    private sealed class CalmInspector : IPhishingInspector
    {
        public ConcurrentBag<string> Asked { get; } = [];
        public StaticArtifactAnalysisResult? Download { get; init; }
        public ThreatVerdict Verdict { get; set; } = ThreatVerdict.Benign;

        public Task<PhishingInspectionResult> InspectAsync(string url, CancellationToken ct = default)
        {
            Asked.Add(url);
            return Task.FromResult(new PhishingInspectionResult(url, url, [url], ["203.0.113.9"], null, null, null, null, false, 200, [], Verdict == ThreatVerdict.Benign ? 0 : 90, Verdict, DateTimeOffset.UtcNow, Download: Download));
        }
    }

    private sealed class ApiFactory(params (string Key, string Value)[] settings) : WebApplicationFactory<Program>
    {
        public IPhishingInspector? Inspector { get; init; }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = "Data Source=:memory:",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Kasm:DryRunMode"] = "true",
                ["Cyberbro:Enabled"] = "false",
                ["Security:EnableDevBootstrapAuth"] = "true",
                ["Security:ApiKeys:0:Name"] = "soar",
                ["Security:ApiKeys:0:Secret"] = ApiKey,
                ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.SoarAutomation
            }.Concat(settings.Select(s => KeyValuePair.Create(s.Key, (string?)s.Value)))));
            if (Inspector is not null)
            {
                builder.ConfigureServices(services => services.AddSingleton(Inspector));
            }
        }
    }
}
