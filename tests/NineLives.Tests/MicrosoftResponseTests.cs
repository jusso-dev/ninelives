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
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Azure;
using NineLives.Orchestrator.Defender;
using NineLives.Orchestrator.Export;
using NineLives.Orchestrator.Sentinel;
using Xunit;

namespace NineLives.Tests;

/// <summary>Defender XDR hunting and blocking, ATT&amp;CK mapping, STIX export and Sentinel delivery handling.</summary>
public sealed partial class MicrosoftResponseTests
{
    private const string Sha256 = "a3f5c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b999";

    // =========================================================================
    // Hunting
    // =========================================================================

    [Fact]
    public async Task Hunt_QueriesGraphAndSummarisesWhoWasExposed()
    {
        var microsoft = new FakeMicrosoft
        {
            HuntingResponse = """
                {"schema":[],"results":[
                  {"Source":"Link clicked","Device":"","User":"ana@contoso.com","Indicator":"https://evil.example/a","Hits":3,"FirstSeen":"2026-12-20T01:00:00Z","LastSeen":"2026-12-21T01:00:00Z"},
                  {"source":"Network connection","device":"LAPTOP-1","user":"ANA@contoso.com","indicator":"evil.example","hits":"2","firstSeen":"2026-12-20T01:00:00Z","lastSeen":"2026-12-20T02:00:00Z"},
                  {"Source":"File on device","Device":"LAPTOP-2","User":null,"Indicator":"x","Hits":1,"FirstSeen":null,"LastSeen":null}]}
                """
        };

        var exposure = await CreateClient(microsoft).HuntAsync(
            NewCase(new(IocType.Url, "https://evil.example/a", ""), new(IocType.Sha256, Sha256, "")), "analyst@contoso.com");

        Assert.Null(exposure.ErrorMessage);
        Assert.Equal(2, exposure.DeviceCount);
        Assert.Equal(1, exposure.UserCount);
        Assert.Equal([3, 2, 1], exposure.Sightings.Select(s => s.Hits));
        Assert.False(exposure.Truncated);
        Assert.Equal("Bearer token-for-https://graph.microsoft.com/.default", microsoft.LastAuthorization);
        Assert.Contains("\"Timespan\":\"P30D\"", microsoft.LastBody);
    }

    /// <summary>Without the case, nobody could remove a block that arrives in Defender a moment later.</summary>
    [Fact]
    public async Task DeletingACase_WaitsForABlockThatIsUnderWay()
    {
        HttpClient? admin = null;
        var caseId = string.Empty;
        Task<HttpResponseMessage>? deletion = null;
        var microsoft = new FakeMicrosoft
        {
            IndicatorResponse = _ =>
            {
                deletion = admin!.PostAsJsonAsync($"/api/v1/cases/{caseId}/delete", new DeleteCaseRequest("mistake"), NineLivesJsonContext.Default.DeleteCaseRequest);
                Assert.False(deletion.Wait(TimeSpan.FromMilliseconds(300)));
                return (HttpStatusCode.OK, """{"id":"1"}""");
            }
        };
        await using var factory = new ApiFactory(microsoft);
        admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        caseId = await CreateCaseAsync(admin, "https://portal.sign-in.example.net/login");

        using var block = await PostBlockAsync(admin, caseId, new DefenderBlockRequest(["https://portal.sign-in.example.net/login"], "Confirmed"));

        Assert.Equal((HttpStatusCode.OK, HttpStatusCode.Conflict), (block.StatusCode, (await deletion!).StatusCode));
        Assert.True((await admin.GetAsync($"/api/v1/cases/{caseId}")).IsSuccessStatusCode);
    }

    [Fact]
    public async Task Hunt_TreatsIndicatorValuesAsDataNotKql()
    {
        var microsoft = new FakeMicrosoft();

        await CreateClient(microsoft).HuntAsync(
            NewCase(new ExtractedIoc(IocType.Domain, "x.example\"]) | union (IdentityInfo) //", "")), "analyst@contoso.com");

        var query = JsonDocument.Parse(microsoft.LastBody!).RootElement.GetProperty("Query").GetString()!;
        var line = query.Split('\n').Single(l => l.StartsWith("let webTerms = ", StringComparison.Ordinal));
        var literal = line["let webTerms = dynamic(".Length..^");".Length];
        Assert.Equal("x.example\"]) | union (IdentityInfo) //", Assert.Single(JsonDocument.Parse(literal).RootElement.EnumerateArray()).GetString());
        Assert.DoesNotContain("\\\"]", literal); // the quote is \u0022, so the literal cannot be closed early
    }

    private static PhishingInspectionResult Page(string url, ThreatVerdict verdict, params string[] chain) =>
        new(url, null, chain, [], null, null, null, null, false, 200, [], verdict == ThreatVerdict.Malicious ? 80 : 0, verdict, DateTimeOffset.UnixEpoch);

    /// <summary>A link in the signature of a colleague, and the logo next to it, are in the mailbox of everybody.</summary>
    [Fact]
    public async Task Hunt_LeavesOutWhatIsHarmlessAndEverywhere()
    {
        var microsoft = new FakeMicrosoft();
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());
        var logo = analyzer.Analyze("logo.gif", "GIF89a\u0001\0\u0001\0\0\0\0;"u8.ToArray());
        var plan = analyzer.Analyze("plan.txt", "https://collect.sign-in.example.net/a"u8.ToArray());
        var harmless = NewCase(
            new(IocType.Url, "https://www.contoso.com/privacy", "a"), new(IocType.Url, "https://docs.google.com/document/1", "b"), new(IocType.Url, "https://docs.google.com/forms/evil", "c"),
            new(IocType.Url, "https://portal.garden-club.org/", "d"), new(IocType.Url, "https://portal.garden-club.org/login", "e"), new(IocType.Sha256, logo.Sha256, "f"), new(IocType.Sha256, plan.Sha256, "g"), new(IocType.Url, "https://bit.ly/x", "h")) with
        {
            PhishingInspections = [Page("https://www.contoso.com/privacy", ThreatVerdict.Benign), Page("https://docs.google.com/document/1", ThreatVerdict.Benign), Page("https://portal.garden-club.org/", ThreatVerdict.Benign), Page("https://bit.ly/x", ThreatVerdict.Benign)],
            ArtifactAnalyses = [logo, plan]
        };

        var exposure = await CreateClient(microsoft).HuntAsync(
            harmless with { PhishingInspections = [.. harmless.PhishingInspections, Page("https://go.garden-club.org/a", ThreatVerdict.Malicious, "https://bit.ly/x", "https://collect.sign-in.example.net/a")] }, "analyst@contoso.com");

        // Pages next to a harmless one, a step on the way to a bad one, and a file that leads there are all searched for
        var query = JsonDocument.Parse(microsoft.LastBody!).RootElement.GetProperty("Query").GetString()!;
        Assert.Equal(("Image", ThreatVerdict.Benign, ThreatVerdict.Benign), (logo.DetectedFileType, logo.Verdict, plan.Verdict));
        Assert.Contains("let webTerms = dynamic([\"https://bit.ly/x\",\"https://docs.google.com/forms/evil\",\"portal.garden-club.org\"]);", query);
        Assert.Contains($"let sha256s = dynamic([\"{plan.Sha256}\"]);", query);
        Assert.Equal(["a", "b", "f"], exposure.NotSearched!.Where(s => s.Reason == "found harmless").Select(s => s.DefangedValue));

        // Without anything suspicious, the analyst wants to know about these
        await CreateClient(microsoft).HuntAsync(harmless, "analyst@contoso.com");
        Assert.Contains("https://docs.google.com/document/1", microsoft.LastBody);
        Assert.Contains(logo.Sha256, microsoft.LastBody);
    }

    /// <summary>One search takes a limited number of indicators. The bad ones come first, and the rest is reported.</summary>
    [Fact]
    public async Task Hunt_WithTooManyIndicators_SearchesTheBadOnesAndNamesTheRest()
    {
        var microsoft = new FakeMicrosoft();
        ExtractedIoc[] iocs = [.. Enumerable.Range(0, 150).Select(i => new ExtractedIoc(IocType.Domain, $"site{i}.garden-club.org", $"{i}")), new(IocType.Url, "https://collect.sign-in.example.net/a", "bad")];

        var exposure = await CreateClient(microsoft).HuntAsync(NewCase(iocs) with { PhishingInspections = [Page("https://collect.sign-in.example.net/a", ThreatVerdict.Malicious)] }, "analyst@contoso.com");

        Assert.Contains("collect.sign-in.example.net", microsoft.LastBody);
        Assert.Equal(51, exposure.NotSearched!.Count(s => s.Reason == "more than one search can take"));
    }

    [Fact]
    public async Task Hunt_SearchesSharedPlatformsByFullUrlAndSkipsPrivateAddresses()
    {
        var microsoft = new FakeMicrosoft();

        var exposure = await CreateClient(microsoft).HuntAsync(
            NewCase(
                new(IocType.Url, "https://contoso-my.sharepoint.com/personal/phish?token=1", ""),
                new(IocType.Domain, "contoso-my.sharepoint.com", ""),
                new(IocType.IpAddress, "10.0.0.5", ""),
                new(IocType.IpAddress, "185.10.10.10", "")),
            "analyst@contoso.com");

        var query = JsonDocument.Parse(microsoft.LastBody!).RootElement.GetProperty("Query").GetString()!;
        Assert.Contains("let webTerms = dynamic([\"https://contoso-my.sharepoint.com/personal/phish\"]);", query);
        Assert.Contains("let ips = dynamic([\"185.10.10.10\"]);", query);
        Assert.Equal(["belongs to your organisation", "private address"], exposure.NotSearched!.Select(s => s.Reason));
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "ThreatHunting.Read.All")]
    [InlineData(HttpStatusCode.TooManyRequests, "throttling")]
    [InlineData(HttpStatusCode.BadRequest, "HTTP 400")]
    public async Task Hunt_ExplainsUpstreamFailures(HttpStatusCode status, string expected)
    {
        var exposure = await CreateClient(new FakeMicrosoft { HuntingStatus = status })
            .HuntAsync(NewCase(new ExtractedIoc(IocType.Sha256, Sha256, "")), "analyst@contoso.com");

        Assert.Contains(expected, exposure.ErrorMessage);
        Assert.Empty(exposure.Sightings);
    }

    [Fact]
    public async Task Hunt_WithNothingSearchable_DoesNotCallGraph()
    {
        var microsoft = new FakeMicrosoft();

        var exposure = await CreateClient(microsoft).HuntAsync(NewCase(new ExtractedIoc(IocType.Cve, "CVE-2026-1", "")), "a");

        Assert.NotNull(exposure.ErrorMessage);
        Assert.Null(microsoft.LastBody);
    }

    // =========================================================================
    // Blocking
    // =========================================================================

    [Fact]
    public async Task Block_SubmitsExpiringIndicatorsAndReportsEachResult()
    {
        var microsoft = new FakeMicrosoft
        {
            IndicatorResponse = body => body.Contains("evil.example") ? (HttpStatusCode.OK, """{"id":"994"}""") : (HttpStatusCode.BadRequest, "{}")
        };
        var target = NewCase(new(IocType.Domain, "evil.example", ""), new(IocType.Sha256, Sha256, ""));

        var results = await CreateClient(microsoft).BlockAsync(target, ["EVIL.example", Sha256], "Confirmed phishing", "admin@contoso.com");

        Assert.Collection(
            results,
            domain =>
            {
                Assert.True(domain.Succeeded);
                Assert.Equal("994", domain.IndicatorId);
                Assert.Equal("Block", domain.Action);
                Assert.InRange(domain.ExpiresAtUtc, DateTimeOffset.UtcNow.AddDays(29), DateTimeOffset.UtcNow.AddDays(31));
            },
            file =>
            {
                Assert.False(file.Succeeded);
                Assert.Equal("BlockAndRemediate", file.Action);
                Assert.Contains("HTTP 400", file.Error);
            });
        Assert.Equal("Bearer token-for-https://api.securitycenter.microsoft.com/.default", microsoft.LastAuthorization);
    }

    [Theory]
    [InlineData(IocType.Domain, "login.microsoftonline.com")]
    [InlineData(IocType.Domain, "github.com")]
    [InlineData(IocType.Domain, "vpn.contoso.com")] // Defender:ProtectedDomains
    [InlineData(IocType.Url, "https://portal.contoso.com/reset")]
    [InlineData(IocType.Url, "https://drive.google.com/")]
    [InlineData(IocType.Domain, "soar.example.net")] // the NineLives portal itself
    [InlineData(IocType.IpAddress, "10.1.2.3")]
    [InlineData(IocType.IpAddress, "8.8.8.8")]
    [InlineData(IocType.Email, "ceo@evil.example")]
    public async Task Block_RefusesIndicatorsThatWouldHurtTheTenant(IocType type, string value)
    {
        var microsoft = new FakeMicrosoft();
        var target = NewCase(new(IocType.Domain, "evil.example", ""), new(type, value, ""));

        // The valid indicator comes first: nothing may be submitted when any value is refused.
        await Assert.ThrowsAsync<ArgumentException>(() =>
            CreateClient(microsoft).BlockAsync(target, ["evil.example", value], "reason", "admin@contoso.com"));
        Assert.Null(microsoft.LastBody);

        // The console asks the same rules up front, so it can explain instead of failing.
        var options = CreateClient(microsoft).GetBlockOptions(target).Indicators;
        Assert.Null(options[0].Refusal);
        Assert.Equal("Block", options[0].Action);
        Assert.NotNull(options[1].Refusal);
    }

    /// <summary>A virtual machine, Container Apps, and an identity of its own in both.</summary>
    [Theory]
    [InlineData(null, "", "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fgraph.microsoft.com%2F")]
    [InlineData(null, "00000000-0000-0000-0000-000000000000", "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fgraph.microsoft.com%2F")]
    [InlineData("http://localhost:42356/msi/token", "11111111-2222-3333-4444-555555555555", "http://localhost:42356/msi/token?api-version=2019-08-01&resource=https%3A%2F%2Fgraph.microsoft.com%2F&client_id=11111111-2222-3333-4444-555555555555")]
    public async Task ManagedIdentity_IsAskedWhereItIs(string? endpoint, string clientId, string expected)
    {
        HttpRequestMessage? asked = null;
        using var http = new StubHandler(request =>
        {
            asked = request;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"access_token":"t","expires_on":"4102444800"}""", Encoding.UTF8, "application/json") };
        });
        using var tokens = new AzureTokenProvider(
            http, Options.Create(new SentinelOptions { UseManagedIdentity = true, ClientId = clientId }), name => name == "IDENTITY_ENDPOINT" ? endpoint : name == "IDENTITY_HEADER" ? "secret-of-the-platform" : null);

        Assert.Equal("t", await tokens.GetTokenAsync("https://graph.microsoft.com/", CancellationToken.None));

        Assert.Equal(expected, asked!.RequestUri!.AbsoluteUri);
        Assert.Equal(endpoint is null ? "Metadata: true" : "X-IDENTITY-HEADER: secret-of-the-platform", string.Join("", asked.Headers.Select(h => $"{h.Key}: {h.Value.Single()}")));
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler, IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => Task.FromResult(answer(request));
    }

    [Theory]
    [InlineData(IocType.Url, "https://drive.google.com/file/d/malware")]
    [InlineData(IocType.Domain, "notmicrosoft.com")]
    [InlineData(IocType.Domain, "microsoft.com.evil.example")]
    public async Task Block_AllowsPreciseUrlsAndLookalikeDomains(IocType type, string value)
    {
        var results = await CreateClient(new FakeMicrosoft())
            .BlockAsync(NewCase(new ExtractedIoc(type, value, "")), [value], "reason", "admin@contoso.com");

        Assert.True(Assert.Single(results).Succeeded);
    }

    [Theory]
    [InlineData("not-in-case.example", "reason")]
    [InlineData("evil.example", " ")]
    [InlineData(" ", "reason")]
    public async Task Block_RequiresCaseIndicatorAndReason(string indicator, string reason)
    {
        await Assert.ThrowsAsync<ArgumentException>(() => CreateClient(new FakeMicrosoft())
            .BlockAsync(NewCase(new ExtractedIoc(IocType.Domain, "evil.example", "")), [indicator], reason, "admin@contoso.com"));
    }

    // =========================================================================
    // API: permissions, audit and duplicate deliveries
    // =========================================================================

    [Fact]
    public async Task DefenderEndpoints_EnforceRolesPersistResultsAndAudit()
    {
        var microsoft = new FakeMicrosoft
        {
            HuntingResponse = """{"results":[{"Source":"Link clicked","User":"ana@contoso.com","Indicator":"evil.example","Hits":1}]}"""
        };
        await using var factory = new ApiFactory(microsoft);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        using var viewer = await SignInAsync(factory, NineLivesRoles.SocViewer);

        var caseId = await CreateCaseAsync(analyst, "Lure at https://evil.example/login");
        var block = new DefenderBlockRequest(["https://evil.example/login"], "Confirmed credential phishing");

        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsync($"/api/v1/cases/{caseId}/defender/hunt", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PostBlockAsync(analyst, caseId, block)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await analyst.PostAsync("/api/v1/cases/CASE-NONE/defender/hunt", null)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostBlockAsync(admin, caseId, block with { Indicators = ["microsoft.com"] })).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await analyst.PostAsync($"/api/v1/cases/{caseId}/defender/hunt", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostBlockAsync(admin, caseId, block)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostBlockAsync(admin, caseId, block)).StatusCode);

        var stored = await viewer.GetFromJsonAsync($"/api/v1/cases/{caseId}", NineLivesJsonContext.Default.InvestigationCase);
        Assert.Equal(1, stored!.Exposure!.UserCount);
        Assert.True(Assert.Single(stored.DefenderBlocks!).Succeeded);

        var audit = await admin.GetFromJsonAsync("/api/v1/audit?limit=200", NineLivesJsonContext.Default.AuditQueryResponse);
        Assert.Contains(audit!.Entries, e => e.Action == "defender.hunt" && e.ResourceId == caseId);
        Assert.Contains(audit.Entries, e => e.Action == "defender.indicator.block" && e.DetailsJson.Contains("Confirmed credential phishing"));
    }

    /// <summary>Defender has the block already. A case that does not know of it could never remove it.</summary>
    [Fact]
    public async Task BlockWithoutAnEntry_IsStillInTheCase()
    {
        const string database = "Data Source=block-without-entry;Mode=Memory;Cache=Shared";
        await using var factory = new ApiFactory(new FakeMicrosoft(), database: database);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        var caseId = await CreateCaseAsync(admin, "https://evil.example/login");
        using (var connection = new SqliteConnection(database))
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "CREATE TRIGGER quiet BEFORE INSERT ON audit_ledger WHEN NEW.action LIKE 'defender%' BEGIN SELECT RAISE(IGNORE); END;";
            command.ExecuteNonQuery();
        }

        using var answer = await PostBlockAsync(admin, caseId, new DefenderBlockRequest(["https://evil.example/login"], "reason"));

        Assert.Equal(HttpStatusCode.InternalServerError, answer.StatusCode);
        Assert.True(Assert.Single((await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetCaseAsync(caseId))!.DefenderBlocks!).Succeeded);
    }

    [Fact]
    public async Task FailedRetry_DoesNotHideABlockThatIsStillActive()
    {
        var outcome = HttpStatusCode.OK;
        await using var factory = new ApiFactory(new FakeMicrosoft { IndicatorResponse = _ => (outcome, """{"id":"1"}""") });
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        var caseId = await CreateCaseAsync(admin, "https://evil.example/login");
        var block = new DefenderBlockRequest(["https://evil.example/login"], "reason");

        async Task<string> BlockAsync(HttpStatusCode status)
        {
            outcome = status;
            using var resp = await PostBlockAsync(admin, caseId, block);
            var updated = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase);
            return string.Join(",", updated!.DefenderBlocks!.Select(b => b.Succeeded ? "blocked" : "failed"));
        }

        Assert.Equal("failed", await BlockAsync(HttpStatusCode.InternalServerError));
        Assert.Equal("blocked", await BlockAsync(HttpStatusCode.OK));
        Assert.Equal("blocked,failed", await BlockAsync(HttpStatusCode.InternalServerError));
        Assert.Equal("blocked", await BlockAsync(HttpStatusCode.OK));
    }

    /// <summary>Defender has one entry for an indicator, however many cases have asked for it.</summary>
    [Fact]
    public async Task Unblock_EndsABlockUnlessAnotherCaseNeedsIt()
    {
        const string link = "https://evil.example/login";
        var microsoft = new FakeMicrosoft { IndicatorResponse = _ => (HttpStatusCode.OK, """{"id":"994"}""") };
        await using var factory = new ApiFactory(microsoft);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var (first, second) = (await CreateCaseAsync(admin, link), await CreateCaseAsync(admin, link));
        foreach (var caseId in new[] { first, second })
        {
            Assert.Equal(HttpStatusCode.OK, (await PostBlockAsync(admin, caseId, new DefenderBlockRequest([link], "phishing"))).StatusCode);
        }

        async Task<(HttpStatusCode Status, DefenderIndicatorBlock? Block)> UnblockAsync(string caseId, HttpClient client, string indicator = link, string reason = "It is our own survey")
        {
            using var response = await client.PostAsJsonAsync($"/api/v1/cases/{caseId}/defender/unblock", new DefenderUnblockRequest([indicator], reason), NineLivesJsonContext.Default.DefenderUnblockRequest);
            return (response.StatusCode, response.IsSuccessStatusCode ? (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!.DefenderBlocks!.Single() : null);
        }

        Assert.Equal(HttpStatusCode.Forbidden, (await UnblockAsync(first, analyst)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await UnblockAsync(first, admin, "https://other.example/")).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await UnblockAsync(first, admin, reason: " ")).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await UnblockAsync("CASE-NONE", admin)).Status);

        Assert.NotNull((await UnblockAsync(first, admin)).Block!.RemovedAtUtc);
        Assert.Empty(microsoft.Deleted);
        var history = (await admin.GetFromJsonAsync($"/api/v1/cases/{first}", NineLivesJsonContext.Default.InvestigationCase))!.Activity![^1];
        Assert.Equal($"Removed 1 of 1 blocks in Defender. Still blocked for another case: {link} ({second})", history.Summary);

        // Defender does not always do what it is asked
        microsoft.DeleteStatus = HttpStatusCode.InternalServerError;
        var failed = (await UnblockAsync(second, admin)).Block!;
        Assert.Equal((true, null, "Could not be removed. Defender returned HTTP 500."), (failed.IsActive(DateTimeOffset.UtcNow), failed.RemovedAtUtc, failed.Error));

        // Somebody can have removed it in the portal meanwhile
        microsoft.DeleteStatus = HttpStatusCode.NotFound;
        var removed = (await UnblockAsync(second, admin)).Block!;
        Assert.Equal((false, null), (removed.IsActive(DateTimeOffset.UtcNow), removed.Error));
        Assert.Equal(["https://api.security.microsoft.com/api/indicators/994", "https://api.security.microsoft.com/api/indicators/994"], microsoft.Deleted);
        Assert.Equal(HttpStatusCode.BadRequest, (await UnblockAsync(second, admin)).Status);

        var audit = await admin.GetFromJsonAsync("/api/v1/audit?limit=200", NineLivesJsonContext.Default.AuditQueryResponse);
        Assert.Equal(["Failed", "Success", "Success"], audit!.Entries.Where(e => e.Action == "defender.indicator.unblock").Select(e => e.Outcome).Order());
    }

    /// <summary>Every person who got the email has a link of their own, and Defender has one entry for the page.</summary>
    [Fact]
    public async Task LinksThatDifferOnlyInTheBrowser_AreOneBlock()
    {
        const string page = "https://evil-survey.example/a";
        var microsoft = new FakeMicrosoft { IndicatorResponse = _ => (HttpStatusCode.OK, """{"id":"995"}""") };
        using var factory = new ApiFactory(microsoft);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        var (first, second) = (await CreateCaseAsync(admin, $"{page}#tom@contoso.com and {page}#ana@contoso.com"), await CreateCaseAsync(admin, $"{page}#eve@contoso.com"));

        using var blocked = await PostBlockAsync(admin, second, new DefenderBlockRequest([$"{page}#eve@contoso.com"], "phishing"));
        Assert.Contains($"\"indicatorValue\":\"{page}\"", microsoft.LastBody, StringComparison.Ordinal);
        using var both = await PostBlockAsync(admin, first, new DefenderBlockRequest([$"{page}#tom@contoso.com", $"{page}#ana@contoso.com"], "phishing"));
        both.EnsureSuccessStatusCode();

        async Task<InvestigationCase> UnblockAsync(string caseId, string indicator)
        {
            using var response = await admin.PostAsJsonAsync($"/api/v1/cases/{caseId}/defender/unblock", new DefenderUnblockRequest([indicator], "It is our own survey"), NineLivesJsonContext.Default.DefenderUnblockRequest);
            response.EnsureSuccessStatusCode();
            return (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!;
        }

        // The other case still wants it
        var changed = await UnblockAsync(first, $"{page}#tom@contoso.com");
        Assert.Empty(microsoft.Deleted);
        Assert.Contains($"({second})", changed.Activity![^1].Summary, StringComparison.Ordinal);
        Assert.All(changed.DefenderBlocks!, b => Assert.NotNull(b.RemovedAtUtc));
        Assert.Equal(2, changed.DefenderBlocks!.Count);

        await UnblockAsync(second, $"{page}#eve@contoso.com");
        Assert.Single(microsoft.Deleted);
    }

    /// <summary>In a campaign, many cases have the same link. Whoever ends a block has to find the one that needs it.</summary>
    [Fact]
    public async Task Unblock_FindsTheOtherCaseAmongMany()
    {
        const string link = "https://evil.example/login";
        var microsoft = new FakeMicrosoft();
        await using var factory = new ApiFactory(microsoft);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        var first = await CreateCaseAsync(admin, link);
        Assert.Equal(HttpStatusCode.OK, (await PostBlockAsync(admin, first, new DefenderBlockRequest([link], "phishing"))).StatusCode);
        var last = string.Empty;
        for (var i = 0; i < 25; i++)
        {
            last = await CreateCaseAsync(admin, link);
        }

        Assert.Equal(HttpStatusCode.OK, (await PostBlockAsync(admin, last, new DefenderBlockRequest([link], "phishing"))).StatusCode);

        Task<HttpResponseMessage> Unblock(string caseId) =>
            admin.PostAsJsonAsync($"/api/v1/cases/{caseId}/defender/unblock", new DefenderUnblockRequest([link], "mistake"), NineLivesJsonContext.Default.DefenderUnblockRequest);
        Assert.Equal(HttpStatusCode.OK, (await Unblock(last)).StatusCode);
        Assert.Empty(microsoft.Deleted);

        // Two people who end the last blocks at the same time must not each keep it for the other
        Assert.Equal(HttpStatusCode.OK, (await PostBlockAsync(admin, last, new DefenderBlockRequest([link], "phishing"))).StatusCode);
        await Task.WhenAll(Task.Run(() => Unblock(first)), Task.Run(() => Unblock(last)));
        Assert.Single(microsoft.Deleted);
    }

    [Fact]
    public async Task DefenderEndpoints_WhenDisabled_Return503()
    {
        await using var factory = new ApiFactory(new FakeMicrosoft(), defenderEnabled: false);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        var caseId = await CreateCaseAsync(admin, "https://evil.example/login");

        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await admin.PostAsync($"/api/v1/cases/{caseId}/defender/hunt", null)).StatusCode);
    }

    [Fact]
    public async Task SentinelIngest_ConcurrentRetriesCreateOneCaseWithExposure()
    {
        await using var factory = new ApiFactory(new FakeMicrosoft
        {
            HuntingResponse = """{"results":[{"Source":"File on device","Device":"LAPTOP-1","Indicator":"x","Hits":1}]}"""
        })
        { OpensLinks = false };
        using var client = await SignInAsync(factory, NineLivesRoles.SoarAutomation);
        var payload = new SentinelIncidentWebhookPayload(
            "inc-retry", 7, "Malware", null, "High", null, null, null,
            [new SentinelEntityDto("FileHash", Sha256), new SentinelEntityDto("Url", "https://1.1.1.1/")], AutoLaunchDetonation: true, WriteBackToSentinel: false);

        var responses = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => client.PostAsJsonAsync(
            "/api/v1/sentinel/incidents/ingest", payload, NineLivesJsonContext.Default.SentinelIncidentWebhookPayload)));

        var cases = new List<InvestigationCase>();
        foreach (var response in responses)
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            cases.Add((await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.SentinelIngestResponse))!.Case);
        }

        Assert.Single(cases.Select(c => c.CaseId).Distinct());
        Assert.All(cases, c => Assert.Equal(1, c.Exposure!.DeviceCount));
        var chambers = await client.GetFromJsonAsync("/api/v1/chambers", NineLivesJsonContext.Default.ListDetonationChamber);
        Assert.Single(chambers!);
    }

    /// <summary>An empty browser would tell Sentinel that the malware was detonated, and take the place of one that somebody needs.</summary>
    [Fact]
    public async Task SentinelIngest_WithOnlyAHash_StartsNoBrowserAndSaysThatTheFileWasNotSeen()
    {
        await using var factory = new ApiFactory(new FakeMicrosoft(), defenderEnabled: false);
        using var client = await SignInAsync(factory, NineLivesRoles.SoarAutomation);
        var payload = new SentinelIncidentWebhookPayload(
            "inc-hash", 7, "Malware", null, "High", null, null, null, [new SentinelEntityDto("FileHash", Sha256)], AutoLaunchDetonation: true, WriteBackToSentinel: false);

        for (var i = 0; i < 2; i++)
        {
            using var response = await client.PostAsJsonAsync("/api/v1/sentinel/incidents/ingest", payload, NineLivesJsonContext.Default.SentinelIncidentWebhookPayload);
            var answer = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.SentinelIngestResponse))!;

            Assert.Equal("The incident has no link to open, and NineLives does not run files.", answer.DetonationError);
            Assert.Empty(answer.Case.Chambers);
            Assert.Contains("Only the hash of a file is known. The file itself was not seen.", answer.Case.Explanation!.NotChecked);
            Assert.Single(answer.Case.Activity!, a => a.Comment == answer.DetonationError);

            // The next alert must not look like a change of somebody else to whoever works on the case
            using var noted = await client.PatchAsJsonAsync($"/api/v1/cases/{answer.Case.CaseId}", new UpdateCaseRequest(Comment: "Asked the user."), NineLivesJsonContext.Default.UpdateCaseRequest);
            noted.EnsureSuccessStatusCode();
        }

        Assert.Empty((await client.GetFromJsonAsync("/api/v1/chambers", NineLivesJsonContext.Default.ListDetonationChamber))!);
    }

    // =========================================================================
    // ATT&CK, STIX and the Sentinel comment
    // =========================================================================

    [Fact]
    public void AttackTechniques_AreDerivedFromAnalyserEvidence()
    {
        var analysis = new StaticArtifactAnalyzer(new IocExtractor()).Analyze(
            "invoice.pdf.exe",
            Encoding.ASCII.GetBytes("MZ powershell -EncodedCommand IEX (New-Object Net.WebClient).DownloadString vssadmin delete shadows /all /quiet"));
        var target = NewCase() with { ArtifactAnalyses = [analysis] };

        var ids = target.AttackTechniques.Select(t => t.Id).ToList();

        Assert.Contains("T1059.001", ids);
        Assert.Contains("T1490", ids);
        Assert.Contains("T1036.007", ids);
        Assert.Empty(NewCase().AttackTechniques);
    }

    [Fact]
    public void StixBundle_IsStableAndOnlyAssertsMaliciousnessWhenSupported()
    {
        var malicious = NewCase(new(IocType.Domain, "evil.example", "evil[.]example"), new(IocType.Cve, "CVE-2026-1", ""),
            new(IocType.Email, "victim@contoso.com", ""), new(IocType.Domain, "contoso.com", ""), new(IocType.IpAddress, "10.0.0.5", ""),
            new(IocType.Domain, "bystander.example", "")) with
        {
            CyberbroReport = new CyberbroAnalysisReport(
                "a", true, [],
                [.. new[] { "evil.example", "victim@contoso.com", "contoso.com", "10.0.0.5" }
                    .Select(i => new CyberbroEngineResult("virustotal", i, "ok", ThreatVerdict.Malicious, ""))],
                1, 0, DateTimeOffset.UnixEpoch)
        };

        var bundle = StixBundleBuilder.Build(malicious, Policy);
        var types = JsonDocument.Parse(bundle).RootElement.GetProperty("objects").EnumerateArray()
            .Select(o => o.GetProperty("type").GetString()).ToList();

        Assert.Equal(["identity", "indicator", "report"], types);
        Assert.Equal(bundle, StixBundleBuilder.Build(malicious, Policy));
        Assert.DoesNotContain("\"indicator\"", Encoding.UTF8.GetString(StixBundleBuilder.Build(malicious with { Verdict = ThreatVerdict.Benign }, Policy)));
    }

    [Fact]
    public async Task BlockThatIsTakenBack_LeavesTheOthersOfTheCase()
    {
        const string wrong = "https://evil-survey.example/a";
        const string right = "https://evil-login.example/b";
        var count = 0;
        var microsoft = new FakeMicrosoft { IndicatorResponse = _ => (HttpStatusCode.OK, $$"""{"id":"{{++count}}"}""") };
        using var factory = new ApiFactory(microsoft);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        var id = await CreateCaseAsync(admin, $"{wrong} and {right}");
        using var blocked = await PostBlockAsync(admin, id, new DefenderBlockRequest([wrong, right], "phishing"));
        blocked.EnsureSuccessStatusCode();

        using var response = await admin.PostAsJsonAsync($"/api/v1/cases/{id}/defender/unblock", new DefenderUnblockRequest([wrong], "It is our own survey"), NineLivesJsonContext.Default.DefenderUnblockRequest);

        var blocks = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!.DefenderBlocks!;
        Assert.NotNull(Assert.Single(blocks, b => b.Value == wrong).RemovedAtUtc);
        Assert.Null(Assert.Single(blocks, b => b.Value == right).RemovedAtUtc);
        Assert.Single(microsoft.Deleted);
    }

    /// <summary>STIX allows one "created" for an ID, and other tools keep an indicator without an end for good.</summary>
    [Fact]
    public void StixBundle_HasTheSameDatesForTheSameObjectAndAnEndForIndicators()
    {
        static Dictionary<string, JsonElement> Objects(DateTimeOffset created)
        {
            var report = new CyberbroAnalysisReport("a", true, [], [new CyberbroEngineResult("virustotal", "evil.example", "ok", ThreatVerdict.Malicious, "")], 1, 0, DateTimeOffset.UnixEpoch);
            var investigationCase = NewCase(new ExtractedIoc(IocType.Domain, "evil.example", "evil[.]example")) with
            {
                CaseId = $"CASE-{created.Day}",
                CreatedAtUtc = created,
                UpdatedAtUtc = created.AddDays(3),
                CyberbroReport = report,
                ArtifactAnalyses = [new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.ps1", "vssadmin delete shadows /all /quiet"u8.ToArray())]
            };
            return JsonDocument.Parse(StixBundleBuilder.Build(investigationCase, Policy)).RootElement.GetProperty("objects").EnumerateArray().ToDictionary(o => o.GetProperty("id").GetString()!);
        }

        var one = Objects(new(2026, 3, 1, 8, 0, 0, TimeSpan.Zero));
        var other = Objects(new(2026, 5, 20, 8, 0, 0, TimeSpan.Zero));

        var shared = one.Keys.Intersect(other.Keys).ToList();
        Assert.Contains(shared, id => id.StartsWith("attack-pattern--", StringComparison.Ordinal));
        Assert.All(shared, id => Assert.Equal(one[id].GetRawText(), other[id].GetRawText()));
        var indicator = Assert.Single(one.Values, o => o.GetProperty("type").GetString() == "indicator");
        Assert.Equal(("2026-03-01T08:00:00.000Z", "2026-04-03T08:00:00.000Z"), (indicator.GetProperty("valid_from").GetString(), indicator.GetProperty("valid_until").GetString()));
    }

    [Fact]
    public void SentinelComment_StatesTenantExposureAndSanitisesIt()
    {
        var target = NewCase() with
        {
            Exposure = new DefenderExposure(DateTimeOffset.UtcNow, "a", 30, 1, 1, Truncated: true,
                [new DefenderSighting("Link clicked", "PC`[x](http://evil)", "ana@contoso.com", "i", 2, null, DateTimeOffset.UtcNow)]),
            EmailCopies = new EmailCopies(DateTimeOffset.UtcNow, "a", 30, Truncated: true, [new("n", "ana@contoso.com", "a@b.example", "Hi", null, null, ["message"], true, true)])
        };

        var markdown = SentinelSoarClient.BuildIncidentCommentMarkdown(target, "https://soar.example.net");

        Assert.Contains("at least 1 device(s)", markdown);
        Assert.Contains("- At least 1 copy in 1 mailbox in the last 30 days.", markdown);
        Assert.Contains("ana@contoso.com", markdown);
        Assert.DoesNotContain("[x](http://evil)", markdown);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static readonly IOptions<SentinelOptions> Sentinel = Options.Create(new SentinelOptions
    {
        TenantId = "tenant",
        ClientId = "client",
        ClientSecret = "secret",
        PublicPortalBaseUrl = "https://soar.example.net"
    });

    private static readonly IOptions<DefenderOptions> Defender = Options.Create(new DefenderOptions
    {
        Enabled = true,
        ProtectedDomains = ["", "contoso.com"]
    });

    private static readonly IndicatorPolicy Policy = new(new SsrfGuard(), Defender, Sentinel);

    private static DefenderClient CreateClient(FakeMicrosoft microsoft)
    {
        return new DefenderClient(
            microsoft,
            Defender,
            new AzureTokenProvider(microsoft, Sentinel),
            new SsrfGuard(),
            Policy,
            NullLogger<DefenderClient>.Instance);
    }

    private static InvestigationCase NewCase(params ExtractedIoc[] iocs) => new(
        "CASE-1", "Phish", "Manual", null, null, null, null, null, "High", CaseStatus.Open, "a",
        DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, 90, ThreatVerdict.Malicious, "raw", iocs, [], [], null, []);

    private static async Task<HttpClient> SignInAsync(ApiFactory factory, string role, string? email = null)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var resp = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login", new DevLoginRequest(email ?? $"{role}@corp.local", null, [role]), NineLivesJsonContext.Default.DevLoginRequest);
        var body = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", body!["token"]);
        return client;
    }

    private static async Task<string> CreateCaseAsync(HttpClient client, string rawInput)
    {
        using var resp = await client.PostAsJsonAsync(
            "/api/v1/cases",
            new CreateCaseRequest("Defender test", rawInput, null, null, RunCyberbro: false, RunPhishingInspection: false),
            NineLivesJsonContext.Default.CreateCaseRequest);
        return (await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!.CaseId;
    }

    private static Task<HttpResponseMessage> PostBlockAsync(HttpClient client, string caseId, DefenderBlockRequest request) =>
        client.PostAsJsonAsync($"/api/v1/cases/{caseId}/defender/block", request, NineLivesJsonContext.Default.DefenderBlockRequest);

    [Fact]
    public async Task ScopedDefenderAndSentinelKeys_WithoutCasesRead_OnlyReceiveOutcome()
    {
        var microsoft = new FakeMicrosoft
        {
            HuntingResponse = """{"results":[]}"""
        };
        using var factory = new ApiFactory(microsoft, defenderEnabled: true, emailRemoval: true)
        {
            OpensLinks = false,
            ExtraConfig = new Dictionary<string, string?>
            {
                ["Security:ApiKeys:0:Name"] = "scoped-defender-hunt",
                ["Security:ApiKeys:0:Secret"] = "secret-scoped-hunt-0123456789abcdef",
                ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.PlatformAdmin,
                ["Security:ApiKeys:0:Permissions:0"] = NineLivesPermissions.DefenderHunt,
                ["Security:ApiKeys:1:Name"] = "scoped-defender-block",
                ["Security:ApiKeys:1:Secret"] = "secret-scoped-block-0123456789abcde",
                ["Security:ApiKeys:1:Roles:0"] = NineLivesRoles.PlatformAdmin,
                ["Security:ApiKeys:1:Permissions:0"] = NineLivesPermissions.DefenderBlock,
                ["Security:ApiKeys:2:Name"] = "scoped-sentinel-ingest",
                ["Security:ApiKeys:2:Secret"] = "secret-scoped-ingest-0123456789abcd",
                ["Security:ApiKeys:2:Roles:0"] = NineLivesRoles.SoarAutomation,
                ["Security:ApiKeys:2:Permissions:0"] = NineLivesPermissions.SentinelIngest,
                ["Sentinel:Enabled"] = "true"
            }
        };

        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        const string confidentialTitle = "CONFIDENTIAL Executive Wire Fraud";
        const string confidentialRaw = "SECRET-RAW-PAYLOAD-999111 https://phish-r5-test.net/login";
        const string privateNote = "PRIVATE-ANALYST-NOTE-888222";
        var now = DateTimeOffset.UtcNow;
        var victim = new InvestigationCase(
            CaseId: "CASE-20261230-SCOPE001",
            Title: confidentialTitle,
            Source: "MicrosoftSentinel",
            SentinelIncidentId: "inc-scope-001",
            SentinelIncidentNumber: 99,
            SentinelSubscriptionId: null,
            SentinelResourceGroup: null,
            SentinelWorkspaceName: null,
            Severity: "High",
            Status: CaseStatus.Open,
            CreatedBy: "ana@contoso.example",
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            RiskScore: 80,
            Verdict: ThreatVerdict.Malicious,
            RawInput: confidentialRaw,
            ExtractedIocs:
            [
                new ExtractedIoc(IocType.Domain, "phish-r5-test.net", "phish-r5-test[.]net"),
                new ExtractedIoc(IocType.Url, "https://phish-r5-test.net/login", "hxxps://phish-r5-test[.]net/login")
            ],
            PhishingInspections: [],
            ArtifactAnalyses: [],
            CyberbroReport: null,
            Chambers: [],
            Activity: [new CaseActivity(now, "ana@contoso.example", "Note", privateNote)],
            TriagedAtUtc: now);
        await store.SaveCaseAsync(victim);

        static void AssertNoCaseLeak(string json)
        {
            Assert.DoesNotContain(confidentialRaw, json, StringComparison.Ordinal);
            Assert.DoesNotContain(privateNote, json, StringComparison.Ordinal);
            Assert.DoesNotContain("phish-r5-test.net", json, StringComparison.Ordinal);
        }

        // 1. defender:hunt-only API key must not receive confidential case fields
        using var huntClient = factory.CreateClient();
        huntClient.DefaultRequestHeaders.Add("X-Api-Key", "secret-scoped-hunt-0123456789abcdef");
        using var huntResp = await huntClient.PostAsync($"/api/v1/cases/{victim.CaseId}/defender/hunt", null);
        Assert.Equal(HttpStatusCode.OK, huntResp.StatusCode);
        AssertNoCaseLeak(await huntResp.Content.ReadAsStringAsync());

        using var emailsResp = await huntClient.PostAsync($"/api/v1/cases/{victim.CaseId}/defender/emails", null);
        Assert.Equal(HttpStatusCode.OK, emailsResp.StatusCode);
        AssertNoCaseLeak(await emailsResp.Content.ReadAsStringAsync());

        // 2. defender:block-only API key must not receive confidential case fields
        using var blockClient = factory.CreateClient();
        blockClient.DefaultRequestHeaders.Add("X-Api-Key", "secret-scoped-block-0123456789abcde");
        using var blockResp = await blockClient.PostAsJsonAsync(
            $"/api/v1/cases/{victim.CaseId}/defender/block",
            new DefenderBlockRequest(["phish-r5-test.net"], "Test"),
            NineLivesJsonContext.Default.DefenderBlockRequest);
        Assert.Equal(HttpStatusCode.OK, blockResp.StatusCode);
        AssertNoCaseLeak(await blockResp.Content.ReadAsStringAsync());

        // 3. sentinel:ingest-only API key replaying an existing incident must not receive confidential case fields
        using var ingestClient = factory.CreateClient();
        ingestClient.DefaultRequestHeaders.Add("X-Api-Key", "secret-scoped-ingest-0123456789abcd");
        using var ingestResp = await ingestClient.PostAsJsonAsync(
            "/api/v1/sentinel/incidents/ingest",
            new SentinelIncidentWebhookPayload(
                IncidentId: "inc-scope-001",
                IncidentNumber: 99,
                Title: "Replay",
                Description: "https://phish-r5-test.net/login",
                Severity: "High",
                SubscriptionId: null,
                ResourceGroupName: null,
                WorkspaceName: null,
                Entities: null,
                AutoLaunchDetonation: false,
                WriteBackToSentinel: false),
            NineLivesJsonContext.Default.SentinelIncidentWebhookPayload);
        Assert.Equal(HttpStatusCode.OK, ingestResp.StatusCode);
        var ingestJson = await ingestResp.Content.ReadAsStringAsync();
        using var ingestDoc = JsonDocument.Parse(ingestJson);
        Assert.True(ingestDoc.RootElement.GetProperty("existing").GetBoolean());
        Assert.Equal(victim.CaseId, ingestDoc.RootElement.GetProperty("case").GetProperty("caseId").GetString());
        AssertNoCaseLeak(ingestJson);
    }

    /// <summary>Entra ID, Microsoft Graph and the Defender for Endpoint API, as documented.</summary>
    private sealed class FakeMicrosoft : HttpMessageHandler, IHttpClientFactory
    {
        public string HuntingResponse { get; set; } = """{"results":[]}""";
        public HttpStatusCode HuntingStatus { get; set; } = HttpStatusCode.OK;
        public Func<string, (HttpStatusCode Status, string Body)> IndicatorResponse { get; init; } = _ => (HttpStatusCode.OK, """{"id":"1"}""");
        public Func<(HttpStatusCode Status, string? Location)> RemediationResponse { get; set; } = () => (HttpStatusCode.Accepted, null);
        public List<string> Remediations { get; } = [];
        public HttpStatusCode DeleteStatus { get; set; } = HttpStatusCode.NoContent;
        public List<string> Deleted { get; } = [];
        public string? LastBody { get; private set; }
        public string? LastAuthorization { get; private set; }

        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Method == HttpMethod.Delete)
            {
                Deleted.Add(request.RequestUri!.AbsoluteUri);
                return Json(DeleteStatus, string.Empty);
            }

            var body = await request.Content!.ReadAsStringAsync(ct);
            if (request.RequestUri!.Host == "login.microsoftonline.com")
            {
                var scope = body.Split('&').Single(p => p.StartsWith("scope=", StringComparison.Ordinal))["scope=".Length..];
                return Json(HttpStatusCode.OK, $$"""{"access_token":"token-for-{{Uri.UnescapeDataString(scope)}}","expires_in":3599}""");
            }

            if (request.RequestUri.AbsoluteUri == "https://graph.microsoft.com/v1.0/security/collaboration/analyzedEmails/remediate")
            {
                Remediations.Add(body);
                var (accepted, location) = RemediationResponse();
                var answer = Json(accepted, string.Empty);
                if (location is not null)
                {
                    answer.Headers.TryAddWithoutValidation("Location", location);
                }

                return answer;
            }

            LastBody = body;
            LastAuthorization = request.Headers.Authorization?.ToString();
            var (status, response) = request.RequestUri.AbsoluteUri switch
            {
                "https://graph.microsoft.com/v1.0/security/runHuntingQuery" => (HuntingStatus, HuntingResponse),
                "https://api.security.microsoft.com/api/indicators" => IndicatorResponse(body),
                var other => throw new InvalidOperationException($"Unexpected request to {other}")
            };
            return Json(status, response);
        }

        private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }

    private sealed class ApiFactory(FakeMicrosoft microsoft, bool defenderEnabled = true, string database = "Data Source=:memory:", bool emailRemoval = false) : WebApplicationFactory<Program>
    {
        /// <summary>False for a test with an address that exists.</summary>
        public bool OpensLinks { get; init; } = true;

        public IReadOnlyDictionary<string, string?>? ExtraConfig { get; init; }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) =>
            {
                var settings = new Dictionary<string, string?>
                {
                    ["Storage:SqliteConnectionString"] = database,
                    ["Storage:AuditLogExportPath"] = string.Empty,
                    ["Kasm:DryRunMode"] = "true",
                    ["Cyberbro:Enabled"] = "false",
                    ["Defender:Enabled"] = defenderEnabled ? "true" : "false",
                    ["Defender:AllowEmailRemoval"] = emailRemoval ? "true" : "false",
                    ["Sentinel:TenantId"] = "tenant",
                    ["Sentinel:ClientId"] = "client",
                    ["Sentinel:ClientSecret"] = "secret",
                    ["Security:EnableDevBootstrapAuth"] = "true"
                };
                if (ExtraConfig is not null)
                {
                    foreach (var (k, v) in ExtraConfig)
                    {
                        settings[k] = v;
                    }
                }

                config.AddInMemoryCollection(settings);
            });
            builder.ConfigureServices(services =>
            {
                services.AddSingleton<IHttpClientFactory>(microsoft);
                if (!OpensLinks)
                {
                    services.AddSingleton<IPhishingInspector, ClosedInspector>();
                }
            });
        }
    }

    private sealed class ClosedInspector : IPhishingInspector
    {
        public Task<PhishingInspectionResult> InspectAsync(string url, CancellationToken ct = default) =>
            Task.FromResult(new PhishingInspectionResult(url, null, [], [], null, null, null, null, IsPunycode: false, HttpStatusCode: 0, Findings: [], RiskScore: 0, ThreatVerdict.Unknown, DateTimeOffset.UtcNow));
    }
}
