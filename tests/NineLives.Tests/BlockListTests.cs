using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>What an analyst has confirmed as malicious, and who hears of it.</summary>
public sealed class BlockListTests
{
    private const string ApiKey = "block-list-tests-0123456789abcdef";
    private const string Token = "only-for-the-firewall-0123456789abcdef";
    private const string Lure = "https://login-help.garden-club.org/verify?id=1";
    private const string Genuine = "https://www.garden-shop.org/help";

    [Theory]
    [InlineData(10_000, false, false)]
    [InlineData(10_001, false, true)]
    [InlineData(0, true, true)]
    public void Coverage_ReportsEitherFeedLimit(int count, bool casesTruncated, bool truncated)
    {
        var entries = Enumerable.Range(0, count).Select(i => new BlockListEntry(IocType.Domain, $"host{i}.example", "test", DateTimeOffset.UnixEpoch)).ToList();
        var list = Api.Endpoints.NineLivesEndpoints.BuildBlockList(entries, 30, casesTruncated);
        Assert.Equal(truncated, list.Truncated);
        Assert.Equal(Math.Min(count, 10_000), list.Indicators.Count);
    }

    /// <summary>No check answered here, so only the person who closed the case knows which of the links is the bad one.</summary>
    [Fact]
    public async Task IndicatorsThatAnAnalystNames_AreExportedAndOnTheListUntilTheDecisionChanges()
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory);
        var id = await CreateAsync(analyst, $"The mail names {Lure} and {Genuine} and comes from 9.9.9.9 or 45.83.64.1");
        var offered = (await analyst.GetFromJsonAsync($"/api/v1/cases/{id}/indicators", NineLivesJsonContext.Default.JudgedIndicators))!;
        Assert.DoesNotContain("indicator--", await analyst.GetStringAsync($"/api/v1/cases/{id}/export/stix"), StringComparison.Ordinal);

        using var closed = await CloseAsync(analyst, id, CaseClassification.TruePositive, [Lure.Replace("https", "hxxps", StringComparison.Ordinal).Replace(".", "[.]", StringComparison.Ordinal), "45.83.64.1"]);
        var after = (await closed.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!;
        var stix = await analyst.GetStringAsync($"/api/v1/cases/{id}/export/stix");
        var report = await analyst.GetStringAsync($"/api/v1/cases/{id}/export/report");
        var list = (await analyst.GetFromJsonAsync("/api/v1/block-list", NineLivesJsonContext.Default.BlockList))!;

        Assert.False(list.Truncated);
        using var text = await analyst.GetAsync("/api/v1/block-list?type=url&format=text");
        Assert.Equal("false", Assert.Single(text.Headers.GetValues("X-NineLives-Truncated")));
        Assert.Equal(("public DNS resolver", false), offered.Indicators.Where(i => i.Value == "9.9.9.9").Select(i => (i.Refusal, i.IsPublished)).Single());
        Assert.Equal(HttpStatusCode.OK, closed.StatusCode);
        Assert.Equal([Lure, "45.83.64.1"], after.Resolution!.MaliciousIndicators);
        Assert.Contains(after.Activity!, a => a.Summary.StartsWith("Named 2 indicators as malicious: hxxps://login-help[.]garden-club[.]org/verify?id=1, 45[.]83[.]64[.]1", StringComparison.Ordinal));
        Assert.Contains(Lure, stix, StringComparison.Ordinal);
        Assert.Contains("Named as malicious by an analyst", stix, StringComparison.Ordinal);
        Assert.DoesNotContain("garden-shop", stix, StringComparison.Ordinal);
        Assert.Contains("Named as malicious: hxxps://login-help", report, StringComparison.Ordinal);
        Assert.Equal([(IocType.Url, Lure, id), (IocType.IpAddress, "45.83.64.1", id)], list.Indicators.OrderBy(i => i.Type).Select(i => (i.Type, i.Value, i.CaseId)));

        using var harmless = await CloseAsync(analyst, id, CaseClassification.FalsePositive, null);
        Assert.Equal(HttpStatusCode.OK, harmless.StatusCode);
        Assert.Empty((await analyst.GetFromJsonAsync("/api/v1/block-list", NineLivesJsonContext.Default.BlockList))!.Indicators);
        Assert.DoesNotContain("indicator--", await analyst.GetStringAsync($"/api/v1/cases/{id}/export/stix"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(CaseClassification.TruePositive, "https://elsewhere.garden-club.org/", "is not an indicator of this case")]
    [InlineData(CaseClassification.TruePositive, "9.9.9.9", "is never published: public DNS resolver")]
    [InlineData(CaseClassification.TruePositive, " ", "up to 50 indicators")]
    [InlineData(CaseClassification.FalsePositive, Lure, "only when it is closed as a TruePositive")]
    public async Task NameThatCannotBePublished_IsRefusedAndTheCaseStaysOpen(CaseClassification classification, string indicator, string message)
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory);
        var id = await CreateAsync(analyst, $"{Lure} from 9.9.9.9");

        using var refused = await CloseAsync(analyst, id, classification, [indicator]);
        var error = await refused.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse);
        var stored = await analyst.GetFromJsonAsync($"/api/v1/cases/{id}", NineLivesJsonContext.Default.InvestigationCase);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains(message, error!.Message, StringComparison.Ordinal);
        Assert.Equal(CaseStatus.Open, stored!.Status);
    }

    /// <summary>A firewall knows lines of text and passwords, and must not get into anything else with its own.</summary>
    [Fact]
    public async Task Firewall_ReadsTheListWithATokenThatOpensNothingElse()
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory);
        using var closed = await CloseAsync(analyst, await CreateAsync(analyst, $"{Lure} from 45.83.64.1"), CaseClassification.TruePositive, [Lure, "45.83.64.1"]);
        closed.EnsureSuccessStatusCode();
        async Task<(HttpStatusCode Status, string Body, string Challenge)> GetAsync(string path, AuthenticationHeaderValue? with)
        {
            using var firewall = factory.CreateClient();
            firewall.DefaultRequestHeaders.Authorization = with;
            using var answer = await firewall.GetAsync(path);
            return (answer.StatusCode, await answer.Content.ReadAsStringAsync(), answer.Headers.WwwAuthenticate.ToString());
        }

        static AuthenticationHeaderValue Basic(string pair) => new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(pair)));
        const string addresses = "/api/v1/block-list?type=ip&format=text";

        Assert.Equal((HttpStatusCode.OK, "45.83.64.1\n", string.Empty), await GetAsync(addresses, new("Bearer", Token)));
        Assert.Equal((HttpStatusCode.OK, "45.83.64.1\n", string.Empty), await GetAsync(addresses, Basic($"firewall:{Token}")));
        Assert.Equal("login-help.garden-club.org/verify?id=1\n", (await GetAsync("/api/v1/block-list?type=url&format=text&scheme=false&days=1", new("Bearer", Token))).Body);
        Assert.Equal(string.Empty, (await GetAsync("/api/v1/block-list?type=domain&format=text", new("Bearer", Token))).Body);
        foreach (var wrong in new[] { null, new AuthenticationHeaderValue("Bearer", Token[..^1]), Basic($"firewall:{Token}x"), Basic("no colon"), new("Basic", "%%%") })
        {
            var (status, _, challenge) = await GetAsync(addresses, wrong);
            Assert.Equal((HttpStatusCode.Unauthorized, "Basic realm=\"NineLives block list\""), (status, challenge));
        }

        foreach (var other in new[] { "/api/v1/cases/queue", "/api/v1/audit", "/metrics", "/api/v1/system" })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await GetAsync(other, new("Bearer", Token))).Status);
        }

        foreach (var mistake in new[] { "type=email", "format=text", "format=xml&type=ip", "days=0" })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await GetAsync($"/api/v1/block-list?{mistake}", new("Bearer", Token))).Status);
        }
    }

    /// <summary>Evidence that somebody adds later was not in front of the person who has decided.</summary>
    [Fact]
    public async Task EvidenceThatComesAfterTheDecision_IsNotOnTheList()
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory);
        using var script = factory.CreateClient();
        script.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        var id = await CreateAsync(analyst, Lure);
        using var closed = await CloseAsync(analyst, id, CaseClassification.TruePositive, null);
        var before = (await closed.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!.Resolution!;

        var harmful = "From: \"PayPal\" <a@example.com>\r\nReply-To: b@garden-club.invalid\r\nSubject: Limited\r\nAuthentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypal.com; dmarc=fail header.from=paypal.com\r\nContent-Type: text/html\r\n\r\n<a href=\"https://paypal-login.garden-club.org/a\">https://www.paypal.com/</a>";
        using var added = await script.PostAsync($"/api/v1/artifacts/analyze?caseId={id}&runPhishingInspection=false", new ByteArrayContent(Encoding.UTF8.GetBytes(harmful)) { Headers = { ContentType = new("message/rfc822") } });
        using var limited = factory.CreateClient();
        limited.DefaultRequestHeaders.Add("X-Api-Key", $"{ApiKey}-2");
        using var refused = await limited.PostAsync($"/api/v1/artifacts/analyze?caseId={id}", new ByteArrayContent(Encoding.UTF8.GetBytes(harmful)) { Headers = { ContentType = new("message/rfc822") } });

        Assert.Equal((0, true), (before.MaliciousIndicators!.Count, before.AreIndicatorsFromChecks));
        Assert.Equal(HttpStatusCode.OK, added.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Empty((await analyst.GetFromJsonAsync("/api/v1/block-list", NineLivesJsonContext.Default.BlockList))!.Indicators);
    }

    /// <summary>A key could otherwise take any site off the list without anybody noticing.</summary>
    [Fact]
    public async Task DecisionOfAPerson_IsNotChangedByAScript()
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory);
        using var script = factory.CreateClient();
        script.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        var id = await CreateAsync(analyst, Lure);
        using var closed = await CloseAsync(analyst, id, CaseClassification.TruePositive, [Lure]);

        using var again = await CloseAsync(script, id, CaseClassification.TruePositive, null);
        using var reopened = await script.PatchAsJsonAsync($"/api/v1/cases/{id}", new UpdateCaseRequest(CaseStatus.InProgress), NineLivesJsonContext.Default.UpdateCaseRequest);
        using var noted = await script.PatchAsJsonAsync($"/api/v1/cases/{id}", new UpdateCaseRequest(Comment: "The ticket is closed"), NineLivesJsonContext.Default.UpdateCaseRequest);

        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Conflict, HttpStatusCode.Conflict, HttpStatusCode.OK], new[] { closed, again, reopened, noted }.Select(r => r.StatusCode));
        Assert.Contains("a script cannot change the decision of a person", (await again.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse))!.Message, StringComparison.Ordinal);
        Assert.Equal(Lure, Assert.Single((await analyst.GetFromJsonAsync("/api/v1/block-list", NineLivesJsonContext.Default.BlockList))!.Indicators).Value);
    }

    /// <summary>What a proxy never sees cannot match, and has the address of the victim. A star means "anything" to a firewall.</summary>
    [Fact]
    public async Task Links_AreListedAsAFirewallSeesThem()
    {
        using var factory = new ApiFactory();
        using var analyst = await SignInAsync(factory);
        string[] links = ["https://a.garden-club.org/x#ana@contoso.com", "https://bank.example.org@b.garden-club.org/login", "https://c.garden-club.org", "https://d.garden-club.org/*"];
        var id = await CreateAsync(analyst, string.Join('\n', links));
        var stored = (await analyst.GetFromJsonAsync($"/api/v1/cases/{id}", NineLivesJsonContext.Default.InvestigationCase))!.ExtractedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value).ToList();
        using var closed = await CloseAsync(analyst, id, CaseClassification.TruePositive, stored);

        var list = await analyst.GetStringAsync("/api/v1/block-list?type=url&format=text&scheme=false");

        Assert.Equal(HttpStatusCode.OK, closed.StatusCode);
        Assert.Equal(4, stored.Count);
        Assert.Equal(["a.garden-club.org/x", "b.garden-club.org/login", "c.garden-club.org/"], list.Split('\n', StringSplitOptions.RemoveEmptyEntries).Order());
    }

    /// <summary>With a stolen key, somebody could otherwise have any site blocked for everybody.</summary>
    [Fact]
    public async Task DecisionOfAScript_IsNotOnTheList()
    {
        using var factory = new ApiFactory();
        using var script = factory.CreateClient();
        script.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);
        var id = await CreateAsync(script, Lure);

        using var closed = await CloseAsync(script, id, CaseClassification.TruePositive, [Lure]);
        var list = await script.GetFromJsonAsync("/api/v1/block-list", NineLivesJsonContext.Default.BlockList);

        Assert.Equal(HttpStatusCode.OK, closed.StatusCode);
        Assert.Contains("Named as malicious by a script", await script.GetStringAsync($"/api/v1/cases/{id}/export/stix"), StringComparison.Ordinal);
        Assert.Empty(list!.Indicators);
    }

    private static async Task<HttpClient> SignInAsync(ApiFactory factory)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var response = await client.PostAsJsonAsync("/api/v1/auth/dev-login", new DevLoginRequest("ana@contoso.example", null, [NineLivesRoles.SocAnalyst]), NineLivesJsonContext.Default.DevLoginRequest);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString))!["token"]);
        return client;
    }

    private static async Task<string> CreateAsync(HttpClient client, string text)
    {
        using var created = await client.PostAsJsonAsync("/api/v1/cases", new CreateCaseRequest("A lure", text, null, null, RunCyberbro: false, RunPhishingInspection: false), NineLivesJsonContext.Default.CreateCaseRequest);
        return (await created.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!.CaseId;
    }

    private static Task<HttpResponseMessage> CloseAsync(HttpClient client, string id, CaseClassification classification, IReadOnlyList<string>? malicious) =>
        client.PatchAsJsonAsync($"/api/v1/cases/{id}", new UpdateCaseRequest(CaseStatus.Closed, Classification: classification, Comment: "Looked at") { MaliciousIndicators = malicious }, NineLivesJsonContext.Default.UpdateCaseRequest);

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
                ["Security:EnableDevBootstrapAuth"] = "true",
                ["Security:BlockListToken"] = Token,
                ["Security:ApiKeys:0:Name"] = "soar",
                ["Security:ApiKeys:0:Secret"] = ApiKey,
                ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.SoarAutomation,
                ["Security:ApiKeys:1:Name"] = "gateway",
                ["Security:ApiKeys:1:Secret"] = $"{ApiKey}-2",
                ["Security:ApiKeys:1:Roles:0"] = NineLivesRoles.SoarAutomation,
                ["Security:ApiKeys:1:Permissions:0"] = "artifacts:analyze"
            }));
        }
    }

    /// <summary>What goes to Sentinel and into exports when nobody has named the malicious indicators. A harmless part of a malicious case stays out.</summary>
    [Fact]
    public void Evidence_IsWhatACheckHasFoundBad()
    {
        var created = new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
        PhishingInspectionResult Link(string url, ThreatVerdict verdict, string? leadsTo = null) => new(url, leadsTo, [], [], null, null, null, null, false, 200, [], 0, verdict, created);
        StaticArtifactAnalysisResult Sample(char hash, ThreatVerdict verdict, EmailSummary? email = null) =>
            new($"{hash}.bin", 1, new string(hash, 64), new string(hash, 40), new string(hash, 32), "File", 1, false, [], [], [], 0, verdict, created, email);
        CyberbroEngineResult Answer(string indicator, ThreatVerdict verdict) => new("virustotal", indicator, "completed", verdict, "");
        var investigationCase = new InvestigationCase(
            "CASE-1", "t", "Manual", null, null, null, null, null, "High", CaseStatus.Open, "ana@contoso.com", created, created, 90, ThreatVerdict.Malicious, "",
            [
                .. new[]
                {
                    "https://bad.garden.invalid/a", "https://sends-on.garden2.invalid/b", "https://sends-home.garden3.invalid/c", "https://odd.garden4.invalid/d", "https://fine.garden5.invalid/e", "https://own.contoso.com/f"
                }.SelectMany(url => new ExtractedIoc[] { new(IocType.Url, url, ""), new(IocType.Domain, new Uri(url).Host, "") }),
                .. "abc".SelectMany(c => new ExtractedIoc[] { new(IocType.Sha256, new string(c, 64), ""), new(IocType.Sha1, new string(c, 40), ""), new(IocType.Md5, new string(c, 32), "") }),
                new(IocType.IpAddress, "93.184.216.34", ""), new(IocType.IpAddress, "93.184.216.35", ""), new(IocType.IpAddress, "93.184.216.36", "")
            ],
            [
                Link("https://bad.garden.invalid/a", ThreatVerdict.Malicious), Link("https://sends-on.garden2.invalid/b", ThreatVerdict.Malicious, "https://www.example.org/"),
                Link("https://sends-home.garden3.invalid/c", ThreatVerdict.Malicious, "https://SENDS-HOME.garden3.invalid/login"), Link("https://odd.garden4.invalid/d", ThreatVerdict.Suspicious),
                Link("https://fine.garden5.invalid/e", ThreatVerdict.Benign), Link("https://own.contoso.com/f", ThreatVerdict.Malicious)
            ],
            [Sample('a', ThreatVerdict.Malicious), Sample('b', ThreatVerdict.Benign), Sample('c', ThreatVerdict.Malicious, new EmailSummary("a@example.org", null, "s", ""))],
            new CyberbroAnalysisReport("id", true, [], [Answer("93.184.216.34", ThreatVerdict.Malicious), Answer("93.184.216.35", ThreatVerdict.Suspicious), Answer("93.184.216.36", ThreatVerdict.Unknown)], 1, 1, created),
            []);
        var policy = new IndicatorPolicy(new SsrfGuard(), Options.Create(new DefenderOptions { ProtectedDomains = ["contoso.com"] }), Options.Create(new SentinelOptions()));

        Assert.Equal(
            [
                "https://bad.garden.invalid/a", "bad.garden.invalid", "https://sends-on.garden2.invalid/b", "https://sends-home.garden3.invalid/c", "sends-home.garden3.invalid", "https://odd.garden4.invalid/d",
                new string('a', 64), new string('a', 40), new string('a', 32), "93.184.216.34"
            ],
            policy.SelectByEvidence(investigationCase).Select(i => i.Value));
    }
}
