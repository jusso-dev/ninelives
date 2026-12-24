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

        var first = await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9");
        var second = await workflow.WriteBackCaseAsync("CASE-1", Playbook, "203.0.113.9");

        Assert.Equal(2, first!.ThreatIndicatorsPushed);
        Assert.Equal(["[domain-name:value = 'evil.example']", $"[file:hashes.'SHA-256' = '{Sha256}']"], sentinel.Indicators.Order());
        Assert.True(second!.Succeeded);
        Assert.Equal(0, second.ThreatIndicatorsPushed);
        Assert.Equal(2, sentinel.Comments.Count);
        Assert.Equal(2, (await store.GetCaseAsync("CASE-1"))!.SentinelSync!.PublishedIndicators.Count);
        Assert.Null(await workflow.WriteBackCaseAsync("CASE-UNKNOWN", Playbook, "203.0.113.9"));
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
        var second = await workflow.HandleSentinelIncidentAsync(Incident("other-c2.cfd"), Playbook, "203.0.113.9");

        Assert.NotEqual(first.Case.CaseId, second.Case.CaseId);
        Assert.Contains(second.Case.ExtractedIocs, i => i.Value == "other-c2.cfd");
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
        DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 90, ThreatVerdict.Malicious, "raw", iocs, [], [], null, []);

    /// <summary>Entra ID and the Sentinel management API, as documented.</summary>
    private sealed class FakeSentinel : HttpMessageHandler, IHttpClientFactory
    {
        public HttpStatusCode CommentStatus { get; set; } = HttpStatusCode.Created;
        public Action? OnTokenRequest { get; init; }
        public ConcurrentBag<string> Comments { get; } = [];
        public ConcurrentBag<string> Indicators { get; } = [];

        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var body = await request.Content!.ReadAsStringAsync(ct);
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

            Assert.Contains("/threatIntelligence/main/createIndicator?", url);
            Indicators.Add(JsonDocument.Parse(body).RootElement.GetProperty("properties").GetProperty("pattern").GetString()!);
            return new(HttpStatusCode.OK) { Content = new StringContent("{}") };
        }
    }

    private sealed class ApiFactory(FakeSentinel sentinel) : WebApplicationFactory<Program>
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
                ["Sentinel:TenantId"] = "tenant",
                ["Sentinel:ClientId"] = "client",
                ["Sentinel:ClientSecret"] = "secret",
                ["Sentinel:PublicPortalBaseUrl"] = "https://soar.contoso.net"
            }));
            builder.ConfigureServices(services => services.AddSingleton<IHttpClientFactory>(sentinel));
        }
    }
}
