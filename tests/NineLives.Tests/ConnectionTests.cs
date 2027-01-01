using System.Net;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Orchestrator.Azure;
using NineLives.Orchestrator.Connections;
using Xunit;

namespace NineLives.Tests;

/// <summary>An administrator has to notice that a service outside does not answer any more, before an analyst needs it.</summary>
public sealed class ConnectionTests
{
    [Theory]
    [InlineData(HttpStatusCode.OK, "", null)]
    [InlineData(HttpStatusCode.NotFound, "", null)]
    [InlineData(HttpStatusCode.TooManyRequests, "", "before")]
    [InlineData(HttpStatusCode.Forbidden, "", "graph.test answered HTTP 403, so a permission or key is missing or wrong.")]
    [InlineData(HttpStatusCode.BadGateway, "", "graph.test answered HTTP 502.")]
    public async Task Answer_CountsAsWorkingUnlessTheServiceRefusesOrFails(HttpStatusCode status, string body, string? expected)
    {
        var monitor = new ConnectionMonitor(TimeProvider.System);
        monitor.Failed(ConnectionMonitor.Defender, "graph.test", "before", isOutage: false);
        using var client = ClientFor(monitor, () => new HttpResponseMessage(status) { Content = new StringContent(body) });

        using var response = await client.GetAsync("https://graph.test/a");

        Assert.Equal(expected, monitor.Get(ConnectionMonitor.Defender).Problem);
        Assert.Equal(expected is null, monitor.Get(ConnectionMonitor.Defender).LastSuccessUtc is not null);
    }

    /// <summary>The number of the error is what an administrator searches for, and Entra ID says it in words, too.</summary>
    [Fact]
    public async Task RefusedToken_IsAProblemOfEntraAndSaysWhy()
    {
        var monitor = new ConnectionMonitor(TimeProvider.System);
        const string body = """{"error":"invalid_client","error_description":"AADSTS7000222: The provided client secret keys for app 'x' are expired. Trace ID: 1 Correlation ID: 2"}""";
        using var client = ClientFor(monitor, () => new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = new StringContent(body) });

        using var response = await client.PostAsync("https://login.test/tenant/oauth2/v2.0/token", new StringContent("a"));

        Assert.Equal("AADSTS7000222: The provided client secret keys for app 'x' are expired.", monitor.Get(ConnectionMonitor.Entra).Problem);
        Assert.Null(monitor.Get(ConnectionMonitor.Defender).Problem);
        Assert.Equal(body, await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task ServerThatCannotBeReached_IsAProblem()
    {
        var monitor = new ConnectionMonitor(TimeProvider.System);
        using var client = ClientFor(monitor, () => throw new HttpRequestException("outer", new IOException("Name does not resolve")));

        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync("https://kasm.test/"));

        var state = monitor.Get(ConnectionMonitor.Defender);
        Assert.Equal("No connection to kasm.test: Name does not resolve", state.Problem);
        Assert.NotNull(state.LastFailureUtc);
    }

    /// <summary>A firewall that drops everything answers nothing at all, and the time limit of the client looks like a cancellation.</summary>
    [Theory]
    [InlineData(0, true)]
    [InlineData(60, false)]
    public async Task ServerThatNeverAnswers_IsAProblem(int slowAfterSeconds, bool isProblem)
    {
        var monitor = new ConnectionMonitor(TimeProvider.System);
        var handler = new ConnectionMonitorHandler(monitor, ConnectionMonitor.Kasm) { Slow = TimeSpan.FromSeconds(slowAfterSeconds), InnerHandler = new Silent() };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(50) };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetAsync("https://kasm.test/"));

        Assert.Equal(isProblem, monitor.Get(ConnectionMonitor.Kasm).Problem?.StartsWith("kasm.test did not answer within", StringComparison.Ordinal) ?? false);
    }

    /// <summary>Defender searches at one host and blocks at another, and only one of them can be refused.</summary>
    [Fact]
    public void HostThatWorks_SaysNothingAboutAnother()
    {
        var clock = new Clock();
        var monitor = new ConnectionMonitor(clock);
        monitor.Failed(ConnectionMonitor.Defender, "api.test", "refused", isOutage: false);
        monitor.Succeeded(ConnectionMonitor.Defender, "graph.test");
        monitor.Failed(ConnectionMonitor.Cyberbro, "cyberbro", "HTTP 502", isOutage: true);
        Assert.Equal(("refused", "HTTP 502", null), (monitor.Get(ConnectionMonitor.Defender).Problem, monitor.Get(ConnectionMonitor.Cyberbro).Problem, monitor.Get(ConnectionMonitor.Kasm).Problem));
        Assert.NotNull(monitor.Get(ConnectionMonitor.Defender).LastSuccessUtc);

        // An outage that nobody has met again does not count for ever, but a permission does not come back by itself
        clock.Now += TimeSpan.FromHours(2);
        Assert.Equal(("refused", null), (monitor.Get(ConnectionMonitor.Defender).Problem, monitor.Get(ConnectionMonitor.Cyberbro).Problem));
        monitor.Succeeded(ConnectionMonitor.Cyberbro, "other");
        Assert.True(monitor.Get(ConnectionMonitor.Cyberbro).HasUnresolvedOutage);
        monitor.Succeeded(ConnectionMonitor.Cyberbro, "cyberbro");
        Assert.False(monitor.Get(ConnectionMonitor.Cyberbro).HasUnresolvedOutage);
        monitor.Succeeded(ConnectionMonitor.Defender, "api.test");
        Assert.Null(monitor.Get(ConnectionMonitor.Defender).Problem);
    }

    [Fact]
    public void SuccessfulRecheck_ClearsFailureAfterClockMovesBack()
    {
        var clock = new Clock { Now = DateTimeOffset.UnixEpoch.AddHours(12) };
        var monitor = new ConnectionMonitor(clock);
        monitor.RecordCheck(new(ConnectionMonitor.Defender, "Missing permission"));
        clock.Now -= TimeSpan.FromMinutes(30);
        monitor.RecordCheck(new(ConnectionMonitor.Defender, null));

        var state = monitor.Get(ConnectionMonitor.Defender);
        Assert.Null(state.CheckProblem);
        Assert.Equal(clock.Now, state.LastCheckUtc);
    }

    [Fact]
    public void PermissionCheckFailure_OutlivesSuccessfulTrafficAndClearsOnlyOnRecheck()
    {
        var clock = new Clock();
        var monitor = new ConnectionMonitor(clock);
        var at = clock.Now;
        monitor.RecordCheck(new(ConnectionMonitor.Defender, "Not granted: Ti.ReadWrite.All"));
        clock.Now += TimeSpan.FromHours(2);
        monitor.Succeeded(ConnectionMonitor.Defender, "graph.test");
        var state = monitor.Get(ConnectionMonitor.Defender);
        Assert.Equal(at, state.LastCheckUtc);
        Assert.Equal(clock.Now, state.LastSuccessUtc);
        Assert.Equal("Not granted: Ti.ReadWrite.All", state.CheckProblem);
        monitor.RecordCheck(new(ConnectionMonitor.Defender, null));
        Assert.Null(monitor.Get(ConnectionMonitor.Defender).CheckProblem);
        Assert.Equal(clock.Now, monitor.Get(ConnectionMonitor.Defender).LastCheckUtc);
    }

    /// <summary>One lost answer in the evening must not keep the alert going all night.</summary>
    [Fact]
    public async Task FailingConnection_IsTriedAgainWithoutAnybodyAsking()
    {
        var requests = 0;
        var isBroken = true;
        await using var factory = new ApiFactory(_ =>
        {
            requests++;
            return isBroken ? new HttpResponseMessage(HttpStatusCode.BadGateway) : Json("{}");
        }, new() { ["Cyberbro:Enabled"] = "true" });
        var (monitor, checker) = (factory.Services.GetRequiredService<ConnectionMonitor>(), factory.Services.GetRequiredService<ConnectionChecker>());
        using var watch = new ConnectionWatchService(monitor, checker, TimeProvider.System, Microsoft.Extensions.Logging.Abstractions.NullLogger<ConnectionWatchService>.Instance);

        await watch.TryFailingAsync(CancellationToken.None);
        Assert.Equal(0, requests);
        await checker.CheckAsync(CancellationToken.None);
        Assert.NotNull(monitor.Get(ConnectionMonitor.Cyberbro).Problem);
        isBroken = false;
        await watch.TryFailingAsync(CancellationToken.None);
        await watch.TryFailingAsync(CancellationToken.None);

        Assert.Equal((2, null), (requests, monitor.Get(ConnectionMonitor.Cyberbro).Problem));
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UnixEpoch;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Silent : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException();
        }
    }

    /// <summary>The token lists what was consented to, so the check needs no search and no block to find out.</summary>
    [Theory]
    [InlineData("ThreatHunting.Read.All SecurityAnalyzedMessage.ReadWrite.All", "Ti.ReadWrite.All", true, null)]
    [InlineData("ThreatHunting.Read.All", "Ti.ReadWrite.All", false, null)]
    [InlineData("ThreatHunting.Read.All", "", true, "Not granted: SecurityAnalyzedMessage.ReadWrite.All (Microsoft Graph) for removing emails, Ti.ReadWrite.All (WindowsDefenderATP) for blocking.")]
    [InlineData("", "Ti.ReadWrite.All", false, "Not granted: ThreatHunting.Read.All (Microsoft Graph) for searching.")]
    [InlineData(null, null, true, null)]
    public async Task Check_NamesThePermissionThatIsMissing(string? graph, string? defender, bool removesEmails, string? expected)
    {
        await using var factory = new ApiFactory(request =>
        {
            var form = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            return Json($$"""{"access_token":"{{Token(form.Contains("graph", StringComparison.Ordinal) ? graph : defender)}}","expires_in":3599}""");
        }, new() { ["Defender:Enabled"] = "true", ["Defender:AllowEmailRemoval"] = removesEmails ? "true" : "false" });

        var check = Assert.Single(await factory.Services.GetRequiredService<ConnectionChecker>().CheckAsync(CancellationToken.None, [ConnectionMonitor.Defender]));

        Assert.Equal(ConnectionMonitor.Defender, check.Name);
        Assert.Equal(expected is null, check.Problem is null);
        Assert.StartsWith(expected ?? string.Empty, check.Problem ?? string.Empty);
        var state = factory.Services.GetRequiredService<ConnectionMonitor>().Get(check.Name);
        Assert.NotNull(state.LastCheckUtc);
        Assert.Equal(check.Problem, state.CheckProblem);
    }

    [Theory]
    [InlineData(HttpStatusCode.OK, null)]
    [InlineData(HttpStatusCode.Forbidden, "Azure does not let NineLives into the workspace law. Assign the role Microsoft Sentinel Contributor.")]
    [InlineData(HttpStatusCode.NotFound, "Azure knows no workspace law with Sentinel in the resource group rg.")]
    public async Task Check_SaysWhatIsWrongWithTheWorkspace(HttpStatusCode status, string? expected)
    {
        var requests = new List<string>();
        await using var factory = new ApiFactory(request =>
        {
            requests.Add($"{request.Method} {request.RequestUri!.AbsolutePath}");
            return request.RequestUri.Host == "management.azure.com" ? new HttpResponseMessage(status) { Content = new StringContent("{}") } : Json("""{"access_token":"t","expires_in":3599}""");
        }, new() { ["Sentinel:Enabled"] = "true", ["Sentinel:SubscriptionId"] = "sub", ["Sentinel:ResourceGroupName"] = "rg", ["Sentinel:WorkspaceName"] = "law" });

        Assert.Equal(expected, Assert.Single(await factory.Services.GetRequiredService<ConnectionChecker>().CheckAsync(CancellationToken.None, [ConnectionMonitor.Sentinel])).Problem);
        Assert.Equal("GET /subscriptions/sub/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law/providers/Microsoft.SecurityInsights/incidents", requests[^1]);
    }

    [Fact]
    public async Task Check_AsksKasmForTheBrowsersAndTheSessions()
    {
        var images = """{"image_id":"1","friendly_name":"Firefox","enabled":true},{"image_id":"2","friendly_name":"Chrome","enabled":true}""";
        var sessions = """{"kasms":[]}""";
        await using var factory = new ApiFactory(
            request => request.RequestUri!.AbsolutePath.EndsWith("get_images", StringComparison.Ordinal) ? Json($$"""{"images":[{{images}}]}""") : Json(sessions),
            new() { ["Kasm:DryRunMode"] = "false", ["Kasm:ApiKey"] = "k", ["Kasm:ApiKeySecret"] = "s", ["Kasm:BaseUrl"] = "https://kasm.test" });
        var checker = factory.Services.GetRequiredService<ConnectionChecker>();
        async Task<string?> ProblemAsync() => Assert.Single(await checker.CheckAsync(CancellationToken.None, [ConnectionMonitor.Kasm])).Problem;

        Assert.StartsWith("Kasm has no enabled image for TorBrowser.", await ProblemAsync());
        images += """,{"image_id":"3","friendly_name":"Tor Browser","enabled":true}""";
        Assert.Null(await ProblemAsync());
        sessions = """{"error_message":"Unauthorized"}""";
        Assert.Contains("permission Sessions View", await ProblemAsync());
        images = string.Empty;
        Assert.StartsWith("Kasm has no enabled image for Firefox, Chromium, TorBrowser.", await ProblemAsync());
    }

    /// <summary>What is wrong is on the page of the administrator and in the metrics, and secrets are not.</summary>
    [Fact]
    public async Task SystemPage_ShowsProblemsAndSettingsWithoutSecrets()
    {
        await using var factory = new ApiFactory(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = new StringContent("{}") },
            new()
            {
                ["Sentinel:Enabled"] = "true",
                ["Storage:DeleteClosedCasesAfterDays"] = "365",
                ["Storage:Typo"] = "x",
                ["Defender:ProtectedDomains:0"] = "contoso.com",
                ["Security:AdminSessionTtlMinutes"] = "60",
                ["Security:ApiKeys:0:Name"] = "soar",
                ["Security:ApiKeys:0:Secret"] = "nl_soar_key_0123456789abcdef",
                ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.SoarAutomation,
                ["Security:ApiKeys:1:Name"] = "reader",
                ["Security:ApiKeys:1:Secret"] = "nl_reader_key_0123456789abcdef",
                ["Security:ApiKeys:1:Roles:0"] = NineLivesRoles.SocViewer,
                ["Security:ApiKeys:2:Name"] = "empty",
                ["Security:ApiKeys:2:Roles:0"] = NineLivesRoles.SoarAutomation,
                ["Security:ApiKeys:3:Name"] = "without role",
                ["Security:ApiKeys:3:Secret"] = "nl_other_key_0123456789abcdef",
                ["Sentinel:WebhookHmacSecret"] = "0123456789abcdef0123456789abcdef"
            });
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        using var checking = await admin.PostAsync("/api/v1/system/check", null);
        using var create = new HttpRequestMessage(HttpMethod.Post, "/api/v1/cases") { Content = JsonContent.Create(new CreateCaseRequest("a", "text", null, null) { RunCyberbro = false }, NineLivesJsonContext.Default.CreateCaseRequest) };
        create.Headers.Add("X-Api-Key", "nl_soar_key_0123456789abcdef");
        using var created = await factory.CreateClient().SendAsync(create);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var text = await admin.GetStringAsync("/api/v1/system");
        var system = (await admin.GetFromJsonAsync("/api/v1/system", NineLivesJsonContext.Default.SystemStatusResponse))!;

        Assert.StartsWith("Entra ID OAuth2 token", Assert.Single((await checking.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.IReadOnlyListConnectionCheck))!).Problem);
        Assert.Equal([("Microsoft Entra ID", true), ("Microsoft Sentinel", true), ("Microsoft Defender", false), ("Kasm", false), ("Cyberbro", false), ("Microsoft Teams", false)], system.Connections.Select(c => (c.Name, c.IsEnabled)));
        Assert.Equal("No token, HTTP 401.", system.Connections[0].Problem);
        Assert.Contains(system.Warnings, w => w.StartsWith("Storage__Typo is not a setting", StringComparison.Ordinal));
        var settings = system.Settings.ToDictionary(s => s.Name, s => s.Value);
        Assert.Equal(("contoso.com", "Deleted 365 days after the last change", "End after 12 hours, those of administrators after 1 hour"), (settings["Your domains"], settings["Closed cases"], settings["Sessions"]));
        Assert.DoesNotContain("top-secret", text);

        // Who only reads brings no cases in, and an empty secret is no key
        Assert.Equal([new CaseSource("soar", "Manual", 1, system.Sources[0].NewestUtc, false), new CaseSource("without role", null, 0, null, false), new CaseSource("Signed webhook", null, 0, null, false)], system.Sources);
        Assert.Contains($"ninelives_newest_case_timestamp_seconds{{source=\"soar\",kind=\"Manual\"}} {system.Sources[0].NewestUtc!.Value.ToUnixTimeSeconds()}\n", (await admin.GetStringAsync("/metrics")).ReplaceLineEndings("\n"));
        Assert.Equal((HttpStatusCode.Forbidden, HttpStatusCode.Forbidden), ((await analyst.GetAsync("/api/v1/system")).StatusCode, (await analyst.PostAsync("/api/v1/system/check", null)).StatusCode));
        Assert.Contains("ninelives_connection_failing{connection=\"Microsoft Entra ID\"} 1\n", (await admin.GetStringAsync("/metrics")).ReplaceLineEndings("\n"));
    }

    private static string Token(string? roles) => roles is null ? "opaque"
        : $"e30.{Convert.ToBase64String(Encoding.UTF8.GetBytes($$"""{"roles":[{{string.Join(',', roles.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(r => $"\"{r}\""))}}]}""")).TrimEnd('=').Replace('+', '-').Replace('/', '_')}.x";

    private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static HttpClient ClientFor(ConnectionMonitor monitor, Func<HttpResponseMessage> answer) =>
        new(new ConnectionMonitorHandler(monitor, ConnectionMonitor.Defender) { InnerHandler = new Upstream(_ => answer()) });

    private static async Task<HttpClient> SignInAsync(ApiFactory factory, string role)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Requested-With", "NineLives");
        using var response = await client.PostAsJsonAsync("/api/v1/auth/dev-login", new DevLoginRequest($"{role}@corp.local", null, [role]), NineLivesJsonContext.Default.DevLoginRequest);
        response.EnsureSuccessStatusCode();
        return client;
    }

    private sealed class Upstream(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Task.FromResult(answer(request));
    }

    /// <summary>With the handlers of the real clients, but without a network.</summary>
    private sealed class ApiFactory(Func<HttpRequestMessage, HttpResponseMessage> answer, Dictionary<string, string?> settings) : WebApplicationFactory<Program>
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
                ["Security:RequireHttpsCookies"] = "false",
                ["Security:SessionCookieName"] = "nl_session",
                ["Sentinel:TenantId"] = "tenant",
                ["Sentinel:ClientId"] = "client",
                ["Sentinel:ClientSecret"] = "top-secret"
            }).AddInMemoryCollection(settings));
            builder.ConfigureServices(services =>
            {
                foreach (var name in new[] { "kasm", "sentinel", "defender", "cyberbro" })
                {
                    services.AddHttpClient(name).ConfigurePrimaryHttpMessageHandler(() => new Upstream(answer));
                }
            });
        }
    }
}
