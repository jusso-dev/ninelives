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
        monitor.Failed(ConnectionMonitor.Defender, "before");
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
        monitor.Succeeded(ConnectionMonitor.Defender);
        Assert.Null(monitor.Get(ConnectionMonitor.Defender).Problem);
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

        var check = Assert.Single(await factory.Services.GetRequiredService<ConnectionChecker>().CheckAsync(CancellationToken.None));

        Assert.Equal(ConnectionMonitor.Defender, check.Name);
        Assert.Equal(expected is null, check.Problem is null);
        Assert.StartsWith(expected ?? string.Empty, check.Problem ?? string.Empty);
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

        Assert.Equal(expected, Assert.Single(await factory.Services.GetRequiredService<ConnectionChecker>().CheckAsync(CancellationToken.None)).Problem);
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
        async Task<string?> ProblemAsync() => Assert.Single(await checker.CheckAsync(CancellationToken.None)).Problem;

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
            new() { ["Sentinel:Enabled"] = "true", ["Storage:DeleteClosedCasesAfterDays"] = "365", ["Storage:Typo"] = "x", ["Defender:ProtectedDomains:0"] = "contoso.com", ["Security:AdminSessionTtlMinutes"] = "60" });
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        using var checking = await admin.PostAsync("/api/v1/system/check", null);
        var text = await admin.GetStringAsync("/api/v1/system");
        var system = (await admin.GetFromJsonAsync("/api/v1/system", NineLivesJsonContext.Default.SystemStatusResponse))!;

        Assert.StartsWith("Entra ID OAuth2 token", Assert.Single((await checking.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.IReadOnlyListConnectionCheck))!).Problem);
        Assert.Equal([("Microsoft Entra ID", true), ("Microsoft Sentinel", true), ("Microsoft Defender", false), ("Kasm", false), ("Cyberbro", false)], system.Connections.Select(c => (c.Name, c.IsEnabled)));
        Assert.Equal("No token, HTTP 401.", system.Connections[0].Problem);
        Assert.Contains(system.Warnings, w => w.StartsWith("Storage__Typo is not a setting", StringComparison.Ordinal));
        var settings = system.Settings.ToDictionary(s => s.Name, s => s.Value);
        Assert.Equal(("contoso.com", "Deleted 365 days after the last change", "End after 8 hours, those of administrators after 1 hour"), (settings["Your domains"], settings["Closed cases"], settings["Sessions"]));
        Assert.DoesNotContain("top-secret", text);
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
