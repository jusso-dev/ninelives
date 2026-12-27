using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Middleware;
using Xunit;

namespace NineLives.Tests;

public sealed class PreviewContentPolicyTests
{
    [Fact]
    public void Protect_AllowsExactlyTheScriptThatTheServerRendered()
    {
        var (html, policy) = PreviewContentPolicy.Protect(
            """<script src="/static/a.js"></script><SCRIPT>run()</SCRIPT><p title="&#34; onclick=&#34;steal()&#34;" onclick="go(&#39;x&#39;)">scripted</p>""");

        var nonce = policy.Split("'nonce-")[1].Split('\'')[0];
        Assert.Equal(2, html.Split($"nonce=\"{nonce}\"").Length - 1);
        // sha256 of go('x'), the only handler
        Assert.Equal(1, policy.Split("'sha256-").Length - 1);
        Assert.Contains("'sha256-" + Convert.ToBase64String(SHA256.HashData("go('x')"u8)) + "'", policy);
        Assert.DoesNotContain("'unsafe-inline'", policy.Split("script-src")[1].Split(';')[0]);
        Assert.NotEqual(policy, PreviewContentPolicy.Protect(html).Policy);
    }

    [Fact]
    public async Task PreviewPages_AreServedUnderTheStrictPolicy()
    {
        await using var factory = new PreviewFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost") });
        using var signIn = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login", new DevLoginRequest("ana@contoso.example", null, [NineLivesRoles.SocAnalyst]), NineLivesJsonContext.Default.DevLoginRequest);
        signIn.EnsureSuccessStatusCode();

        using var page = await client.GetAsync("/history");
        using var asset = await client.GetAsync("/static/a.js");

        var policy = Assert.Single(page.Headers.GetValues("Content-Security-Policy"));
        Assert.Contains("'nonce-", policy);
        Assert.Contains("<script nonce=\"", await page.Content.ReadAsStringAsync());
        Assert.Equal(PreviewContentPolicy.Default, Assert.Single(asset.Headers.GetValues("Content-Security-Policy")));
        Assert.Equal("let a = '<script >';", await asset.Content.ReadAsStringAsync());

        // The preview is a frame in the console. With the policy of the console, a page stays empty there.
        foreach (var path in new[] { "/cyberbro", "/results/1", "/graph/1", "/export/1", "/history", "/stats", "/about" })
        {
            using var framed = await client.GetAsync(path);
            Assert.Equal((path, HttpStatusCode.OK, "SAMEORIGIN"), (path, framed.StatusCode, Assert.Single(framed.Headers.GetValues("X-Frame-Options"))));
            Assert.Contains("'nonce-", Assert.Single(framed.Headers.GetValues("Content-Security-Policy")), StringComparison.Ordinal);
        }

        using var console = await client.GetAsync("/");
        Assert.Equal("DENY", Assert.Single(console.Headers.GetValues("X-Frame-Options")));
    }

    private sealed class PreviewFactory : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = "Data Source=:memory:",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Kasm:DryRunMode"] = "true",
                ["Security:EnableDevBootstrapAuth"] = "true"
            }));
            builder.ConfigureServices(services => services.AddHttpClient("cyberbro-proxy").ConfigurePrimaryHttpMessageHandler(() => new Upstream()));
        }
    }

    private sealed class Upstream : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = request.RequestUri!.AbsolutePath == "/static/a.js"
                    ? new StringContent("let a = '<script >';", Encoding.UTF8, "text/javascript")
                    : new StringContent("<html><script>run()</script></html>", Encoding.UTF8, "text/html")
            });
    }
}
