using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using Xunit;

namespace NineLives.Tests;

public sealed class EndingAccessTests(Xunit.Abstractions.ITestOutputHelper output) : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"nl-access-{Guid.NewGuid():N}.db");
    private readonly string _key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    private readonly Clock _clock = new();

    private sealed class Clock : TimeProvider
    {
        public TimeSpan Offset { get; set; }
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow + Offset;
    }

    private WebApplicationFactory<Program> Open() => new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
    {
        builder.UseEnvironment("Testing");
        builder.ConfigureServices(services => services.AddSingleton<TimeProvider>(_clock));
        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Storage:SqliteConnectionString"] = $"Data Source={_path};Pooling=False",
            ["Storage:AuditLogExportPath"] = string.Empty,
            ["Security:SessionEncryptionKeyBase64"] = _key,
            ["Security:EnableDevBootstrapAuth"] = "true",
            ["Security:EmergencyAccount"] = "rescue@example.test",
            ["Kasm:DryRunMode"] = "true",
            ["Cyberbro:Enabled"] = "false"
        }));
    });

    private static async Task<string> LoginAsync(HttpClient client, string email)
    {
        using var response = await client.PostAsJsonAsync("/api/v1/auth/dev-login",
            new DevLoginRequest(email, null, [NineLivesRoles.PlatformAdmin]), NineLivesJsonContext.Default.DevLoginRequest);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString))!["token"];
    }

    private static HttpClient Browser(WebApplicationFactory<Program> app, string? token = null)
    {
        var client = app.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        client.DefaultRequestHeaders.Add("X-Requested-With", "NineLives");
        if (token is not null) client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    [Fact]
    public async Task OnlyExplicitActivityExtendsOneSessionAcrossRestart()
    {
        string active;
        string quiet;
        await using (var first = Open())
        {
            using var login = Browser(first);
            active = await LoginAsync(login, "lee@example.test");
            quiet = await LoginAsync(login, "lee@example.test");
            using var one = Browser(first, active);
            using var two = Browser(first, quiet);
            var policy = first.Services.GetRequiredService<IOptions<NineLivesSecurityOptions>>().Value;
            Assert.Equal((720, 15), (policy.SessionTtlMinutes, policy.SessionIdleMinutes));
            _clock.Offset = TimeSpan.FromMinutes(14);
            Assert.Equal(HttpStatusCode.OK, (await two.GetAsync("/api/v1/cases/queue")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await two.GetAsync("/api/v1/auth/status")).StatusCode);
            Assert.Equal(HttpStatusCode.NoContent, (await one.PostAsync("/api/v1/auth/activity", null)).StatusCode);
        }
        _clock.Offset = TimeSpan.FromMinutes(16);
        await using var second = Open();
        using var idle = Browser(second, quiet);
        using var continued = Browser(second, active);
        Assert.Equal(HttpStatusCode.Unauthorized, (await idle.PostAsync("/api/v1/auth/activity", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await idle.GetAsync("/api/v1/cases/queue")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await continued.GetAsync("/api/v1/cases/queue")).StatusCode);
        var sessions = second.Services.GetRequiredService<ISessionRevocationStore>();
        Assert.Single(await sessions.GetSessionsAsync());
        _clock.Offset = TimeSpan.FromMinutes(30);
        Assert.Empty(await sessions.GetSessionsAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, (await continued.GetAsync("/api/v1/cases/queue")).StatusCode);
    }

    [Fact]
    public async Task ActivityCannotExtendAbsoluteLimitAndWorkspaceTokenStopsAtIdleDeadline()
    {
        await using var original = Open();
        await using var app = original.WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, config) =>
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Security:AdminSessionTtlMinutes"] = "5",
                ["Security:SessionIdleMinutes"] = "2"
            })));
        using var login = Browser(app);
        using var browser = Browser(app, await LoginAsync(login, "admin@example.test"));
        using var launch = await browser.PostAsJsonAsync("/api/v1/chambers/launch",
            new LaunchChamberRequest(DetonationChamber.WithoutCase, null, null), NineLivesJsonContext.Default.LaunchChamberRequest);
        var chamber = (await launch.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber))!;
        using var issued = await browser.PostAsync($"/api/v1/chambers/{chamber.ChamberId}/token", null);
        var token = (await issued.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ChamberAccessTokenResponse))!;
        Assert.InRange((token.ExpiresAtUtc - DateTimeOffset.UtcNow).TotalSeconds, 0, 120);
        for (int minute = 1; minute < 5; minute++)
        {
            _clock.Offset = TimeSpan.FromMinutes(minute);
            using var activity = await browser.PostAsync("/api/v1/auth/activity", null);
            Assert.Equal(HttpStatusCode.NoContent, activity.StatusCode);
            var remaining = int.Parse(activity.Headers.GetValues("X-NineLives-Session-Seconds").Single(), System.Globalization.CultureInfo.InvariantCulture);
            var expected = 60 * Math.Min(2, 5 - minute);
            Assert.InRange(remaining, expected - 5, expected);
        }
        _clock.Offset = TimeSpan.FromMinutes(5);
        var store = app.Services.GetRequiredService<IAuditAndCaseStore>();
        Assert.Equal(ChamberStatus.Running, (await store.GetChamberAsync(chamber.ChamberId))!.Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.PostAsync("/api/v1/auth/activity", null)).StatusCode);
    }

    [Fact]
    public async Task UpgradeRemembersLegacyDefaultsAndRespectsOverrides()
    {
        await using (var first = Open()) _ = first.Services;
        using (var connection = new SqliteConnection($"Data Source={_path};Pooling=False"))
        {
            connection.Open();
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "DROP TABLE session_defaults";
            cmd.ExecuteNonQuery();
        }
        for (var i = 0; i < 2; i++)
        {
            await using var app = Open();
            var policy = app.Services.GetRequiredService<IOptions<NineLivesSecurityOptions>>().Value;
            Assert.Equal((480, 0), (policy.SessionTtlMinutes, policy.SessionIdleMinutes));
        }
        var custom = new NineLivesSecurityOptions { SessionTtlMinutes = 60, SessionIdleMinutes = 10 };
        custom.ApplySessionDefaults(true);
        Assert.Equal((60, 10), (custom.SessionTtlMinutes, custom.SessionIdleMinutes));
    }

    [Fact]
    public async Task CutoffSurvivesRestartAndEmergencyAccountCannotUseBootstrap()
    {
        string old;
        await using (var first = Open())
        {
            using var login = Browser(first);
            old = await LoginAsync(login, "lee@example.test");
            using var lead = Browser(first, await LoginAsync(login, "lead@example.test"));
            using var end = await lead.PostAsJsonAsync("/api/v1/sessions/end", new EndSessionsRequest("LEE@example.test"), NineLivesJsonContext.Default.EndSessionsRequest);
            end.EnsureSuccessStatusCode();
        }
        await using var second = Open();
        using var browser = Browser(second, old);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("/api/v1/cases/queue")).StatusCode);
        using var response = await browser.PostAsJsonAsync("/api/v1/auth/dev-login",
            new DevLoginRequest("RESCUE@example.test", null, null), NineLivesJsonContext.Default.DevLoginRequest);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    // Pause the actual endpoint on its first write. No dependence on socket buffering or machine speed.
    private sealed class PausedDownload : MemoryStream, IStartupFilter
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Resume { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Finished { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (context, run) =>
            {
                if (context.Request.Path != "/api/v1/audit/export/cef")
                {
                    await run();
                    return;
                }
                context.Response.Body = this;
                try { await run(); }
                finally { Finished.TrySetResult(); }
            });
            next(app);
        };

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await base.WriteAsync(buffer, cancellationToken);
            if (Started.TrySetResult()) await Resume.Task.WaitAsync(TimeSpan.FromSeconds(15), cancellationToken);
        }
    }

    [Fact]
    public async Task EndSessionsStopsOpenExportInsideFirstBatch()
    {
        using var stream = new PausedDownload();
        await using var original = Open();
        await using var app = original.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddSingleton<IStartupFilter>(stream)));
        using var login = Browser(app);
        using var leaver = Browser(app, await LoginAsync(login, "lee@example.test"));
        using var lead = Browser(app, await LoginAsync(login, "lead@example.test"));
        var store = app.Services.GetRequiredService<IAuditAndCaseStore>();
        for (int i = 0; i < 50; i++)
        {
            await store.AppendAuditAsync("fixture", "System", "Internal", "127.0.0.1", "case.note",
                "InvestigationCase", $"CASE-STREAM-{i}", "Success", "{}");
        }
        var download = leaver.GetAsync("/api/v1/audit/export/cef?complete=true");
        await stream.Started.Task.WaitAsync(TimeSpan.FromSeconds(15));
        var timer = Stopwatch.StartNew();
        try
        {
            using var end = await lead.PostAsJsonAsync("/api/v1/sessions/end", new EndSessionsRequest("lee@example.test"), NineLivesJsonContext.Default.EndSessionsRequest);
            end.EnsureSuccessStatusCode();
        }
        finally { stream.Resume.TrySetResult(); }

        await stream.Finished.Task.WaitAsync(TimeSpan.FromSeconds(15));
        output.WriteLine($"Cutoff to stream handler exit in ms = {timer.Elapsed.TotalMilliseconds:F2}");
        try { using var response = await download; }
        catch (Exception error) when (error is IOException or OperationCanceledException or HttpRequestException) { }
        var text = System.Text.Encoding.UTF8.GetString(stream.ToArray());
        Assert.Contains("# INCOMPLETE", text);
        Assert.DoesNotContain("CASE-STREAM-49", text);
    }

    public void Dispose()
    {
        foreach (var suffix in new[] { "", "-wal", "-shm" }) File.Delete(_path + suffix);
    }
}
