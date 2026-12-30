using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Persistence;
using NineLives.Security.Configuration;
using NineLives.Security.Saml;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Regression tests for every fault reproduced live in Test Round 6 against published v1.2.3.
/// </summary>
public sealed class Round6HardeningTests
{
    private const string ValidSessionKey = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=";

    // =========================================================================
    // Fault 1: PhishingInspector must not leak W3C traceparent / tracestate / baggage
    // =========================================================================

    [Fact]
    public async Task PhishingInspector_HardenedHandler_DoesNotLeakTraceparentHeaders()
    {
        var inspector = new PhishingInspector(new SsrfGuard());
        using var handler = inspector.CreateHardenedHandler(
            new PhishingInspector.TlsCaptureState(),
            _ => { },
            _ => true);

        Assert.Null(handler.ActivityHeadersPropagator);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var receivedHeaders = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var stream = client.GetStream();
            var buf = new byte[4096];
            var n = await stream.ReadAsync(buf);
            receivedHeaders.TrySetResult(Encoding.ASCII.GetString(buf, 0, n));
            var response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"u8.ToArray();
            await stream.WriteAsync(response);
        });

        using var activity = new Activity("inbound-triage-request").Start();
        activity.TraceStateString = "vendor=ninelives";
        activity.AddBaggage("tenant", "contoso");

        using var http = new HttpClient(handler, disposeHandler: false);
        using var reply = await http.GetAsync($"http://127.0.0.1:{port}/check");
        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);

        var rawRequest = await receivedHeaders.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.DoesNotContain("traceparent", rawRequest, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("tracestate", rawRequest, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("baggage", rawRequest, StringComparison.OrdinalIgnoreCase);
    }

    // =========================================================================
    // Fault 2: Calendar Invitation (.ics) links must be visited and never silently Benign
    // =========================================================================

    [Fact]
    public async Task CalendarInvitation_WithPhishingLink_InspectsLinkAndNeverSilentlyReturnsBenign()
    {
        var iocExtractor = new IocExtractor();
        var analyzer = new StaticArtifactAnalyzer(iocExtractor);

        const string ics =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n" +
            "SUMMARY:Urgent IT Password Reset\r\n" +
            "DESCRIPTION:Reset your password at https://evil-ics.example/reset\r\n" +
            "LOCATION:https://evil-ics.example/reset\r\n" +
            "END:VEVENT\r\nEND:VCALENDAR\r\n";

        var parsed = analyzer.Analyze("invite.ics", Encoding.UTF8.GetBytes(ics));
        Assert.Equal("Calendar Invitation", parsed.DetectedFileType);
        Assert.True(StaticArtifactAnalyzer.IsAboutItsLinks(parsed));
        Assert.True(StaticArtifactAnalyzer.HasLinksToVisit(parsed));

        var inspectedUrls = new List<string>();
        var fakeInspector = new StubPhishingInspector(url =>
        {
            inspectedUrls.Add(url);
            return new PhishingInspectionResult(
                url, url, [url], ["93.184.216.34"], null, null, null, null, false, 200,
                ["The page asks for a password and copies Microsoft's sign-in page."],
                80, ThreatVerdict.Malicious, DateTimeOffset.UtcNow);
        });

        var dbPath = Path.Combine(Path.GetTempPath(), $"ninelives-r6-ics-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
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
                    ["Security:ApiKeys:0:Name"] = "ics-tester",
                    ["Security:ApiKeys:0:Secret"] = "r6-ics-secret-0123456789abcdef01234567",
                    ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.SocAnalyst
                }));
                builder.ConfigureServices(services =>
                {
                    services.RemoveAll<IPhishingInspector>();
                    services.AddSingleton<IPhishingInspector>(fakeInspector);
                });
            });

            using var client = factory.CreateClient();
            client.DefaultRequestHeaders.Add("X-Api-Key", "r6-ics-secret-0123456789abcdef01234567");

            // 1. With link inspection enabled, the .ics link is visited and the case becomes Malicious.
            using var content1 = new ByteArrayContent(Encoding.UTF8.GetBytes(ics));
            content1.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
            using var resp1 = await client.PostAsync("/api/v1/artifacts/analyze?fileName=invite.ics&runPhishingInspection=true&runCyberbroHashLookup=false", content1);
            Assert.Equal(HttpStatusCode.OK, resp1.StatusCode);
            var analyzed = System.Text.Json.JsonSerializer.Deserialize(await resp1.Content.ReadAsStringAsync(), NineLives.Core.Serialization.NineLivesJsonContext.Default.StaticArtifactAnalysisResult)!;

            Assert.Contains("https://evil-ics.example/reset", inspectedUrls);
            Assert.Equal(ThreatVerdict.Malicious, analyzed.CaseVerdict);

            // 2. With link inspection disabled, an .ics carrying an unvisited link must be Unknown, never Benign.
            using var content2 = new ByteArrayContent(Encoding.UTF8.GetBytes(ics));
            content2.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
            using var resp2 = await client.PostAsync("/api/v1/artifacts/analyze?fileName=invite.ics&runPhishingInspection=false&runCyberbroHashLookup=false", content2);
            Assert.Equal(HttpStatusCode.OK, resp2.StatusCode);
            var skipped = System.Text.Json.JsonSerializer.Deserialize(await resp2.Content.ReadAsStringAsync(), NineLives.Core.Serialization.NineLivesJsonContext.Default.StaticArtifactAnalysisResult)!;

            Assert.Equal(ThreatVerdict.Unknown, skipped.CaseVerdict);
        }
        finally
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
            {
                if (File.Exists(dbPath + suffix)) File.Delete(dbPath + suffix);
            }
        }
    }

    // =========================================================================
    // Fault 3: Direct Cyberbro pass-through /analyze and /export/{id} must be audited
    // =========================================================================

    [Fact]
    public async Task CyberbroLiveProxy_DirectAnalyzeAndExport_WriteAuditEntries()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"ninelives-r6-cyberbro-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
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
                    ["Security:ApiKeys:0:Name"] = "insider-key",
                    ["Security:ApiKeys:0:Secret"] = "r6-insider-secret-0123456789abcdef012345",
                    ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.SocAnalyst,
                    ["Security:ApiKeys:0:Permissions:0"] = NineLivesPermissions.EnrichCyberbro,
                    ["Security:ApiKeys:1:Name"] = "auditor-key",
                    ["Security:ApiKeys:1:Secret"] = "r6-auditor-secret-0123456789abcdef012345",
                    ["Security:ApiKeys:1:Roles:0"] = NineLivesRoles.SocViewer
                }));
            });

            using var client = factory.CreateClient();
            using var analyzeReq = new HttpRequestMessage(HttpMethod.Post, "/analyze")
            {
                // Include >64 KiB padding BEFORE observables, URL secret query param + fragment, and an adjacent form key
                // (&engines=virustotal) to verify full-body scanning, URL secret redaction, and per-field form decoding.
                Content = new FormUrlEncodedContent([
                    new KeyValuePair<string, string>("padding", new string('A', 70_000)),
                    new KeyValuePair<string, string>("observables", "https://user:pass@secret-internal.example/doc?access_token=topsecret123#frag\n198.51.100.77"),
                    new KeyValuePair<string, string>("engines", "virustotal")
                ])
            };
            analyzeReq.Headers.Add("X-Api-Key", "r6-insider-secret-0123456789abcdef012345");
            using var analyzeResp = await client.SendAsync(analyzeReq);
            Assert.Equal(HttpStatusCode.OK, analyzeResp.StatusCode);

            using var exportReq = new HttpRequestMessage(HttpMethod.Get, "/export/analysis-999?format=csv");
            exportReq.Headers.Add("X-Api-Key", "r6-insider-secret-0123456789abcdef012345");
            using var exportResp = await client.SendAsync(exportReq);
            Assert.Equal(HttpStatusCode.OK, exportResp.StatusCode);

            using var apiResultsReq = new HttpRequestMessage(HttpMethod.Get, "/api/results/analysis-999");
            apiResultsReq.Headers.Add("X-Api-Key", "r6-insider-secret-0123456789abcdef012345");
            using var apiResultsResp = await client.SendAsync(apiResultsReq);
            Assert.Equal(HttpStatusCode.OK, apiResultsResp.StatusCode);

            var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
            var entries = await store.GetAuditEntriesAsync(50);

            var analyzeAudit = Assert.Single(entries, e => e.Action == "cyberbro.live_ui.analyze");
            Assert.Equal("insider-key@automation.ninelives.local", analyzeAudit.Actor);
            Assert.Contains("hxxps://secret-internal[.]example/doc", analyzeAudit.DetailsJson);
            Assert.DoesNotContain("topsecret123", analyzeAudit.DetailsJson);
            Assert.DoesNotContain("user:pass", analyzeAudit.DetailsJson);
            Assert.DoesNotContain("#frag", analyzeAudit.DetailsJson);
            Assert.DoesNotContain("engines=virustotal", analyzeAudit.DetailsJson);
            Assert.Contains("198[.]51[.]100[.]77", analyzeAudit.DetailsJson);

            var exports = entries.Where(e => e.Action == "cyberbro.live_ui.export").ToList();
            Assert.Equal(2, exports.Count);
            Assert.All(exports, e => Assert.Equal("analysis-999", e.ResourceId));
            Assert.Contains(exports, e => e.DetailsJson.Contains("/export/analysis-999", StringComparison.Ordinal) && e.DetailsJson.Contains("format=csv", StringComparison.Ordinal));
            Assert.Contains(exports, e => e.DetailsJson.Contains("/api/results/analysis-999", StringComparison.Ordinal));
        }
        finally
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
            {
                if (File.Exists(dbPath + suffix)) File.Delete(dbPath + suffix);
            }
        }
    }

    [Fact]
    public async Task CyberbroLiveProxy_ForeignFrameExportRejected_AndUpstreamFailureRecordsFailedOutcome()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"ninelives-r6-cb-fail-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
            {
                builder.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Storage:SqliteConnectionString"] = $"Data Source={dbPath};Cache=Shared",
                    ["Storage:AuditLogExportPath"] = string.Empty,
                    ["Security:SessionEncryptionKeyBase64"] = ValidSessionKey,
                    ["Security:RequireHttpsCookies"] = "false",
                    ["Security:EnableDevBootstrapAuth"] = "true",
                    ["Saml2:Enabled"] = "false",
                    ["Kasm:Enabled"] = "false",
                    ["Neko:DryRunMode"] = "true",
                    ["Cyberbro:Enabled"] = "true",
                    ["Cyberbro:BaseUrl"] = "http://127.0.0.1:1"
                }));
            });

            using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
            using var loginReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/dev-login")
            {
                Content = new StringContent("{\"email\":\"ana@contoso.example\",\"displayName\":\"Ana\",\"roles\":[\"SocAnalyst\"]}", Encoding.UTF8, "application/json")
            };
            loginReq.Headers.Add("X-Requested-With", "NineLives");
            using var loginResp = await client.SendAsync(loginReq);
            Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);

            // A sibling-origin hidden iframe request to /export/* must be rejected 403 without writing an export audit entry.
            using var foreignFrameReq = new HttpRequestMessage(HttpMethod.Get, "/export/analysis-999");
            foreignFrameReq.Headers.Add("Sec-Fetch-Site", "same-site");
            foreignFrameReq.Headers.Add("Sec-Fetch-Dest", "iframe");
            using var foreignFrameResp = await client.SendAsync(foreignFrameReq);
            Assert.Equal(HttpStatusCode.Forbidden, foreignFrameResp.StatusCode);

            var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
            Assert.DoesNotContain(await store.GetAuditEntriesAsync(50), e => e.Action == "cyberbro.live_ui.export");

            // When Cyberbro is enabled but unreachable, POST /analyze returns 502 and records outcome=Failed (not Success).
            using var failedAnalyzeReq = new HttpRequestMessage(HttpMethod.Post, "/analyze")
            {
                Content = new FormUrlEncodedContent([new KeyValuePair<string, string>("observables", "198.51.100.88")])
            };
            failedAnalyzeReq.Headers.Add("X-Requested-With", "NineLives");
            using var failedAnalyzeResp = await client.SendAsync(failedAnalyzeReq);
            Assert.Equal(HttpStatusCode.BadGateway, failedAnalyzeResp.StatusCode);

            var failedAudit = Assert.Single(await store.GetAuditEntriesAsync(50), e => e.Action == "cyberbro.live_ui.analyze");
            Assert.Equal("Failed", failedAudit.Outcome);
        }
        finally
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
            {
                if (File.Exists(dbPath + suffix)) File.Delete(dbPath + suffix);
            }
        }
    }

    // =========================================================================
    // Fault 4: Repeat link checks must not false-alarm on honest ccTLD, brand,
    // ProtectedDomains, or SSO redirects while still catching real cloaking
    // =========================================================================

    [Theory]
    [InlineData("https://promo.adobe.com/offer", "https://www.adobe.com/en-us/offer", "https://www.adobe.co.uk/en-gb/offer", true)]
    [InlineData("https://shop.northwind-widgets.com/go", "https://shop.northwind-widgets.com/us", "https://shop.northwind-widgets.co.uk/uk", true)]
    [InlineData("https://shop.northwind-widgets.com/go", "https://shop.northwind-widgets.com/us", "https://shop.northwind-widgets.de/de", true)]
    [InlineData("https://portal.contoso.com/start", "https://portal.contoso.com/home", "https://portal.contoso.eu/home", true)]
    [InlineData("https://app.northwind-widgets.com/dashboard", "https://app.northwind-widgets.com/welcome", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", true)]
    // Genuine cloaking MUST still be flagged (false => NOT expected)
    [InlineData("https://tracker.example/go", "https://landing-a.example/page", "https://landing-b.org/page", false)]
    [InlineData("https://shop.northwind-widgets.com/go", "https://shop.northwind-widgets.com/us", "https://shop.northwind-widgets.xyz/steal", false)]
    [InlineData("https://shop.northwind-widgets.com/go", "https://shop.northwind-widgets.com/us", "https://shop.northwind-widgets.co/steal", false)]
    [InlineData("https://portal.medicare.gov/go", "https://portal.medicare.gov/home", "https://portal.medicare.com/home", false)]
    [InlineData("https://portal.contoso.com/go", "https://portal.contoso.com/home", "https://portal.contoso.de/steal", false)]
    [InlineData("https://www.office365.com/go", "https://www.office365.com/home", "https://www.office365.co.uk/steal", false)]
    [InlineData("https://contoso.sharepoint.com/doc", "https://contoso.sharepoint.com/doc", "https://attacker.sharepoint.com/doc", false)]
    [InlineData("https://contoso.sharepoint.com/doc", "https://contoso.sharepoint.com/doc", "https://attacker.blob.core.windows.net/page", false)]
    [InlineData("https://phish.example/go", "https://phish.example/decoy", "https://dev-12345.okta.com/login", false)]
    [InlineData("https://evil.pages.dev/go", "https://evil.pages.dev/decoy", "https://login.microsoftonline.com/common/oauth2", false)]
    [InlineData("https://evil-redirector.example/go", "https://evil-landing.org/decoy", "https://login.microsoftonline.com/common/oauth2", false)]
    [InlineData("https://bit.ly/abc", "https://evil-landing.org/decoy", "https://login.microsoftonline.com/common/oauth2", false)]
    public void RepeatCheck_ExpectedDestinations_DistinguishesHonestRedirectsFromCloaking(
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

    // =========================================================================
    // Fault 5: CompleteLink (used by /api/v1/inspect/url & chamber launch) unwraps mail wrappers
    // =========================================================================

    [Theory]
    [InlineData("https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fnews.northwind-widgets.com%2Fgo&data=05", "https://news.northwind-widgets.com/go")]
    [InlineData("https://nam01.safelinks.protection.outlook.com/?url=%20https%3A%2F%2Fnews.northwind-widgets.com%2Fgo%0A", "https://news.northwind-widgets.com/go")]
    [InlineData("hxxps://nam01[.]safelinks[.]protection[.]outlook[.]com/?url=https%3A%2F%2Fnews.northwind-widgets.com%2Fgo", "https://news.northwind-widgets.com/go")]
    [InlineData("https://urldefense.com/v3/__https://news.northwind-widgets.com/go__;!!abc$ ", "https://news.northwind-widgets.com/go")]
    [InlineData("https://protect.mimecast.com/s/abc?domain=example.com", "https://protect.mimecast.com/s/abc?domain=example.com")]
    public void CompleteLink_UnwrapsSupportedMailSecurityLinkWrappers(string input, string expected)
    {
        var extractor = new IocExtractor();
        Assert.Equal(expected, extractor.CompleteLink(input));
    }

    // =========================================================================
    // Fault 6: StartupConfigurationValidator warns on scoped Defender keys without cases:read
    // =========================================================================

    [Fact]
    public void StartupConfigurationValidator_WarnsOnScopedDefenderKeysWithoutCasesRead_ButNotShippedSentinelKey()
    {
        var security = new NineLivesSecurityOptions
        {
            SessionEncryptionKeyBase64 = ValidSessionKey,
            RequireHttpsCookies = true,
            EnableDevBootstrapAuth = false,
            ApiKeys =
            [
                new ScopedApiKeyConfig
                {
                    Name = "defender-hunt-script",
                    Secret = "r6-hunt-secret-0123456789abcdef0123456",
                    Roles = [NineLivesRoles.SocAnalyst],
                    Permissions = [NineLivesPermissions.DefenderHunt]
                },
                new ScopedApiKeyConfig
                {
                    Name = "defender-block-script",
                    Secret = "r6-block-secret-0123456789abcdef012345",
                    Roles = [NineLivesRoles.PlatformAdmin],
                    Permissions = [NineLivesPermissions.DefenderBlock]
                },
                new ScopedApiKeyConfig
                {
                    Name = "defender-with-read",
                    Secret = "r6-both-secret-0123456789abcdef0123456",
                    Roles = [NineLivesRoles.SocAnalyst],
                    Permissions = [NineLivesPermissions.DefenderHunt, NineLivesPermissions.CasesRead]
                },
                new ScopedApiKeyConfig
                {
                    Name = "sentinel-soar-playbook",
                    Secret = "r6-sent-secret-0123456789abcdef0123456",
                    Roles = [NineLivesRoles.SoarAutomation],
                    Permissions = [NineLivesPermissions.SentinelIngest]
                }
            ]
        };

        var findings = StartupConfigurationValidator.Validate(
            security,
            new Saml2Options { Enabled = false },
            new KasmOptions { Enabled = false },
            new SentinelOptions { Enabled = false },
            new DefenderOptions { Enabled = false });

        Assert.Contains(findings.Warnings, w => w.Contains("defender-hunt-script", StringComparison.Ordinal) && w.Contains("cases:read", StringComparison.Ordinal));
        Assert.Contains(findings.Warnings, w => w.Contains("defender-block-script", StringComparison.Ordinal) && w.Contains("cases:read", StringComparison.Ordinal));
        Assert.DoesNotContain(findings.Warnings, w => w.Contains("defender-with-read", StringComparison.Ordinal));
        Assert.DoesNotContain(findings.Warnings, w => w.Contains("sentinel-soar-playbook", StringComparison.Ordinal));
    }

    // =========================================================================
    // Fault 7: /readyz storage health reflects live write failures and recovery immediately
    // =========================================================================

    [Fact]
    public async Task SqliteStore_StorageHealth_ReflectsLiveWriteFailureAndRecoveryImmediately()
    {
        await using var store = new SqliteAuditAndCaseStore(
            Options.Create(new StorageOptions { SqliteConnectionString = "Data Source=:memory:" }),
            new AuditHashChain(),
            NullLogger<SqliteAuditAndCaseStore>.Instance);
        await store.InitializeAsync();

        var initial = await store.GetStorageHealthAsync(TimeSpan.FromSeconds(30));
        Assert.Null(initial.Problem);

        // Live write failure must override the 30-second cached OK state immediately.
        store.NoteStorageProblem("The disk is full.");
        var degraded = await store.GetStorageHealthAsync(TimeSpan.FromSeconds(30));
        Assert.Equal("The disk is full.", degraded.Problem);

        // Once disk space is freed and a real write commits, the cached problem clears immediately.
        await store.AppendAuditAsync(new LedgerEntry(
            new AuditActor("admin@contoso.example", NineLivesRoles.PlatformAdmin, "SAML2", "198.51.100.1"),
            "case.update", "InvestigationCase", "CASE-RECOVERY", "Success", []));

        var recovered = await store.GetStorageHealthAsync(TimeSpan.FromSeconds(30));
        Assert.Null(recovered.Problem);
    }

    private sealed class StubPhishingInspector(Func<string, PhishingInspectionResult> inspect) : IPhishingInspector
    {
        public Task<PhishingInspectionResult> InspectAsync(string url, CancellationToken ct = default) => Task.FromResult(inspect(url));
    }
}
