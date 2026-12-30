using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Connections;
using NineLives.Security.Configuration;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Regression tests for Round 11 findings against v1.2.9:
/// - Fallout (a): Configurable additional public web ports (blocking infrastructure ports &amp; private IPs),
///   plain-language non-web-port analyst guidance, and CaseExplainer gap surfacing for both direct and redirected odd-port links.
/// - Fallout (b): Outbound proxy HTTP 407 authentication detection and ConnectionWatchService automatic recovery.
/// - Fallout (c): Complete CEF export X-NineLives-Last-Sequence-Id header and explicit # INCOMPLETE trailer when aborted mid-stream.
/// - Real-User 1A: Returning-from-leave ?days=1..90 lookback on GET /api/v1/cases/changes.
/// - Real-User 1B: First-closure history and sibling campaign report count in CaseReport for reopened missed-phishing reviews.
/// - Real-User 1C: Background jobs and secret-presence inventory (no values) in GET /api/v1/system.
/// - Adversary 2A: BiDi override detection (NL-MAIL-015), raw BiDi stripping from manual titles/comments/URLs, and subject truncation in email summary findings.
/// - Adversary 2C: Uniform auth-first rejection on GET /api/v1/chambers/{id}/authorize (no chamber existence or quarantine oracle for unauthenticated or SocViewer callers).
/// </summary>
public sealed class Round11HardeningTests
{
    private const string AdminKey = "round11-admin-key-98765432109876543210987654";
    private const string ViewerKey = "round11-viewer-key-9876543210987654321098765";

    private static readonly IPAddress PublicIp = IPAddress.Parse("93.184.216.34");
    private static readonly IPAddress PrivateIp = IPAddress.Parse("10.0.0.5");

    // =========================================================================
    // FALLOUT (a): Configurable public web ports + CaseExplainer redirect gap
    // =========================================================================

    [Fact]
    public async Task SsrfGuard_AllowsConfiguredAdditionalPublicPort_WhileStillBlockingInfrastructurePortsAndInternalIps()
    {
        var (allowed, warnings) = SsrfGuard.NormalizeAdditionalPorts([8444, 22, 2375, 6379, 0, 70000, 443]);
        Assert.Equal([8444], allowed);
        Assert.Contains(warnings, w => w.Contains("22", StringComparison.Ordinal));
        Assert.Contains(warnings, w => w.Contains("2375", StringComparison.Ordinal));
        Assert.Contains(warnings, w => w.Contains("6379", StringComparison.Ordinal));
        Assert.Contains(warnings, w => w.Contains("70000", StringComparison.Ordinal));

        var guard = new SsrfGuard(
            (host, _) => Task.FromResult(host == "internal.example" ? new[] { PrivateIp } : new[] { PublicIp }),
            allowedAdditionalPorts: [8444, 22]);

        var okPublic = await guard.ValidateUrlAsync("https://portal.example:8444/login");
        Assert.True(okPublic.IsAllowed);

        var blockedInternal = await guard.ValidateUrlAsync("https://internal.example:8444/login");
        Assert.False(blockedInternal.IsAllowed);
        Assert.Contains("blocked IP", blockedInternal.Reason, StringComparison.OrdinalIgnoreCase);

        var blockedSsh = await guard.ValidateUrlAsync("https://portal.example:22/");
        Assert.False(blockedSsh.IsAllowed);
        Assert.DoesNotContain("Security:AllowedOutboundWebPorts", blockedSsh.Reason, StringComparison.Ordinal);
        Assert.Contains("Threat Intelligence", blockedSsh.Reason, StringComparison.Ordinal);

        var blockedUnconfigured = await guard.ValidateUrlAsync("https://portal.example:9443/signin");
        Assert.False(blockedUnconfigured.IsAllowed);
        Assert.Contains("9443", blockedUnconfigured.Reason, StringComparison.Ordinal);
        Assert.Contains("Security:AllowedOutboundWebPorts", blockedUnconfigured.Reason, StringComparison.Ordinal);
        Assert.Contains("8444", blockedUnconfigured.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void StartupConfigurationValidator_WarnsOnForbiddenOrInvalidAdditionalOutboundWebPorts()
    {
        var security = new NineLivesSecurityOptions
        {
            SessionEncryptionKeyBase64 = Convert.ToBase64String(new byte[32]),
            AllowedOutboundWebPorts = [8444, 22, 6379]
        };

        var findings = StartupConfigurationValidator.Validate(
            security, new Saml2Options(), new KasmOptions(), new SentinelOptions(), new DefenderOptions());

        Assert.Contains(findings.Warnings, w => w.Contains("non-web service port 22", StringComparison.Ordinal));
        Assert.Contains(findings.Warnings, w => w.Contains("non-web service port 6379", StringComparison.Ordinal));
        Assert.DoesNotContain(findings.Warnings, w => w.Contains("8444", StringComparison.Ordinal));
    }

    [Fact]
    public void CaseExplainer_SurfacesBlockedOddPortLinks_IncludingRedirectFromStandardPort()
    {
        var now = DateTimeOffset.UtcNow;
        var redirectedOddPort = new PhishingInspectionResult(
            OriginalUrl: "https://tracker.example/go",
            FinalUrl: "https://tracker.example/go",
            RedirectChain: ["https://tracker.example/go"],
            ResolvedIpAddresses: ["93.184.216.34"],
            TlsSubject: null,
            TlsIssuer: null,
            TlsValidFromUtc: null,
            TlsValidToUtc: null,
            IsPunycode: false,
            HttpStatusCode: 302,
            Findings: ["Redirect hop 1 blocked by SSRF Guard: Port 8444 is not opened by SSRF policy."],
            RiskScore: 40,
            Verdict: ThreatVerdict.Suspicious,
            InspectedAtUtc: now,
            BlockedReason: "Port 8444 is not opened by SSRF policy (allowed web ports: 80, 443, 8080, 8443).");

        var c = MakeCase("CASE-20261230-ODDPORT1", "Reported email: Invoice", CaseStatus.Open, ThreatVerdict.Suspicious, 40, null, now, now, []) with
        {
            ExtractedIocs = [new ExtractedIoc(IocType.Url, "https://tracker.example/go", "hxxps://tracker[.]example/go")],
            PhishingInspections = [redirectedOddPort]
        };

        var explanation = CaseExplainer.Explain(c, now);
        Assert.Contains(explanation.NotChecked, g => g.Contains("not opened", StringComparison.OrdinalIgnoreCase) && g.Contains("8444", StringComparison.Ordinal));
    }

    // =========================================================================
    // FALLOUT (b): Proxy HTTP 407 authentication detection + auto-recovery watch
    // =========================================================================

    [Fact]
    public async Task OutboundProxyCheck_DetectsHttp407AuthRequired_AndClearsWhenProxyAcceptsRequests()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var requireAuth = true;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(cts.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                using (client)
                {
                    using var stream = client.GetStream();
                    var buf = new byte[1024];
                    _ = await stream.ReadAsync(buf, cts.Token);
                    var reply = requireAuth
                        ? "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Corp\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        : "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(reply), cts.Token);
                }
            }
        });

        try
        {
            var monitor = new ConnectionMonitor(TimeProvider.System);
            var proxyUri = new Uri($"http://127.0.0.1:{port}");

            var problem407 = await ConnectionChecker.CheckOutboundProxyAsync(proxyUri, basicAuthHeader: null, warning: null, monitor, cts.Token);
            Assert.NotNull(problem407);
            Assert.Contains("407", problem407, StringComparison.Ordinal);
            Assert.Contains("407", monitor.Get(ConnectionMonitor.OutboundProxy).Problem, StringComparison.Ordinal);

            // Once proxy no longer demands sign-in (answers 502 for RFC 2606 .invalid), check clears automatically.
            requireAuth = false;
            var cleared = await ConnectionChecker.CheckOutboundProxyAsync(proxyUri, basicAuthHeader: null, warning: null, monitor, cts.Token);
            Assert.Null(cleared);
            Assert.Null(monitor.Get(ConnectionMonitor.OutboundProxy).Problem);
            Assert.NotNull(monitor.Get(ConnectionMonitor.OutboundProxy).LastSuccessUtc);
        }
        finally
        {
            await cts.CancelAsync();
            listener.Stop();
            await serverTask;
        }

        // Immediate TCP close without an HTTP response must fail, not pass as healthy.
        using var eofListener = new TcpListener(IPAddress.Loopback, 0);
        eofListener.Start();
        var eofPort = ((IPEndPoint)eofListener.LocalEndpoint).Port;
        using var eofCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var eofServer = Task.Run(async () =>
        {
            using var client = await eofListener.AcceptTcpClientAsync(eofCts.Token);
            using var stream = client.GetStream();
            var discard = new byte[512];
            _ = await stream.ReadAsync(discard, eofCts.Token);
            client.Client.Shutdown(SocketShutdown.Send);
        });
        try
        {
            var eofMonitor = new ConnectionMonitor(TimeProvider.System);
            var eofProblem = await ConnectionChecker.CheckOutboundProxyAsync(new Uri($"http://127.0.0.1:{eofPort}"), null, null, eofMonitor, eofCts.Token);
            Assert.NotNull(eofProblem);
            Assert.Contains("without an HTTP response", eofProblem, StringComparison.Ordinal);
        }
        finally
        {
            eofListener.Stop();
            await eofServer;
        }
    }

    // =========================================================================
    // ADVERSARY 2A: BiDi override detection (NL-MAIL-015), stripping, subject cap
    // =========================================================================

    [Fact]
    public void EmailWithDirectionOverride_FlagsHighRiskRule_AndTruncatesOverlongSubjectInSummaryFinding()
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());
        var longSubject = "Statement_\u202efdp.html " + new string('A', 400);
        var eml =
            "From: \"Accounts Payable\" <billing@partner-acme.example>\r\n" +
            "To: alice@contoso.example\r\n" +
            $"Subject: =?utf-8?B?{Convert.ToBase64String(Encoding.UTF8.GetBytes(longSubject))}?=\r\n" +
            "Date: Wed, 30 Dec 2026 10:10:00 +0000\r\n" +
            "Message-ID: <bidi-r11@partner-acme.example>\r\n" +
            "MIME-Version: 1.0\r\n" +
            "Content-Type: text/plain; charset=utf-8\r\n\r\n" +
            "Please review https://example.com/\u202emoc.osotnoc/portal\r\n";

        var result = analyzer.Analyze("statement.eml", Encoding.UTF8.GetBytes(eml));

        Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-MAIL-017" && r.Severity == "High");
        Assert.NotEqual(ThreatVerdict.Benign, result.Verdict);
        Assert.True(result.RiskScore >= 25, $"Expected Suspicious+ risk score for BiDi override email, got {result.RiskScore}");
        Assert.Contains(result.Findings, f => f.Contains("chars)", StringComparison.Ordinal) && f.Length < 400);
        Assert.DoesNotContain(result.CarvedIocs, i => i.Value.Contains('\u202e'));

        // HTML numeric entity BiDi overrides — including semicolonless &#8238fdp.exe — must trigger NL-MAIL-017 -> T1036.002
        var htmlEntityEml =
            "From: \"Billing\" <billing@partner-acme.example>\r\n" +
            "To: alice@contoso.example\r\n" +
            "Subject: Statement\r\n" +
            "Date: Wed, 30 Dec 2026 10:15:00 +0000\r\n" +
            "MIME-Version: 1.0\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n\r\n" +
            "<html><body><p>Open Invoice_&#8238fdp.exe</p></body></html>\r\n";
        var htmlEntityResult = analyzer.Analyze("entity.eml", Encoding.UTF8.GetBytes(htmlEntityEml));
        Assert.Contains(htmlEntityResult.MatchedRules, r => r.RuleId == "NL-MAIL-017");
        Assert.Contains(AttackTechniqueMapper.Map([], [htmlEntityResult]), t => t.Id == "T1036.002");

        // Subject truncation must never split a UTF-16 surrogate pair at index 180
        var emojiSubject = new string('A', 179) + "\U0001F512" + "Z";
        var emojiEml =
            "From: \"Notice\" <notice@partner-acme.example>\r\n" +
            "To: alice@contoso.example\r\n" +
            $"Subject: =?utf-8?B?{Convert.ToBase64String(Encoding.UTF8.GetBytes(emojiSubject))}?=\r\n" +
            "Date: Wed, 30 Dec 2026 10:20:00 +0000\r\n" +
            "MIME-Version: 1.0\r\n" +
            "Content-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n";
        var emojiResult = analyzer.Analyze("emoji.eml", Encoding.UTF8.GetBytes(emojiEml));
        Assert.All(emojiResult.Findings, f => Assert.DoesNotContain(f, ch => char.IsSurrogate(ch)));
    }

    // =========================================================================
    // REAL-USER 1B: CaseReport surfaces FirstResolution + sibling campaign count
    // =========================================================================

    [Fact]
    public void CaseReport_ReopenedCase_IncludesFirstDecisionAndOtherCampaignReports()
    {
        var t0 = new DateTimeOffset(2026, 12, 29, 8, 15, 0, TimeSpan.Zero);
        var t1 = t0.AddMinutes(10);
        var t2 = t0.AddHours(2);
        var first = new CaseResolution(CaseClassification.FalsePositive, "Looked like routine IT mail", "ben@contoso.example", t1) { Verdict = ThreatVerdict.Unknown, RiskScore = 15 };
        var final = new CaseResolution(CaseClassification.TruePositive, "Reset password and revoked sessions", "lead@contoso.example", t2) { Verdict = ThreatVerdict.Malicious, RiskScore = 85 };

        var c = MakeCase("CASE-20261229-MISS0001", "Reported email: Password expiry notice", CaseStatus.Closed, ThreatVerdict.Malicious, 85, null, t0, t2, []) with
        {
            Resolution = final,
            FirstResolution = first,
            ReopenCount = 1
        };

        var originEntry = new AuditEntry(10, "aud_test", t2, "lead@contoso.example", "SocAnalyst", "SAML2", "127.0.0.1", "case.export.report", "InvestigationCase", c.CaseId, "Success", "{}", new string('0', 64), new string('a', 64));
        var html = Encoding.UTF8.GetString(CaseReport.Write(c, new CaseReportOrigin("lead@contoso.example", originEntry, "1.2.10", "https://soar.example", []), withNotes: true, otherCampaignReports: 4));

        Assert.Contains("First closed", html, StringComparison.Ordinal);
        Assert.Contains("ben@contoso.example", html, StringComparison.Ordinal);
        Assert.Contains("Looked like routine IT mail", html, StringComparison.Ordinal);
        Assert.Contains("Earlier decision before reopening", html, StringComparison.Ordinal);
        Assert.Contains("4 other reports of this same email", html, StringComparison.Ordinal);

        // External report (withNotes: false) must exclude First closed / Reopened decision history
        var externalHtml = Encoding.UTF8.GetString(CaseReport.Write(c, new CaseReportOrigin("lead@contoso.example", originEntry, "1.2.10", "https://soar.example", []), withNotes: false, otherCampaignReports: 4));
        Assert.DoesNotContain("First closed", externalHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("Reopened", externalHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("Looked like routine IT mail", externalHtml, StringComparison.Ordinal);
    }

    // =========================================================================
    // INTEGRATION: 1A (changes?days=30), 1C (/system jobs & secrets), 2A (manual BiDi title),
    //              2C (/chambers/{id}/authorize oracle), Fallout (c) (complete CEF header)
    // =========================================================================

    [Fact]
    public async Task EndToEnd_Round11_ChangesLookback_SystemTakeover_BidiStrip_AuthorizeNoOracle_CefHeader()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"ninelives-r11-{Guid.NewGuid():N}.db");
        await using var factory = CreateFactory(dbPath);
        try
        {
            using var admin = CreateKeyClient(factory, AdminKey);
            using var viewer = CreateKeyClient(factory, ViewerKey);
            using var anon = factory.CreateClient();

            // 1C: /api/v1/system includes Jobs, Secrets (never raw secret values), and Allowed outbound web ports
            using var sysResp = await admin.GetAsync("/api/v1/system");
            Assert.Equal(HttpStatusCode.OK, sysResp.StatusCode);
            var sysJson = await sysResp.Content.ReadAsStringAsync();
            Assert.DoesNotContain(AdminKey, sysJson, StringComparison.Ordinal);
            Assert.DoesNotContain(ViewerKey, sysJson, StringComparison.Ordinal);
            var sys = JsonSerializer.Deserialize(sysJson, NineLivesJsonContext.Default.SystemStatusResponse)!;
            Assert.NotNull(sys.Jobs);
            Assert.Contains(sys.Jobs!, j => j.Name.Contains("Connection recovery watch", StringComparison.Ordinal));
            Assert.NotNull(sys.Secrets);
            Assert.Contains(sys.Secrets!, s => s.Name.Contains("API keys", StringComparison.Ordinal));
            Assert.Contains(sys.Settings, s => s.Name == "Allowed outbound web ports" && s.Value.Contains("8444", StringComparison.Ordinal));

            // 2A: Manual POST /api/v1/cases strips BiDi override/isolate characters from title and URLs
            var createBody = JsonSerializer.Serialize(
                new CreateCaseRequest(
                    Title: "Invoice_\u202efdp.exe \u2067spoof\u2069",
                    RawInput: null,
                    TargetUrl: "https://example.com/\u202emoc.osotnoc/login",
                    Severity: null,
                    RunCyberbro: false,
                    RunPhishingInspection: false),
                NineLivesJsonContext.Default.CreateCaseRequest);
            using var bidiCreate = await admin.PostAsync("/api/v1/cases", new StringContent(createBody, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.Created, bidiCreate.StatusCode);
            var bidiCase = (await bidiCreate.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!;
            Assert.DoesNotContain('\u202e', bidiCase.Title);
            Assert.DoesNotContain('\u2067', bidiCase.Title);
            Assert.DoesNotContain(bidiCase.ExtractedIocs, i => i.Value.Contains('\u202e'));

            // 2C: /api/v1/chambers/{id}/authorize gives uniform 401/403 BEFORE checking existence or quarantine state
            var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
            var now = DateTimeOffset.UtcNow;
            var quarantinedId = "chm-r11quarantined";
            await store.SaveChamberAsync(new DetonationChamber(
                ChamberId: quarantinedId,
                CaseId: bidiCase.CaseId,
                ContainerId: "ctr-1",
                ContainerName: "ninelives-chamber-r11",
                BrowserProfile: NekoBrowserProfile.Firefox,
                TargetUrl: "https://example.com/",
                SampleSha256: null,
                AllocatedUdpStart: 52000,
                AllocatedUdpEnd: 52009,
                InternalEndpoint: "http://127.0.0.1:8080",
                AccessUrl: $"/chambers/{quarantinedId}",
                RoomPasswordHash: "hash",
                Status: ChamberStatus.Quarantined,
                CreatedBy: "admin@contoso.example",
                CreatedAtUtc: now.AddMinutes(-5),
                ExpiresAtUtc: now.AddMinutes(10),
                QuarantineReason: "Active incident hold"));

            // Unauthenticated gets 401 for BOTH nonexistent and quarantined chamber IDs (no oracle!)
            using var anonMissing = await anon.GetAsync("/api/v1/chambers/chm-doesnotexist/authorize");
            using var anonQuar = await anon.GetAsync($"/api/v1/chambers/{quarantinedId}/authorize");
            Assert.Equal(HttpStatusCode.Unauthorized, anonMissing.StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, anonQuar.StatusCode);

            // Read-only SocViewer gets uniform 403 Forbidden (not 404 or ChamberQuarantined!) for BOTH
            using var viewerMissing = await viewer.GetAsync("/api/v1/chambers/chm-doesnotexist/authorize");
            using var viewerQuar = await viewer.GetAsync($"/api/v1/chambers/{quarantinedId}/authorize");
            Assert.Equal(HttpStatusCode.Forbidden, viewerMissing.StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, viewerQuar.StatusCode);
            Assert.DoesNotContain("Quarantined", await viewerQuar.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);

            // Authorized PlatformAdmin DOES still get exact 404 vs 403 ChamberQuarantined
            using var adminMissing = await admin.GetAsync("/api/v1/chambers/chm-doesnotexist/authorize");
            using var adminQuar = await admin.GetAsync($"/api/v1/chambers/{quarantinedId}/authorize");
            Assert.Equal(HttpStatusCode.NotFound, adminMissing.StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, adminQuar.StatusCode);
            Assert.Contains("ChamberQuarantined", await adminQuar.Content.ReadAsStringAsync(), StringComparison.Ordinal);

            // 1A: Returning analyst after 3 weeks of leave uses ?days=30 on GET /api/v1/cases/changes
            var oldCaseId = "CASE-20261210-LEAVE001";
            var t22 = now.AddDays(-22);
            var t18 = now.AddDays(-18);
            await store.SaveCaseAsync(MakeCase(
                oldCaseId,
                "Reassigned while Maya was away",
                CaseStatus.Open,
                ThreatVerdict.Suspicious,
                30,
                "ben@contoso.example",
                t22,
                t18,
                [
                    new CaseActivity(t22, "maya@contoso.example", "Assigned to maya@contoso.example"),
                    new CaseActivity(t18, "ben@contoso.example", "Assigned to ben@contoso.example", "Taking over during Maya's leave")
                ]));

            using var maya = await SignInDevAsync(factory, "maya@contoso.example", [NineLivesRoles.SocAnalyst]);
            var changes14 = (await maya.GetFromJsonAsync("/api/v1/cases/changes", NineLivesJsonContext.Default.IReadOnlyListCaseChange))!;
            Assert.DoesNotContain(changes14, c => c.CaseId == oldCaseId);

            var changes30 = (await maya.GetFromJsonAsync("/api/v1/cases/changes?days=30", NineLivesJsonContext.Default.IReadOnlyListCaseChange))!;
            Assert.Contains(changes30, c => c.CaseId == oldCaseId);

            using var badDays = await maya.GetAsync("/api/v1/cases/changes?days=120");
            Assert.Equal(HttpStatusCode.BadRequest, badDays.StatusCode);

            // Fallout (c): complete CEF export includes X-NineLives-Last-Sequence-Id header matching final audit.export line
            using var cefResp = await admin.GetAsync("/api/v1/audit/export/cef?complete=true");
            Assert.Equal(HttpStatusCode.OK, cefResp.StatusCode);
            Assert.True(cefResp.Headers.TryGetValues("X-NineLives-Last-Sequence-Id", out var seqVals));
            var expectedLastSeq = seqVals.Single();
            var cefBody = await cefResp.Content.ReadAsStringAsync();
            Assert.Contains($"cn1={expectedLastSeq} cn1Label=SequenceId", cefBody, StringComparison.Ordinal);
            Assert.DoesNotContain("# INCOMPLETE:", cefBody, StringComparison.Ordinal);
        }
        finally
        {
            TryDelete(dbPath);
        }
    }

    private static InvestigationCase MakeCase(
        string caseId,
        string title,
        CaseStatus status,
        ThreatVerdict verdict,
        int riskScore,
        string? assignedTo,
        DateTimeOffset created,
        DateTimeOffset updated,
        IReadOnlyList<CaseActivity> activity) =>
        new(
            CaseId: caseId,
            Title: title,
            Source: "Manual",
            SentinelIncidentId: null,
            SentinelIncidentNumber: null,
            SentinelSubscriptionId: null,
            SentinelResourceGroup: null,
            SentinelWorkspaceName: null,
            Severity: verdict == ThreatVerdict.Malicious ? "High" : "Medium",
            Status: status,
            CreatedBy: "maya@contoso.example",
            CreatedAtUtc: created,
            UpdatedAtUtc: updated,
            RiskScore: riskScore,
            Verdict: verdict,
            RawInput: string.Empty,
            ExtractedIocs: [],
            PhishingInspections: [],
            ArtifactAnalyses: [],
            CyberbroReport: null,
            Chambers: [],
            AssignedTo: assignedTo,
            Activity: activity);

    private static WebApplicationFactory<Program> CreateFactory(string dbPath) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ASPNETCORE_ENVIRONMENT", "Development");
            builder.UseSetting("Storage:SqliteConnectionString", $"Data Source={dbPath};Cache=Shared");
            builder.UseSetting("Storage:AuditLogExportPath", Path.ChangeExtension(dbPath, ".jsonl"));
            builder.UseSetting("Security:RequireHttpsCookies", "false");
            builder.UseSetting("Security:EnableDevBootstrapAuth", "true");
            builder.UseSetting("Security:SessionEncryptionKeyBase64", Convert.ToBase64String(new byte[32]));
            builder.UseSetting("Security:AllowedOutboundWebPorts:0", "8444");
            builder.UseSetting("Security:ApiKeys:0:Name", "r11-admin");
            builder.UseSetting("Security:ApiKeys:0:Secret", AdminKey);
            builder.UseSetting("Security:ApiKeys:0:Roles:0", NineLivesRoles.PlatformAdmin);
            builder.UseSetting("Security:ApiKeys:1:Name", "r11-viewer");
            builder.UseSetting("Security:ApiKeys:1:Secret", ViewerKey);
            builder.UseSetting("Security:ApiKeys:1:Roles:0", NineLivesRoles.SocViewer);
            builder.UseSetting("Kasm:Enabled", "false");
            builder.UseSetting("Neko:DryRunMode", "true");
            builder.UseSetting("Cyberbro:Enabled", "false");
        });

    private static HttpClient CreateKeyClient(WebApplicationFactory<Program> factory, string apiKey)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", apiKey);
        return client;
    }

    private static async Task<HttpClient> SignInDevAsync(WebApplicationFactory<Program> factory, string email, string[] roles)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        var payload = JsonSerializer.Serialize(new DevLoginRequest(email, email, roles), NineLivesJsonContext.Default.DevLoginRequest);
        using var resp = await client.PostAsync("/api/v1/auth/dev-login", new StringContent(payload, Encoding.UTF8, "application/json"));
        resp.EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Add("X-Requested-With", "NineLives");
        return client;
    }

    private static void TryDelete(string dbPath)
    {
        foreach (var path in new[] { dbPath, $"{dbPath}-wal", $"{dbPath}-shm", Path.ChangeExtension(dbPath, ".jsonl") })
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }
    }
}
