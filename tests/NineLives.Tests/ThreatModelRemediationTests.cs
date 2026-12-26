using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Neko;
using NineLives.Orchestrator.Persistence;
using NineLives.Orchestrator.Sentinel;
using NineLives.Security.Auth;
using NineLives.Security.Middleware;
using Xunit;

namespace NineLives.Tests;

public sealed class ThreatModelRemediationTests : IClassFixture<ThreatModelRemediationTests.HardenedApiFactory>
{
    private const string TestSoarApiKey = "nl_tm_remediation_soar_key_2026";
    private const string TestSentinelHmacSecret = "tm-remediation-sentinel-secret-2026";
    private const string TestSessionCookieName = "ninelives_tm_session";
    private const string TestChamberCookieName = "ninelives_tm_chamber";

    private readonly HardenedApiFactory _factory;

    public ThreatModelRemediationTests(HardenedApiFactory factory)
    {
        _factory = factory;
    }

    // =========================================================================
    // TM-01: Edge Forward-Auth on Ephemeral Neko Chambers
    // =========================================================================

    [Fact]
    public async Task TM01_ChamberAuthorize_EnforcesTokenAndRoleAndSetsScopedCookie()
    {
        using var operatorClient = CreateIsolatedClient();
        var opToken = await DevLoginBearerAsync(operatorClient, "operator@corp.local", [NineLivesRoles.DetonationOperator]);
        operatorClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", opToken);

        // Launch two chambers so we can also test cross-chamber token rejection
        var chamberA = await LaunchChamberAsync(operatorClient, DetonationChamber.WithoutCase);
        var chamberB = await LaunchChamberAsync(operatorClient, DetonationChamber.WithoutCase);

        // Mint chamber access token for chamber A
        using var mintResp = await operatorClient.PostAsync($"/api/v1/chambers/{chamberA.ChamberId}/token", content: null);
        Assert.Equal(HttpStatusCode.OK, mintResp.StatusCode);
        var minted = await mintResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ChamberAccessTokenResponse);
        Assert.NotNull(minted);

        // 1. Unauthenticated request MUST be rejected with 401
        using var anonClient = CreateIsolatedClient();
        using (var unauthResp = await anonClient.GetAsync($"/api/v1/chambers/{chamberA.ChamberId}/authorize"))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);
        }

        // 2. Authenticated SocViewer (lacking DetonationOperator/PlatformAdmin) MUST be rejected with 403
        using var viewerClient = CreateIsolatedClient();
        var viewerToken = await DevLoginBearerAsync(viewerClient, "viewer@corp.local", [NineLivesRoles.SocViewer]);
        viewerClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", viewerToken);
        using (var viewerResp = await viewerClient.GetAsync($"/api/v1/chambers/{chamberA.ChamberId}/authorize"))
        {
            Assert.Equal(HttpStatusCode.Forbidden, viewerResp.StatusCode);
        }

        // 3. Valid ?token= MUST return 200 and set scoped HttpOnly chamber cookie
        string? chamberCookieHeader;
        using (var tokenQueryResp = await anonClient.GetAsync(
            $"/api/v1/chambers/{chamberA.ChamberId}/authorize?token={Uri.EscapeDataString(minted!.EphemeralToken)}"))
        {
            Assert.Equal(HttpStatusCode.OK, tokenQueryResp.StatusCode);
            Assert.True(tokenQueryResp.Headers.TryGetValues("Set-Cookie", out var setCookies));
            chamberCookieHeader = Assert.Single(setCookies!, c => c.StartsWith($"{TestChamberCookieName}=", StringComparison.Ordinal));
            Assert.Contains($"path=/chambers/{chamberA.ChamberId}", chamberCookieHeader, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("httponly", chamberCookieHeader, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("samesite=lax", chamberCookieHeader, StringComparison.OrdinalIgnoreCase);
        }

        // 4. Subsequent request presenting the issued chamber cookie MUST return 200
        var cookiePair = chamberCookieHeader!.Split(';', 2)[0];
        using (var cookieReq = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/chambers/{chamberA.ChamberId}/authorize"))
        {
            cookieReq.Headers.Add("Cookie", cookiePair);
            using var cookieResp = await anonClient.SendAsync(cookieReq);
            Assert.Equal(HttpStatusCode.OK, cookieResp.StatusCode);
        }

        // 5. Token minted for chamber A presented to chamber B MUST be rejected with 401
        using (var wrongChamberResp = await anonClient.GetAsync(
            $"/api/v1/chambers/{chamberB.ChamberId}/authorize?token={Uri.EscapeDataString(minted.EphemeralToken)}"))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, wrongChamberResp.StatusCode);
        }

        // 6. Authenticated DetonationOperator session MUST be accepted with 200
        using (var opAuthResp = await operatorClient.GetAsync($"/api/v1/chambers/{chamberA.ChamberId}/authorize"))
        {
            Assert.Equal(HttpStatusCode.OK, opAuthResp.StatusCode);
        }

        // 7. Unknown chamber returns 404; burned chamber returns 403
        using (var notFoundResp = await operatorClient.GetAsync("/api/v1/chambers/chm-doesnotexist/authorize"))
        {
            Assert.Equal(HttpStatusCode.NotFound, notFoundResp.StatusCode);
        }

        using (var burnResp = await operatorClient.PostAsJsonAsync(
            $"/api/v1/chambers/{chamberA.ChamberId}/burn",
            new BurnChamberRequest("TM-01 burn verification"),
            NineLivesJsonContext.Default.BurnChamberRequest))
        {
            Assert.Equal(HttpStatusCode.OK, burnResp.StatusCode);
        }

        using (var burnedAuthResp = await operatorClient.GetAsync($"/api/v1/chambers/{chamberA.ChamberId}/authorize"))
        {
            Assert.Equal(HttpStatusCode.Forbidden, burnedAuthResp.StatusCode);
        }

        // 8. Verify denied authorization attempts were logged to the tamper-evident audit ledger
        using var auditResp = await operatorClient.GetAsync("/api/v1/audit?limit=100");
        Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);
        var audit = await auditResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.AuditQueryResponse);
        Assert.NotNull(audit);
        Assert.True(audit!.ChainHealth.IsValid, audit.ChainHealth.FailureReason);
        Assert.Contains(audit.Entries, e => e.Action == "chamber.authorize.denied" && e.ResourceId == chamberA.ChamberId);
    }

    // =========================================================================
    // TM-03: Neko DNS Sinkhole & Env-Injection Defense
    // =========================================================================

    [Fact]
    public void TM03_BuildHardenedContainerSpec_SetsDnsSinkholeAndRejectsEnvInjection()
    {
        using var store = CreateMemoryStore();
        using var orchestratorWithProxy = new NekoChamberOrchestrator(
            new StubHttpClientFactory(),
            Options.Create(new NekoOptions
            {
                EgressProxyUrl = "http://egress-proxy:3128",
                NetworkName = "ninelives_detonation_net",
                DryRunMode = true
            }),
            store,
            new SsrfGuard(),
            NullLogger<NekoChamberOrchestrator>.Instance);

        var spec = orchestratorWithProxy.BuildHardenedContainerSpec(
            chamberId: "chm-tm03dns01",
            caseId: "CASE-TM03",
            profile: NekoBrowserProfile.Firefox,
            targetUrl: "https://1.1.1.1/safe",
            udpPortStart: 52000,
            udpPortEnd: 52009,
            adminPassword: "admin-pw",
            userPassword: "user-pw",
            createdBy: "operator@corp.local",
            expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(15));

        Assert.NotNull(spec.HostConfig.Dns);
        Assert.Equal(["127.0.0.1"], spec.HostConfig.Dns);

        // Reject CR, LF, and NUL injection in targetUrl
        Assert.Throws<ArgumentException>(() =>
            orchestratorWithProxy.BuildHardenedContainerSpec(
                chamberId: "chm-tm03inj01",
                caseId: "CASE-TM03",
                profile: NekoBrowserProfile.Firefox,
                targetUrl: "https://1.1.1.1/phish\nHTTP_PROXY=",
                udpPortStart: 52000,
                udpPortEnd: 52009,
                adminPassword: "admin-pw",
                userPassword: "user-pw",
                createdBy: "operator@corp.local",
                expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(15)));

        Assert.Throws<ArgumentException>(() =>
            orchestratorWithProxy.BuildHardenedContainerSpec(
                chamberId: "chm-tm03inj02",
                caseId: "CASE-TM03",
                profile: NekoBrowserProfile.Firefox,
                targetUrl: "https://1.1.1.1/phish\rLD_PRELOAD=/tmp/evil.so",
                udpPortStart: 52000,
                udpPortEnd: 52009,
                adminPassword: "admin-pw",
                userPassword: "user-pw",
                createdBy: "operator@corp.local",
                expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(15)));

        Assert.Throws<ArgumentException>(() =>
            orchestratorWithProxy.BuildHardenedContainerSpec(
                chamberId: "chm-tm03inj03",
                caseId: "CASE-TM03",
                profile: NekoBrowserProfile.Firefox,
                targetUrl: "https://1.1.1.1/phish\0injected",
                udpPortStart: 52000,
                udpPortEnd: 52009,
                adminPassword: "admin-pw",
                userPassword: "user-pw",
                createdBy: "operator@corp.local",
                expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(15)));
    }

    // =========================================================================
    // TM-04: CSRF Origin Validation for Cookie-Authenticated Requests
    // =========================================================================

    [Fact]
    public async Task TM04_CsrfOriginValidation_BlocksCrossOriginCookiePostAndAllowsValidProofOrApiKey()
    {
        using var client = CreateIsolatedClient();

        // Obtain session cookie via dev-login (exempt from CSRF)
        var loginResp = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login",
            new DevLoginRequest("analyst@corp.local", "Analyst", [NineLivesRoles.SocAnalyst]),
            NineLivesJsonContext.Default.DevLoginRequest);
        Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);
        Assert.True(loginResp.Headers.TryGetValues("Set-Cookie", out var setCookies));
        var sessionCookie = Assert.Single(setCookies!, c => c.StartsWith($"{TestSessionCookieName}=", StringComparison.Ordinal))
            .Split(';', 2)[0];

        var createReq = new CreateCaseRequest(
            Title: "CSRF Validation Test Case",
            RawInput: "198.51.100.12",
            TargetUrl: null,
            Severity: "Medium",
            RunCyberbro: false,
            RunPhishingInspection: false,
            LaunchDetonationChamber: false);

        // 1. Cross-origin cookie POST MUST be rejected with 403 CsrfValidationFailed
        using (var crossOriginReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/cases"))
        {
            crossOriginReq.Headers.Add("Cookie", sessionCookie);
            crossOriginReq.Headers.Add("Origin", "https://attacker.evil.example");
            crossOriginReq.Content = JsonContent.Create(createReq, NineLivesJsonContext.Default.CreateCaseRequest);

            using var resp = await client.SendAsync(crossOriginReq);
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
            var err = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse);
            Assert.NotNull(err);
            Assert.Equal("CsrfValidationFailed", err!.Error);
        }

        // 2. Cookie POST with matching same-origin Origin header MUST succeed with 201
        using (var sameOriginReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/cases"))
        {
            sameOriginReq.Headers.Add("Cookie", sessionCookie);
            sameOriginReq.Headers.Add("Origin", "http://localhost");
            sameOriginReq.Content = JsonContent.Create(createReq, NineLivesJsonContext.Default.CreateCaseRequest);

            using var resp = await client.SendAsync(sameOriginReq);
            Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        }

        // 3. Cookie POST with X-Requested-With: NineLives MUST succeed with 201
        using (var customHeaderReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/cases"))
        {
            customHeaderReq.Headers.Add("Cookie", sessionCookie);
            customHeaderReq.Headers.Add("X-Requested-With", "NineLives");
            customHeaderReq.Content = JsonContent.Create(createReq, NineLivesJsonContext.Default.CreateCaseRequest);

            using var resp = await client.SendAsync(customHeaderReq);
            Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        }

        // 4. X-Api-Key POST without Origin or X-Requested-With MUST succeed with 201
        using (var apiKeyReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/cases"))
        {
            apiKeyReq.Headers.Add(NineLivesAuthKeys.ApiKeyHeaderName, TestSoarApiKey);
            apiKeyReq.Content = JsonContent.Create(createReq, NineLivesJsonContext.Default.CreateCaseRequest);

            using var resp = await client.SendAsync(apiKeyReq);
            Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        }

        // 5. Another site cannot send the browser to the API either: exports are recorded in the name of the analyst
        // A link that someone clicks may lead to a chamber or to Cyberbro. A picture or a frame on another page may not.
        const string chamber = "/api/v1/chambers/chm-1/authorize";
        foreach (var (site, path, purpose, allowed) in new[]
        {
            ("cross-site", "/api/v1/cases", "document", false), ("same-site", "/api/v1/cases", "document", false), ("same-origin", "/api/v1/cases", "empty", true),
            ("none", "/api/v1/cases", "document", true), ("cross-site", "/cases/CASE-1", "document", true),
            ("cross-site", chamber, "document", true), ("cross-site", chamber, "image", false), ("same-origin", chamber, "empty", true),
            ("cross-site", "/cyberbro", "document", true), ("cross-site", "/cyberbro", "iframe", false), ("same-site", "/cyberbro/results/1", "image", false)
        })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, path);
            request.Headers.Add("Cookie", sessionCookie);
            request.Headers.Add("Sec-Fetch-Site", site);
            request.Headers.Add("Sec-Fetch-Dest", purpose);
            request.Headers.Add("Sec-Fetch-Mode", purpose is "document" or "iframe" ? "navigate" : "no-cors");

            using var resp = await client.SendAsync(request);
            var isRefused = resp.StatusCode == HttpStatusCode.Forbidden && (await resp.Content.ReadAsStringAsync()).Contains("CsrfValidationFailed", StringComparison.Ordinal);
            Assert.True(allowed == !isRefused, $"{site} {path} {purpose}: {resp.StatusCode}");
        }
    }

    // =========================================================================
    // TM-05: Sentinel Webhook Single-Use Replay Protection
    // =========================================================================

    [Fact]
    public void TM05_SentinelHmacValidator_AcceptsFirstDeliveryAndRejectsReplayWithinWindow()
    {
        var validator = new SentinelHmacValidator(
            Options.Create(new SentinelOptions { WebhookHmacSecret = TestSentinelHmacSecret }),
            NullLogger<SentinelHmacValidator>.Instance);

        var body = Encoding.UTF8.GetBytes("{\"incidentId\":\"inc-replay-01\",\"title\":\"Credential Stuffing\"}");
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        var signature = validator.ComputeSignature(body, ts);

        // First valid delivery accepted
        Assert.True(validator.ValidateSignature(body, signature, ts));

        // Exact replay within 5-minute window MUST be rejected
        Assert.False(validator.ValidateSignature(body, signature, ts));

        // Uppercase hex variant of same signature MUST also be rejected as replay
        var upperSignature = "sha256=" + signature["sha256=".Length..].ToUpperInvariant();
        Assert.False(validator.ValidateSignature(body, upperSignature, ts));

        // Distinct timestamp with freshly computed signature succeeds
        var nextTs = (DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 1).ToString(CultureInfo.InvariantCulture);
        var nextSig = validator.ComputeSignature(body, nextTs);
        Assert.True(validator.ValidateSignature(body, nextSig, nextTs));
    }

    // =========================================================================
    // TM-06: Sentinel Markdown Injection Sanitization & /metrics Auth Gate
    // =========================================================================

    [Fact]
    public void TM06_BuildIncidentCommentMarkdown_SanitizesMarkdownInjectionPayloads()
    {
        var now = DateTimeOffset.UtcNow;
        var maliciousCase = new InvestigationCase(
            CaseId: "CASE-TM06-MD",
            Title: "Markdown Injection Test",
            Source: "MicrosoftSentinel",
            SentinelIncidentId: "inc-md-01",
            SentinelIncidentNumber: 12,
            SentinelSubscriptionId: "sub-1",
            SentinelResourceGroup: "rg-1",
            SentinelWorkspaceName: "ws-1",
            Severity: "High|FakeCol\r\n[click](https://evil.example)`code`",
            Status: CaseStatus.Open,
            CreatedBy: "analyst@corp.local",
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            RiskScore: 88,
            Verdict: ThreatVerdict.Malicious,
            RawInput: "test",
            ExtractedIocs: [],
            PhishingInspections:
            [
                new PhishingInspectionResult(
                    OriginalUrl: "https://evil.example/[phish]|bar\n`inject`",
                    FinalUrl: "https://evil.example/login",
                    RedirectChain: [],
                    ResolvedIpAddresses: ["198.51.100.10"],
                    TlsSubject: null,
                    TlsIssuer: null,
                    TlsValidFromUtc: null,
                    TlsValidToUtc: null,
                    IsPunycode: false,
                    HttpStatusCode: 200,
                    Findings: ["Credential form [Reset Password](https://attacker.tld)\r\n| injected | `cmd`"],
                    RiskScore: 85,
                    Verdict: ThreatVerdict.Malicious,
                    InspectedAtUtc: now,
                    BlockedReason: null)
            ],
            ArtifactAnalyses:
            [
                new StaticArtifactAnalysisResult(
                    FileName: "invoice_[Click Here](https://evil.tld)\r\n|injected|`bad`.pdf",
                    SizeBytes: 1024,
                    Sha256: new string('a', 64),
                    Sha1: new string('b', 40),
                    Md5: new string('c', 32),
                    DetectedFileType: "PDF|Fake",
                    ShannonEntropy: 5.5,
                    IsHighEntropy: false,
                    MatchedRules: [],
                    CarvedIocs: [],
                    Findings: [],
                    RiskScore: 60,
                    Verdict: ThreatVerdict.Suspicious,
                    AnalyzedAtUtc: now,
                    Email: new EmailSummary("\u202E` [Pay](https://evil.tld) <pay@evil.tld>", null, "`\n# Closed as benign", "spf=fail"))
            ],
            CyberbroReport: null,
            Chambers: []);

        var markdown = SentinelSoarClient.BuildIncidentCommentMarkdown(maliciousCase, "https://ninelives.local");
        Assert.Contains("  - From `Pay(hxxps://evil.tld) <pay@evil.tld>`, replies go to the sender. Subject: `# Closed as benign`. Sender checks: `spf=fail`", markdown);
        var report = maliciousCase.ArtifactAnalyses[0] with { Email = new EmailSummary("bo <bo@contoso.example>", null, "Fw", string.Empty) { IsReport = true } };
        string CommentOn(StaticArtifactAnalysisResult artifact) => SentinelSoarClient.BuildIncidentCommentMarkdown(maliciousCase with { ArtifactAnalyses = [artifact] }, null).ReplaceLineEndings("\n");
        Assert.Contains("  - Reported by `bo <bo@contoso.example>` (the sender is not confirmed), replies go to the sender. Subject: `Fw`. Sender checks: none recorded\n", CommentOn(report));
        Assert.Contains("  - Reported by `bo <bo@contoso.example>`\n", CommentOn(report with { Email = report.Email! with { IsFromColleague = true } }));

        // The address of a sender is at the end, behind a name of any length
        var disguised = new EmailSummary($"\"HR <hr@contoso.example>{new string(' ', 260)}\" <pay@evil.tld>", null, new string('a', 300), "dmarc=pass") { HasUnprovenChecks = true };
        Assert.Contains(
            $"  - From `\"HR <hr@contoso.example> \" <pay@evil.tld>`, replies go to the sender. Subject: `{new string('a', 120)}…{new string('a', 120)}`. Sender checks: `dmarc=pass` (whoever attached the email can have written them)\n",
            CommentOn(report with { Email = disguised }));
        Assert.Contains("**www(.)evil.tldhxxps://evil.tld**", CommentOn(report with { FileName = "w[ww.evil.tldht|tps://evil.tld" }));
        Assert.Contains("`hxxps://evil[.]tld/gnp.exe`", SentinelSoarClient.BuildIncidentCommentMarkdown(maliciousCase with { ExtractedIocs = [new(IocType.Url, "", "hxxps://evil[.]tld/\u202Egnp.exe")] }, null));

        // Malicious Markdown link & newline injections must be neutralized
        Assert.DoesNotContain("[Click Here](https://evil.tld)", markdown);
        Assert.DoesNotContain("[Reset Password](https://attacker.tld)", markdown);
        Assert.DoesNotContain("[click](https://evil.example)", markdown);
        Assert.DoesNotContain("High|FakeCol", markdown);
        Assert.DoesNotContain("invoice_[Click Here]", markdown);
        Assert.Contains("invoice_Click Here(hxxps://evil.tld)injectedbad.pdf", markdown);

        // Sentinel makes any bare address clickable, so only our own links may stay live
        var links = markdown.Split(' ', '(', '\n').Where(word => word.StartsWith("http", StringComparison.OrdinalIgnoreCase) && word.Contains("://", StringComparison.Ordinal));
        Assert.All(links, link => Assert.True(link.StartsWith("https://ninelives.local/", StringComparison.Ordinal) || link.StartsWith("https://attack.mitre.org/", StringComparison.Ordinal), link));
    }

    [Fact]
    public async Task TM06_MetricsEndpoint_RequiresAuthWhenConfigured()
    {
        using var anonClient = CreateIsolatedClient();
        using (var unauthResp = await anonClient.GetAsync("/metrics"))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);
        }

        using var authClient = CreateIsolatedClient();
        authClient.DefaultRequestHeaders.Add(NineLivesAuthKeys.ApiKeyHeaderName, TestSoarApiKey);
        using (var authResp = await authClient.GetAsync("/metrics"))
        {
            Assert.Equal(HttpStatusCode.OK, authResp.StatusCode);
            var text = await authResp.Content.ReadAsStringAsync();
            Assert.Contains("ninelives_active_chambers", text);
        }
    }

    // =========================================================================
    // TM-07: Trusted Reverse-Proxy Client IP Resolution
    // =========================================================================

    [Fact]
    public async Task TM07_TrustedProxyCidrs_IgnoresSpoofedHeadersFromUntrustedPeerAndHonorsTrustedProxy()
    {
        var opts = Options.Create(new NineLivesSecurityOptions
        {
            TrustedProxyCidrs = ["127.0.0.1/32", "::1/128", "10.219.1.0/28"]
        });

        using var tokenService = new SessionTokenService(opts, NullLogger<SessionTokenService>.Instance);
        string? observedIp = null;
        var middleware = new NineLivesAuthMiddleware(
            next: ctx =>
            {
                observedIp = ctx.GetClientIp();
                return Task.CompletedTask;
            },
            sessionTokenService: tokenService,
            options: opts,
            logger: NullLogger<NineLivesAuthMiddleware>.Instance);

        // 1. Untrusted external peer tries to spoof X-Forwarded-For & X-Real-IP -> MUST be ignored
        var untrustedCtx = new DefaultHttpContext();
        untrustedCtx.Connection.RemoteIpAddress = IPAddress.Parse("203.0.113.50");
        untrustedCtx.Request.Headers["X-Forwarded-For"] = "198.51.100.1, 10.0.0.1";
        untrustedCtx.Request.Headers["X-Real-IP"] = "198.51.100.2";
        await middleware.InvokeAsync(untrustedCtx);
        Assert.Equal("203.0.113.50", observedIp);

        // 2. Trusted Caddy proxy in 10.219.1.0/28 sets X-Real-IP -> MUST be honored
        var caddyCtx = new DefaultHttpContext();
        caddyCtx.Connection.RemoteIpAddress = IPAddress.Parse("10.219.1.4");
        caddyCtx.Request.Headers["X-Real-IP"] = "198.51.100.77";
        await middleware.InvokeAsync(caddyCtx);
        Assert.Equal("198.51.100.77", observedIp);

        // 3. Trusted loopback proxy (127.0.0.1/32) sets X-Forwarded-For -> first valid IP honored
        var loopbackCtx = new DefaultHttpContext();
        loopbackCtx.Connection.RemoteIpAddress = IPAddress.Parse("127.0.0.1");
        loopbackCtx.Request.Headers["X-Forwarded-For"] = "192.0.2.44, 10.219.1.2";
        await middleware.InvokeAsync(loopbackCtx);
        Assert.Equal("192.0.2.44", observedIp);

        // 4. Trusted IPv6 loopback (::1/128) sets X-Real-IP -> MUST be honored
        var ipv6Ctx = new DefaultHttpContext();
        ipv6Ctx.Connection.RemoteIpAddress = IPAddress.IPv6Loopback;
        ipv6Ctx.Request.Headers["X-Real-IP"] = "2001:db8::9";
        await middleware.InvokeAsync(ipv6Ctx);
        Assert.Equal("2001:db8::9", observedIp);

        // 5. Peer just outside 10.219.1.0/28 (10.219.1.16) is NOT trusted -> headers ignored
        var outsideCidrCtx = new DefaultHttpContext();
        outsideCidrCtx.Connection.RemoteIpAddress = IPAddress.Parse("10.219.1.16");
        outsideCidrCtx.Request.Headers["X-Real-IP"] = "198.51.100.99";
        await middleware.InvokeAsync(outsideCidrCtx);
        Assert.Equal("10.219.1.16", observedIp);
    }

    // =========================================================================
    // Helpers & WebApplicationFactory
    // =========================================================================

    private HttpClient CreateIsolatedClient() =>
        _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            HandleCookies = false,
            AllowAutoRedirect = false
        });

    private static async Task<string> DevLoginBearerAsync(HttpClient client, string email, IReadOnlyList<string> roles)
    {
        using var resp = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login",
            new DevLoginRequest(email, email, roles),
            NineLivesJsonContext.Default.DevLoginRequest);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString);
        Assert.NotNull(body);
        return body!["token"];
    }

    private static async Task<DetonationChamber> LaunchChamberAsync(HttpClient operatorClient, string caseId)
    {
        using var resp = await operatorClient.PostAsJsonAsync(
            "/api/v1/chambers/launch",
            new LaunchChamberRequest(
                CaseId: caseId,
                TargetUrl: "https://1.1.1.1/login",
                SampleSha256: null,
                BrowserProfile: NekoBrowserProfile.Firefox,
                TtlMinutes: 10),
            NineLivesJsonContext.Default.LaunchChamberRequest);
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        var chamber = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber);
        Assert.NotNull(chamber);
        return chamber!;
    }

    private static SqliteAuditAndCaseStore CreateMemoryStore() =>
        new(
            Options.Create(new StorageOptions
            {
                SqliteConnectionString = "Data Source=:memory:",
                AuditLogExportPath = string.Empty
            }),
            new AuditHashChain(),
            NullLogger<SqliteAuditAndCaseStore>.Instance);

    private sealed class StubHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
    }

    public sealed class HardenedApiFactory : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, configBuilder) =>
            {
                configBuilder.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Storage:SqliteConnectionString"] = "Data Source=:memory:",
                    ["Storage:AuditLogExportPath"] = string.Empty,
                    ["Neko:DryRunMode"] = "true",
                    ["Cyberbro:Enabled"] = "false",
                    ["Sentinel:Enabled"] = "false",
                    ["Sentinel:WebhookHmacSecret"] = TestSentinelHmacSecret,
                    ["Security:EnableDevBootstrapAuth"] = "true",
                    ["Security:RequireHttpsCookies"] = "false",
                    ["Security:RequireAuthForMetrics"] = "true",
                    ["Security:SessionCookieName"] = TestSessionCookieName,
                    ["Security:ChamberCookieName"] = TestChamberCookieName,
                    ["Security:RateLimitRequestsPerMinute"] = "1000",
                    ["Security:ApiKeys:0:Name"] = "tm-soar-bot",
                    ["Security:ApiKeys:0:Secret"] = TestSoarApiKey,
                    ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.SoarAutomation
                });
            });
        }
    }
}
