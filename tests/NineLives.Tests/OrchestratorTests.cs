using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Cyberbro;
using NineLives.Orchestrator.Kasm;
using NineLives.Orchestrator.Neko;
using NineLives.Orchestrator.Persistence;
using NineLives.Orchestrator.Sentinel;
using Xunit;

namespace NineLives.Tests;

public sealed class OrchestratorTests
{
    // =========================================================================
    // SqliteAuditAndCaseStore Tests
    // =========================================================================

    [Fact]
    public async Task SqliteAuditAndCaseStore_InitializesSchemaAppendsTenAuditEntriesAndPersistsEntities()
    {
        await using var store = CreateMemoryStore();
        await store.InitializeAsync();

        // Append 10 sequential audit entries and verify cryptographic hash chaining
        AuditEntry? previous = null;
        for (var i = 1; i <= 10; i++)
        {
            var entry = await store.AppendAuditAsync(
                actor: $"analyst{i}@corp.local",
                actorRole: NineLivesRoles.SocAnalyst,
                authMethod: "SAML2",
                sourceIp: "10.0.0.5",
                action: "case.triage",
                resourceType: "InvestigationCase",
                resourceId: $"CASE-{i:D3}",
                outcome: "Success",
                detailsJson: $"{{\"step\":{i}}}");

            Assert.Equal(i, entry.SequenceId);
            if (previous is not null)
            {
                Assert.Equal(previous.EntryHash, entry.PreviousHash);
            }

            previous = entry;
        }

        var verification = await store.VerifyAuditChainAsync();
        Assert.True(verification.IsValid, verification.FailureReason);
        Assert.Equal(10, verification.TotalEntries);
        Assert.Null(verification.FirstBrokenSequenceId);

        var fetched = await store.GetAuditEntriesAsync(limit: 5, afterSequenceId: 5);
        Assert.Equal(5, fetched.Count);
        Assert.Equal(6, fetched[0].SequenceId);
        Assert.Equal(10, fetched[^1].SequenceId);

        // Save and retrieve InvestigationCase
        var now = DateTimeOffset.UtcNow;
        var sampleCase = new InvestigationCase(
            CaseId: "CASE-20261216-TEST0001",
            Title: "Credential Phishing Investigation",
            Source: "MicrosoftSentinel",
            SentinelIncidentId: "inc-9001",
            SentinelIncidentNumber: 42,
            SentinelSubscriptionId: "sub-1",
            SentinelResourceGroup: "rg-secops",
            SentinelWorkspaceName: "ws-sentinel",
            Severity: "High",
            Status: CaseStatus.Open,
            CreatedBy: "analyst@corp.local",
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            RiskScore: 85,
            Verdict: ThreatVerdict.Malicious,
            RawInput: "https://phish.example.com/login",
            ExtractedIocs: [new ExtractedIoc(IocType.Url, "https://phish.example.com/login", "hxxps://phish[.]example[.]com/login")],
            PhishingInspections: [],
            ArtifactAnalyses: [],
            CyberbroReport: null,
            Chambers: []);

        await store.SaveCaseAsync(sampleCase);
        var loadedCase = await store.GetCaseAsync(sampleCase.CaseId);
        Assert.NotNull(loadedCase);
        Assert.Equal(sampleCase.Title, loadedCase!.Title);
        Assert.Equal(sampleCase.SentinelIncidentId, loadedCase.SentinelIncidentId);
        Assert.Equal(ThreatVerdict.Malicious, loadedCase.Verdict);
        Assert.Single(loadedCase.ExtractedIocs);

        // Save, retrieve, and filter DetonationChamber
        var chamber = new DetonationChamber(
            ChamberId: "chm-test0001",
            CaseId: sampleCase.CaseId,
            ContainerId: "dryrun-container-01",
            ContainerName: "ninelives-chm-test0001",
            BrowserProfile: NekoBrowserProfile.Firefox,
            TargetUrl: "https://1.1.1.1/login",
            SampleSha256: null,
            AllocatedUdpStart: 52000,
            AllocatedUdpEnd: 52009,
            InternalEndpoint: "http://ninelives-chm-test0001:8080",
            AccessUrl: "https://ninelives.local/chambers/chm-test0001",
            RoomPasswordHash: new string('b', 64),
            Status: ChamberStatus.Running,
            CreatedBy: "operator@corp.local",
            CreatedAtUtc: now,
            ExpiresAtUtc: now.AddMinutes(15));

        await store.SaveChamberAsync(chamber);
        var loadedChamber = await store.GetChamberAsync(chamber.ChamberId);
        Assert.NotNull(loadedChamber);
        Assert.Equal(ChamberStatus.Running, loadedChamber!.Status);
        Assert.Single(await store.ListChambersAsync(activeOnly: true));

        await store.SaveChamberAsync(chamber with { Status = ChamberStatus.Burned, BurnedAtUtc = now.AddMinutes(1) });
        Assert.Empty(await store.ListChambersAsync(activeOnly: true));
        Assert.Single(await store.ListChambersAsync(activeOnly: false));
    }

    // =========================================================================
    // NekoChamberOrchestrator Tests
    // =========================================================================

    [Fact]
    public void NekoChamberOrchestrator_BuildHardenedContainerSpec_EnforcesSecurityHardening()
    {
        var opts = new NekoOptions
        {
            NetworkName = "ninelives_detonation_net",
            EgressProxyUrl = "http://egress-proxy:3128",
            ContainerMemoryLimitBytes = 2L * 1024 * 1024 * 1024,
            ContainerNanoCpus = 2_000_000_000,
            ContainerPidsLimit = 512,
            ShmSizeBytes = 2L * 1024 * 1024 * 1024,
            DryRunMode = true
        };

        using var store = CreateMemoryStore();
        using var orchestrator = new NekoChamberOrchestrator(
            new StubHttpClientFactory(_ => new HttpResponseMessage(HttpStatusCode.OK)),
            Options.Create(opts),
            store,
            new SsrfGuard(),
            NullLogger<NekoChamberOrchestrator>.Instance);

        var spec = orchestrator.BuildHardenedContainerSpec(
            chamberId: "chm-hardened01",
            caseId: "CASE-100",
            profile: NekoBrowserProfile.Firefox,
            targetUrl: "https://1.1.1.1/login\" --no-proxy-server \\x?a=%25'b",
            udpPortStart: 52000,
            udpPortEnd: 52009,
            adminPassword: "admin-ephemeral-secret",
            userPassword: "user-ephemeral-secret",
            createdBy: "operator@corp.local",
            expiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(15));

        Assert.Equal(["ALL"], spec.HostConfig.CapDrop);
        Assert.Contains("no-new-privileges:true", spec.HostConfig.SecurityOpt);
        Assert.Equal(opts.ContainerMemoryLimitBytes, spec.HostConfig.Memory);
        Assert.Equal(spec.HostConfig.Memory, spec.HostConfig.MemorySwap);
        Assert.Equal(opts.ContainerPidsLimit, spec.HostConfig.PidsLimit);
        Assert.Equal(opts.NetworkName, spec.HostConfig.NetworkMode);

        // The start script writes the link into the command of the browser, because Neko has no setting for it
        Assert.Contains("NINELIVES_TARGET_URL=https://1.1.1.1/login%22%20--no-proxy-server%20/x?a=%25'b", spec.Env);
        Assert.Equal(["python3", "-I", "-c"], spec.Cmd![..3]);
        Assert.Contains("NINELIVES_TARGET_URL", spec.Cmd[3]);

        Assert.Contains("NEKO_WEBRTC_EPR=52000-52009", spec.Env);
        Assert.Contains($"HTTP_PROXY={opts.EgressProxyUrl}", spec.Env);
        Assert.Contains($"HTTPS_PROXY={opts.EgressProxyUrl}", spec.Env);
        Assert.Equal("true", spec.Labels["ninelives.managed"]);
        Assert.Equal("chm-hardened01", spec.Labels["ninelives.chamber_id"]);
        Assert.Equal("CASE-100", spec.Labels["ninelives.case_id"]);
    }

    [Fact]
    public async Task NekoChamberOrchestrator_DryRunLifecycle_EnforcesSsrfQuotaUdpPortsBurnAndReaping()
    {
        await using var store = CreateMemoryStore();
        await store.InitializeAsync();

        var opts = new NekoOptions
        {
            DryRunMode = true,
            MaxConcurrentChambers = 2,
            UdpPortPoolStart = 52000,
            UdpPortPoolEnd = 52029,
            UdpPortsPerChamber = 10,
            DefaultTtlMinutes = 15,
            MaxTtlMinutes = 60
        };

        using var orchestrator = new NekoChamberOrchestrator(
            new StubHttpClientFactory(_ => new HttpResponseMessage(HttpStatusCode.OK)),
            Options.Create(opts),
            store,
            new SsrfGuard(),
            NullLogger<NekoChamberOrchestrator>.Instance);

        // 1. SSRF target URL must be blocked before container allocation
        var ssrfEx = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            orchestrator.LaunchChamberAsync(
                caseId: "CASE-SSRF",
                targetUrl: "http://169.254.169.254/latest/meta-data/",
                sampleSha256: null,
                profile: NekoBrowserProfile.Firefox,
                ttlMinutes: 10,
                actor: TestActor.Named("operator@corp.local")));
        Assert.Contains("This link is not opened.", ssrfEx.Message, StringComparison.OrdinalIgnoreCase);

        // 2. Launch 2 chambers up to MaxConcurrentChambers and verify non-overlapping UDP port blocks
        var chamber1 = await orchestrator.LaunchChamberAsync(
            caseId: "CASE-1",
            targetUrl: "https://1.1.1.1/login",
            sampleSha256: null,
            profile: NekoBrowserProfile.Firefox,
            ttlMinutes: 10,
            actor: TestActor.Named("operator@corp.local"));

        var chamber2 = await orchestrator.LaunchChamberAsync(
            caseId: "CASE-2",
            targetUrl: "https://8.8.8.8/verify",
            sampleSha256: null,
            profile: NekoBrowserProfile.Chromium,
            ttlMinutes: 10,
            actor: TestActor.Named("operator@corp.local"));

        Assert.Equal(ChamberStatus.Running, chamber1.Status);
        Assert.Equal(ChamberStatus.Running, chamber2.Status);
        Assert.Equal(52000, chamber1.AllocatedUdpStart);
        Assert.Equal(52009, chamber1.AllocatedUdpEnd);
        Assert.Equal(52010, chamber2.AllocatedUdpStart);
        Assert.Equal(52019, chamber2.AllocatedUdpEnd);
        Assert.True(chamber1.AllocatedUdpEnd < chamber2.AllocatedUdpStart);

        // 3. Launching a 3rd chamber exceeds MaxConcurrentChambers
        var quotaEx = await Assert.ThrowsAsync<ChamberLimitException>(() =>
            orchestrator.LaunchChamberAsync(
                caseId: "CASE-3",
                targetUrl: "https://1.1.1.1/third",
                sampleSha256: null,
                profile: NekoBrowserProfile.TorBrowser,
                ttlMinutes: 10,
                actor: TestActor.Named("operator@corp.local")));
        Assert.Contains("places are taken: ", quotaEx.Message);

        // 4. Burn chamber1 explicitly
        var burned1 = await orchestrator.BurnChamberAsync(chamber1.ChamberId, "Analyst done", TestActor.Named("operator@corp.local"));
        Assert.NotNull(burned1);
        Assert.Equal(ChamberStatus.Burned, burned1!.Status);
        Assert.Equal("Analyst done", burned1.BurnReason);
        Assert.NotNull(burned1.BurnedAtUtc);

        // 5. Expire chamber2 in persistence and verify ReapExpiredChambersAsync automatically burns it
        await store.SaveChamberAsync(chamber2 with { ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(-5) });

        // Also launch a fresh non-expired chamber3 (now permitted since chamber1 burned) to ensure reaper leaves live chambers running
        var chamber3 = await orchestrator.LaunchChamberAsync(
            caseId: "CASE-3",
            targetUrl: "https://1.1.1.1/live",
            sampleSha256: null,
            profile: NekoBrowserProfile.Firefox,
            ttlMinutes: 30,
            actor: TestActor.Named("operator@corp.local"));

        var reaped = await orchestrator.ReapExpiredChambersAsync();
        Assert.Equal(1, reaped);

        var reloadedChamber2 = await store.GetChamberAsync(chamber2.ChamberId);
        var reloadedChamber3 = await store.GetChamberAsync(chamber3.ChamberId);
        Assert.Equal(ChamberStatus.Burned, reloadedChamber2!.Status);
        Assert.Equal(ChamberStatus.Running, reloadedChamber3!.Status);

        var chain = await store.VerifyAuditChainAsync();
        Assert.True(chain.IsValid, chain.FailureReason);
    }

    // =========================================================================
    // KasmChamberOrchestrator (Kasm Workspaces Community Edition) Tests
    // =========================================================================

    [Fact]
    public async Task KasmChamberOrchestrator_FullApiLifecycle_DiscoversImageRequestsPollsAndDestroysSession()
    {
        await using var store = CreateMemoryStore();
        await store.InitializeAsync();

        var statusCalls = 0;
        var seenEndpoints = new List<string>();
        string? destroyedKasmId = null;
        string? requestedTargetUrl = null;
        string? requestedImageId = null;

        var factory = new StubHttpClientFactory(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            seenEndpoints.Add($"{req.Method} {path}");
            Assert.NotNull(req.Content?.Headers.ContentLength);
            Assert.True(req.Content!.Headers.ContentLength > 0, $"Kasm endpoint {path} requires explicit Content-Length (HTTP 411 guard).");
            var rawBody = req.Content?.ReadAsStringAsync().GetAwaiter().GetResult() ?? string.Empty;

            if (path.EndsWith("/api/public/get_images", StringComparison.Ordinal))
            {
                return JsonResponse("""
                {
                  "images": [
                    { "image_id": "img-ff-001", "friendly_name": "Firefox", "name": "kasmweb/firefox:1.16.0", "enabled": true, "available": true },
                    { "image_id": "img-cr-002", "friendly_name": "Chromium", "name": "kasmweb/chromium:1.16.0", "enabled": true, "available": true }
                  ]
                }
                """);
            }

            if (path.EndsWith("/api/public/request_kasm", StringComparison.Ordinal))
            {
                using var doc = JsonDocument.Parse(rawBody);
                requestedImageId = doc.RootElement.GetProperty("image_id").GetString();
                requestedTargetUrl = doc.RootElement.TryGetProperty("kasm_url", out var urlProp) ? urlProp.GetString() : null;
                Assert.Equal("kasm-test-key", doc.RootElement.GetProperty("api_key").GetString());
                Assert.Equal("kasm-test-secret", doc.RootElement.GetProperty("api_key_secret").GetString());

                // Nothing that a page leaves behind may be there in the next chamber
                Assert.Equal("Disabled", doc.RootElement.GetProperty("persistent_profile_mode").GetString());

                return JsonResponse("""
                {
                  "kasm_id": "kasm-sess-998877",
                  "user_id": "kasm-anon-user-42",
                  "session_token": "jwt-kasm-token-xyz",
                  "kasm_url": "/#/connect/kasm/kasm-sess-998877/kasm-anon-user-42/jwt-kasm-token-xyz",
                  "operational_status": "starting"
                }
                """);
            }

            if (path.EndsWith("/api/public/get_kasm_status", StringComparison.Ordinal))
            {
                statusCalls++;
                var state = statusCalls >= 2 ? "running" : "starting";
                return JsonResponse(
                    "{\"operational_status\":\"" + state + "\",\"kasm\":{\"kasm_id\":\"kasm-sess-998877\",\"operational_status\":\"" + state + "\"}}");
            }

            if (path.EndsWith("/api/public/destroy_kasm", StringComparison.Ordinal))
            {
                using var doc = JsonDocument.Parse(rawBody);
                destroyedKasmId = doc.RootElement.GetProperty("kasm_id").GetString();
                Assert.Equal("kasm-anon-user-42", doc.RootElement.GetProperty("user_id").GetString());
                Assert.True(doc.RootElement.GetProperty("force").GetBoolean());
                return JsonResponse("{}");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var orchestrator = new KasmChamberOrchestrator(
            factory,
            Options.Create(new KasmOptions
            {
                Enabled = true,
                BaseUrl = "https://kasm.internal:443",
                PublicBaseUrl = "https://kasm.corp.example",
                ApiKey = "kasm-test-key",
                ApiKeySecret = "kasm-test-secret",
                PollIntervalMs = 100,
                PollReadyTimeoutSeconds = 10,
                MaxConcurrentChambers = 5,
                DryRunMode = false
            }),
            store,
            new SsrfGuard(),
            NullLogger<KasmChamberOrchestrator>.Instance);

        // 1. SSRF URL must be blocked BEFORE any Kasm API call
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            orchestrator.LaunchChamberAsync(
                caseId: "CASE-KASM-SSRF",
                targetUrl: "http://169.254.169.254/latest/meta-data/",
                sampleSha256: null,
                profile: NekoBrowserProfile.Firefox,
                ttlMinutes: 15,
                actor: TestActor.Named("operator@corp.local")));
        Assert.Empty(seenEndpoints);

        // 2. Launch Firefox chamber -> auto-discovers img-ff-001, requests Kasm session, polls until running
        var chamber = await orchestrator.LaunchChamberAsync(
            caseId: "CASE-KASM-01",
            targetUrl: "https://1.1.1.1/phish",
            sampleSha256: null,
            profile: NekoBrowserProfile.Firefox,
            ttlMinutes: 15,
            actor: TestActor.Named("operator@corp.local"));

        Assert.Equal(ChamberStatus.Running, chamber.Status);
        Assert.Equal("kasm-sess-998877", chamber.ContainerId);
        Assert.Equal("kasm-anon-user-42", chamber.ContainerName);
        Assert.Equal("img-ff-001", requestedImageId);
        Assert.Equal("https://1.1.1.1/phish", requestedTargetUrl);
        Assert.Equal(
            "https://kasm.corp.example/#/connect/kasm/kasm-sess-998877/kasm-anon-user-42/jwt-kasm-token-xyz",
            chamber.AccessUrl);
        Assert.Equal(2, statusCalls);

        // 2b. Admin quarantine -> marks chamber Quarantined without destroying upstream until burn, then release restores Running
        var quarantined = await orchestrator.QuarantineChamberAsync(
            chamber.ChamberId,
            "Suspected lateral movement during triage",
            TestActor.Named("admin@corp.local"),
            terminateUpstreamSession: false);
        Assert.NotNull(quarantined);
        Assert.Equal(ChamberStatus.Quarantined, quarantined!.Status);
        Assert.Equal("admin@corp.local", quarantined.QuarantinedBy);
        Assert.Equal("Suspected lateral movement during triage", quarantined.QuarantineReason);
        Assert.Null(destroyedKasmId);

        var released = await orchestrator.ReleaseChamberAsync(
            chamber.ChamberId,
            "Forensic hold cleared",
            TestActor.Named("admin@corp.local"));
        Assert.NotNull(released);
        Assert.Equal(ChamberStatus.Running, released!.Status);
        Assert.Null(released.QuarantinedBy);

        // 3. Burn chamber -> invokes POST /api/public/destroy_kasm
        var burned = await orchestrator.BurnChamberAsync(chamber.ChamberId, "Triage complete", TestActor.Named("operator@corp.local"));
        Assert.NotNull(burned);
        Assert.Equal(ChamberStatus.Burned, burned!.Status);
        Assert.Equal("kasm-sess-998877", destroyedKasmId);

        Assert.Contains("POST /api/public/get_images", seenEndpoints);
        Assert.Contains("POST /api/public/request_kasm", seenEndpoints);
        Assert.Contains("POST /api/public/get_kasm_status", seenEndpoints);
        Assert.Contains("POST /api/public/destroy_kasm", seenEndpoints);

        var chain = await store.VerifyAuditChainAsync();
        Assert.True(chain.IsValid, chain.FailureReason);
    }

    [Fact]
    public async Task KasmChamberOrchestrator_DryRunMode_EnforcesQuotaAndReapsExpiredSessions()
    {
        await using var store = CreateMemoryStore();
        await store.InitializeAsync();

        using var orchestrator = new KasmChamberOrchestrator(
            new StubHttpClientFactory(_ => new HttpResponseMessage(HttpStatusCode.OK)),
            Options.Create(new KasmOptions
            {
                Enabled = true,
                PublicBaseUrl = "https://kasm.corp.example",
                MaxConcurrentChambers = 1,
                DryRunMode = true
            }),
            store,
            new SsrfGuard(),
            NullLogger<KasmChamberOrchestrator>.Instance);

        var ch1 = await orchestrator.LaunchChamberAsync(
            caseId: "CASE-DRY-1",
            targetUrl: "https://1.1.1.1/test",
            sampleSha256: null,
            profile: NekoBrowserProfile.Chromium,
            ttlMinutes: 10,
            actor: TestActor.Named("operator@corp.local"));

        Assert.StartsWith("kasm-dryrun-", ch1.ContainerId);
        Assert.Contains("/#/connect/kasm/", ch1.AccessUrl);

        await Assert.ThrowsAsync<ChamberLimitException>(() =>
            orchestrator.LaunchChamberAsync(
                caseId: "CASE-DRY-2",
                targetUrl: "https://8.8.8.8/test",
                sampleSha256: null,
                profile: NekoBrowserProfile.Firefox,
                ttlMinutes: 10,
                actor: TestActor.Named("operator@corp.local")));

        await store.SaveChamberAsync(ch1 with { ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(-2) });
        var reaped = await orchestrator.ReapExpiredChambersAsync();
        Assert.Equal(1, reaped);

        var reloaded = await store.GetChamberAsync(ch1.ChamberId);
        Assert.Equal(ChamberStatus.Burned, reloaded!.Status);
    }

    // =========================================================================
    // CyberbroClient Tests
    // =========================================================================

    [Fact]
    public async Task CyberbroClient_SubmitsPollsAndParsesEngineVerdictsAccurately()
    {
        var pollCount = 0;
        var submitted = string.Empty;
        var seenRequests = new List<string>();

        var factory = new StubHttpClientFactory(req =>
        {
            var path = req.RequestUri!.PathAndQuery;
            seenRequests.Add($"{req.Method} {path}");

            if (req.Method == HttpMethod.Post && path == "/api/analyze")
            {
                submitted = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                return JsonResponse("""{"analysis_id":"cb-analysis-42","link":"/results/cb-analysis-42"}""");
            }

            if (req.Method == HttpMethod.Get && path == "/api/is_analysis_complete/cb-analysis-42")
            {
                pollCount++;
                var isComplete = pollCount >= 2;
                return JsonResponse(isComplete
                    ? """{"complete":true,"status":"done"}"""
                    : """{"complete":false,"status":"running"}""");
            }

            if (req.Method == HttpMethod.Get && path == "/api/results/cb-analysis-42")
            {
                return JsonResponse("""
                [
                  {
                    "observable": "198.51.100.77",
                    "type": "IPv4",
                    "reversed_success": false,
                    "extension": {},
                    "virustotal": { "detection_ratio": "14/94", "total_malicious": 14, "community_score": -20 },
                    "threatfox": { "count": 3, "malware_printable": ["CobaltStrike"] },
                    "abuseipdb": { "reports": 12, "risk_score": 45, "is_whitelisted": false },
                    "google_safe_browsing": null,
                    "rdap_whois": { "asn": "AS64500", "org": "Example Hosting" }
                  }
                ]
                """);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var client = new CyberbroClient(
            factory,
            new IocExtractor(),
            Options.Create(new CyberbroOptions
            {
                Enabled = true,
                BaseUrl = "http://cyberbro.local:5000",
                PollIntervalMs = 100,
                TimeoutSeconds = 10
            }),
            NullLogger<CyberbroClient>.Instance);

        var report = await client.AnalyzeAsync(
            $"Dear Ana, see 198.51.100.77 https://a<img/src/onerror=alert(1)// {string.Join(' ', Enumerable.Range(0, 60).Select(i => $"bad{i}.example.com"))}",
            ["virustotal", "threatfox", "abuseipdb", "rdap_whois"]);

        Assert.True(report.Completed, report.ErrorMessage);
        Assert.Equal("cb-analysis-42", report.AnalysisId);
        Assert.Equal(2, pollCount);
        Assert.Equal(2, report.MaliciousEngineCount);
        Assert.Equal(1, report.SuspiciousEngineCount);
        Assert.Equal(5, report.EngineResults.Count);
        Assert.Equal(["google_safe_browsing"], report.UnansweredEngines);

        // Only indicators leave NineLives: no text of the message, no markup, and not more than the limit
        Assert.StartsWith("""{"text":"198.51.100.77\nbad0.example.com\n""", submitted);
        Assert.DoesNotContain("Ana", submitted);
        Assert.DoesNotContain("img", submitted);

        // 11 are beyond the limit, and only one of the others came back
        Assert.Equal(60, report.SkippedIndicatorCount);
        Assert.Contains("198.51.100.77", report.SubmittedIndicators);
        Assert.Contains(report.EngineResults, e => e.EngineName == "virustotal" && e.Verdict == ThreatVerdict.Malicious);
        Assert.Contains(report.EngineResults, e => e.EngineName == "threatfox" && e.Verdict == ThreatVerdict.Malicious);
        Assert.Contains(report.EngineResults, e => e.EngineName == "abuseipdb" && e.Verdict == ThreatVerdict.Suspicious);
        Assert.Contains(report.EngineResults, e => e.EngineName == "rdap_whois" && e.Verdict == ThreatVerdict.Unknown);
        Assert.Contains("POST /api/analyze", seenRequests);
        Assert.Contains("GET /api/results/cb-analysis-42", seenRequests);
    }

    // =========================================================================
    // SentinelSoarClient Tests
    // =========================================================================

    [Fact]
    public void SentinelSoarClient_BuildStixPatternAndMarkdownComment_FormatsAccurately()
    {
        const string sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

        Assert.Equal(
            "[url:value = 'https://phish.example.com/login']",
            SentinelSoarClient.BuildStixPattern(new ExtractedIoc(IocType.Url, "https://phish.example.com/login", "hxxps://phish[.]example[.]com/login")));
        Assert.Equal(
            "[ipv4-addr:value = '198.51.100.77']",
            SentinelSoarClient.BuildStixPattern(new ExtractedIoc(IocType.IpAddress, "198.51.100.77", "198[.]51[.]100[.]77")));
        Assert.Equal(
            "[ipv6-addr:value = '2606:4700:4700::1111']",
            SentinelSoarClient.BuildStixPattern(new ExtractedIoc(IocType.IpAddress, "2606:4700:4700::1111", "2606:4700:4700::1111")));
        Assert.Equal(
            $"[file:hashes.'SHA-256' = '{sha256}']",
            SentinelSoarClient.BuildStixPattern(new ExtractedIoc(IocType.Sha256, sha256, sha256)));
        Assert.Equal(
            "[domain-name:value = 'evil.example.org']",
            SentinelSoarClient.BuildStixPattern(new ExtractedIoc(IocType.Domain, "evil.example.org", "evil[.]example[.]org")));
        Assert.Null(
            SentinelSoarClient.BuildStixPattern(new ExtractedIoc(IocType.Cve, "CVE-2025-12345", "CVE-2025-12345")));

        var sampleCase = CreateSampleMaliciousCase(sha256);
        var markdown = SentinelSoarClient.BuildIncidentCommentMarkdown(sampleCase, "https://ninelives.corp.local");

        Assert.Contains(sampleCase.CaseId, markdown);
        Assert.Contains("MALICIOUS", markdown);
        Assert.Contains("92/100", markdown);
        Assert.Contains("hxxps://phish[.]example[.]com/login", markdown);
        Assert.Contains("https://ninelives.corp.local/cases/" + sampleCase.CaseId, markdown);
    }

    [Fact]
    public async Task SentinelSoarClient_WriteCaseSummaryToSentinelAsync_FetchesTokenPostsCommentAndPushesStixIndicators()
    {
        const string sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        var tokenFetched = false;
        var commentPutReceived = false;
        var pushedPatterns = new List<string>();
        var patternTypes = new List<string>();

        var factory = new StubHttpClientFactory(req =>
        {
            var url = req.RequestUri!.AbsoluteUri;

            if (req.Method == HttpMethod.Post && url.Contains("login.microsoftonline.com/tenant-123/oauth2/v2.0/token"))
            {
                tokenFetched = true;
                return JsonResponse("""{"access_token":"mock-arm-bearer-token","token_type":"Bearer","expires_in":3600}""");
            }

            if (req.Method == HttpMethod.Put && url.Contains("/incidents/inc-777/comments/ninelives-"))
            {
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("mock-arm-bearer-token", req.Headers.Authorization?.Parameter);
                var body = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                Assert.Contains("NineLives Cyber SOAR Triage Summary", body);
                commentPutReceived = true;
                return new HttpResponseMessage(HttpStatusCode.Created);
            }

            if (req.Method == HttpMethod.Post && url.Contains("/threatIntelligence/main/createIndicator"))
            {
                Assert.Equal("Bearer", req.Headers.Authorization?.Scheme);
                Assert.Equal("mock-arm-bearer-token", req.Headers.Authorization?.Parameter);
                var body = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                using var doc = JsonDocument.Parse(body);
                var props = doc.RootElement.GetProperty("properties");
                patternTypes.Add(props.GetProperty("patternType").GetString()!);
                Assert.Equal("2.1", props.GetProperty("patternVersion").GetString());
                pushedPatterns.Add(props.GetProperty("pattern").GetString()!);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var sentinelClient = new SentinelSoarClient(
            factory,
            Options.Create(new SentinelOptions
            {
                Enabled = true,
                TenantId = "tenant-123",
                ClientId = "client-abc",
                ClientSecret = "secret-xyz",
                SubscriptionId = "sub-001",
                ResourceGroupName = "rg-soc",
                WorkspaceName = "ws-sentinel",
                PublicPortalBaseUrl = "https://ninelives.corp.local"
            }),
            new IndicatorPolicy(new SsrfGuard(), Options.Create(new DefenderOptions()), Options.Create(new SentinelOptions())),
            NullLogger<SentinelSoarClient>.Instance);

        var testCase = CreateSampleMaliciousCase(sha256);
        var result = await sentinelClient.WriteCaseSummaryToSentinelAsync(testCase);

        Assert.True(tokenFetched);
        Assert.True(commentPutReceived);
        Assert.True(result.Succeeded, result.Message);
        Assert.True(result.CommentPosted);
        Assert.Equal(3, result.ThreatIndicatorsPushed);
        Assert.Equal(["url", "ipv4-addr", "file"], patternTypes);
        Assert.Contains("[url:value = 'https://phish.example.com/login']", pushedPatterns);
        Assert.Contains("[ipv4-addr:value = '93.184.216.34']", pushedPatterns);
        Assert.Contains($"[file:hashes.'SHA-256' = '{sha256}']", pushedPatterns);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static SqliteAuditAndCaseStore CreateMemoryStore()
    {
        return new SqliteAuditAndCaseStore(
            Options.Create(new StorageOptions
            {
                SqliteConnectionString = "Data Source=:memory:",
                AuditLogExportPath = string.Empty
            }),
            new AuditHashChain(),
            NullLogger<SqliteAuditAndCaseStore>.Instance);
    }

    private static InvestigationCase CreateSampleMaliciousCase(string sha256)
    {
        var now = DateTimeOffset.UtcNow;
        return new InvestigationCase(
            CaseId: "CASE-20261216-SENTINEL",
            Title: "Active Phishing & Dropper Campaign",
            Source: "MicrosoftSentinel",
            SentinelIncidentId: "inc-777",
            SentinelIncidentNumber: 777,
            SentinelSubscriptionId: "sub-001",
            SentinelResourceGroup: "rg-soc",
            SentinelWorkspaceName: "ws-sentinel",
            Severity: "High",
            Status: CaseStatus.Open,
            CreatedBy: "sentinel-soar@azure.local",
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            RiskScore: 92,
            Verdict: ThreatVerdict.Malicious,
            RawInput: "https://phish.example.com/login 93.184.216.34 " + sha256,
            ExtractedIocs:
            [
                new ExtractedIoc(IocType.Url, "https://phish.example.com/login", "hxxps://phish[.]example[.]com/login"),
                new ExtractedIoc(IocType.IpAddress, "93.184.216.34", "93[.]184[.]216[.]34"),
                new ExtractedIoc(IocType.Sha256, sha256, sha256)
            ],
            PhishingInspections: [],
            ArtifactAnalyses: [],
            CyberbroReport: new CyberbroAnalysisReport(
                "cb-1", true, [],
                [.. new[] { "https://phish.example.com/login", "93.184.216.34", sha256 }
                    .Select(i => new CyberbroEngineResult("virustotal", i, "ok", ThreatVerdict.Malicious, "flagged"))],
                1, 0, now),
            Chambers: []);
    }

    private static HttpResponseMessage JsonResponse(string json, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };

    private sealed class StubHttpClientFactory(Func<HttpRequestMessage, HttpResponseMessage> handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new DelegateHandler(handler));
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }
}
