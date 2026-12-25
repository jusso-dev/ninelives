using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Auth;
using NineLives.Security.Middleware;
using NineLives.Security.Saml;
using Xunit;

namespace NineLives.Tests;

public sealed class ApiIntegrationTests : IClassFixture<ApiIntegrationTests.NineLivesApiFactory>
{
    private const string TestSentinelHmacSecret = "integration-test-sentinel-hmac-secret-2026";
    private const string TestSoarApiKey = "nl_test_soar_automation_api_key_999";

    private readonly NineLivesApiFactory _factory;

    public ApiIntegrationTests(NineLivesApiFactory factory)
    {
        _factory = factory;
    }

    [Theory]
    [InlineData("/healthz")]
    [InlineData("/readyz")]
    public async Task HealthAndReadyEndpoints_Return200WithHardenedSecurityHeaders(string path)
    {
        using var client = CreateIsolatedClient();

        using var response = await client.GetAsync(path);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("nosniff", GetSingleHeader(response, "X-Content-Type-Options"));
        Assert.Equal("DENY", GetSingleHeader(response, "X-Frame-Options"));
        Assert.Contains("default-src 'self'", GetSingleHeader(response, "Content-Security-Policy"));
        Assert.Contains("max-age=", GetSingleHeader(response, "Strict-Transport-Security"));
    }

    /// <summary>How many cases wait and whether the audit log is intact is nobody else's business.</summary>
    [Fact]
    public async Task Metrics_NeedASignInUnlessASettingSaysOtherwise()
    {
        using var client = CreateIsolatedClient();

        using var response = await client.GetAsync("/metrics");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("burn")]
    [InlineData("quarantine")]
    [InlineData("release")]
    [InlineData("token")]
    public async Task ChamberThatCannotExist_IsNotFoundInsteadOfAServerError(string action)
    {
        using var client = CreateIsolatedClient();
        using var signIn = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login", new DevLoginRequest("admin@corp.local", null, [NineLivesRoles.PlatformAdmin]), NineLivesJsonContext.Default.DevLoginRequest);
        var token = (await signIn.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString))!["token"];
        using var request = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/chambers/%20/{action}")
        {
            Headers = { Authorization = new("Bearer", token) },
            Content = new StringContent("{}", Encoding.UTF8, "application/json")
        };

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task SamlMetadataEndpoint_ReturnsValidSpMetadataXml()
    {
        using var client = CreateIsolatedClient();

        using var response = await client.GetAsync("/saml/metadata");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var xml = await response.Content.ReadAsStringAsync();
        var doc = XDocument.Parse(xml);

        Assert.NotNull(doc.Root);
        Assert.Equal(Saml2ServiceProvider.MetadataNamespace + "EntityDescriptor", doc.Root!.Name);
        var spDesc = doc.Root.Element(Saml2ServiceProvider.MetadataNamespace + "SPSSODescriptor");
        Assert.NotNull(spDesc);
        Assert.Equal("true", spDesc!.Attribute("WantAssertionsSigned")?.Value);
    }

    [Fact]
    public async Task UnauthenticatedCasesRequest_Returns401Unauthorized()
    {
        using var client = CreateIsolatedClient();

        using var response = await client.GetAsync("/api/v1/cases");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task RbacEnforcement_SocViewerCanReadCasesButIsForbiddenFromLaunchingChambers()
    {
        using var client = CreateIsolatedClient();
        var viewerToken = await DevLoginAsync(client, "viewer@corp.local", [NineLivesRoles.SocViewer]);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", viewerToken);

        // Allowed: SocViewer reads cases
        using var casesResponse = await client.GetAsync("/api/v1/cases");
        Assert.Equal(HttpStatusCode.OK, casesResponse.StatusCode);

        // Forbidden: SocViewer attempts to launch a detonation chamber
        var launchReq = new LaunchChamberRequest(
            CaseId: "CASE-RBAC-TEST",
            TargetUrl: "https://1.1.1.1/login",
            SampleSha256: null,
            BrowserProfile: NekoBrowserProfile.Firefox,
            TtlMinutes: 10);

        using var launchResponse = await client.PostAsJsonAsync(
            "/api/v1/chambers/launch",
            launchReq,
            NineLivesJsonContext.Default.LaunchChamberRequest);

        Assert.Equal(HttpStatusCode.Forbidden, launchResponse.StatusCode);
    }

    [Fact]
    public async Task ScopedApiKey_AuthenticatesAutomationRequestsAndRejectsInvalidKey()
    {
        using var client = CreateIsolatedClient();

        using var badKeyReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/cases");
        badKeyReq.Headers.Add(NineLivesAuthKeys.ApiKeyHeaderName, "wrong-api-key");
        using var badKeyResp = await client.SendAsync(badKeyReq);
        Assert.Equal(HttpStatusCode.Unauthorized, badKeyResp.StatusCode);

        using var validKeyReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/cases");
        validKeyReq.Headers.Add(NineLivesAuthKeys.ApiKeyHeaderName, TestSoarApiKey);
        using var validKeyResp = await client.SendAsync(validKeyReq);
        Assert.Equal(HttpStatusCode.OK, validKeyResp.StatusCode);
    }

    [Fact]
    public async Task DetonationOperatorLifecycle_CreateCaseLaunchChamberMintTokenBurnAndVerifyAuditAndCef()
    {
        using var client = CreateIsolatedClient();
        var token = await DevLoginAsync(
            client,
            "operator@corp.local",
            [NineLivesRoles.DetonationOperator, NineLivesRoles.SocAnalyst]);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        // 1. Create investigation case
        var createReq = new CreateCaseRequest(
            Title: "Phishing Lure Detonation",
            RawInput: "Suspicious indicator 198.51.100.88 CVE-2025-44444",
            TargetUrl: null,
            Severity: "High",
            RunCyberbro: false,
            RunPhishingInspection: false,
            LaunchDetonationChamber: false);

        using var createResp = await client.PostAsJsonAsync(
            "/api/v1/cases",
            createReq,
            NineLivesJsonContext.Default.CreateCaseRequest);
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);

        var createdCase = await createResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase);
        Assert.NotNull(createdCase);
        Assert.Contains(createdCase!.ExtractedIocs, i => i.Type == IocType.IpAddress && i.Value == "198.51.100.88");

        // 2. Launch ephemeral Neko chamber (DryRunMode=true, public IP literal URL)
        var launchReq = new LaunchChamberRequest(
            CaseId: createdCase.CaseId,
            TargetUrl: "https://1.1.1.1/login",
            SampleSha256: null,
            BrowserProfile: NekoBrowserProfile.Firefox,
            TtlMinutes: 10);

        using var launchResp = await client.PostAsJsonAsync(
            "/api/v1/chambers/launch",
            launchReq,
            NineLivesJsonContext.Default.LaunchChamberRequest);
        Assert.Equal(HttpStatusCode.Created, launchResp.StatusCode);

        var chamber = await launchResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber);
        Assert.NotNull(chamber);
        Assert.Equal(ChamberStatus.Running, chamber!.Status);

        // 3. Mint short-lived chamber access token
        using var tokenResp = await client.PostAsync($"/api/v1/chambers/{chamber.ChamberId}/token", content: null);
        Assert.Equal(HttpStatusCode.OK, tokenResp.StatusCode);

        var accessTokenResp = await tokenResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ChamberAccessTokenResponse);
        Assert.NotNull(accessTokenResp);
        Assert.Equal(chamber.ChamberId, accessTokenResp!.ChamberId);
        Assert.False(string.IsNullOrWhiteSpace(accessTokenResp.EphemeralToken));
        Assert.Contains("?token=", accessTokenResp.AccessUrl);
        Assert.Contains("#/connect/kasm/", accessTokenResp.AccessUrl);
        Assert.True(
            accessTokenResp.AccessUrl.IndexOf("?token=", StringComparison.Ordinal) <
            accessTokenResp.AccessUrl.IndexOf("#/connect/kasm/", StringComparison.Ordinal),
            "Ephemeral token query parameter must appear before the Kasm SPA hash fragment.");

        // 4. Burn chamber life
        var burnReq = new BurnChamberRequest("Detonation complete — burning life");
        using var burnResp = await client.PostAsJsonAsync(
            $"/api/v1/chambers/{chamber.ChamberId}/burn",
            burnReq,
            NineLivesJsonContext.Default.BurnChamberRequest);
        Assert.Equal(HttpStatusCode.OK, burnResp.StatusCode);

        var burned = await burnResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber);
        Assert.NotNull(burned);
        Assert.Equal(ChamberStatus.Burned, burned!.Status);

        // 5. Verify tamper-evident audit ledger contains full lifecycle and intact hash chain
        using var auditResp = await client.GetAsync("/api/v1/audit?limit=100");
        Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);

        var auditQuery = await auditResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.AuditQueryResponse);
        Assert.NotNull(auditQuery);
        Assert.True(auditQuery!.ChainHealth.IsValid, auditQuery.ChainHealth.FailureReason);
        Assert.Contains(auditQuery.Entries, e => e.Action == "case.create" && e.ResourceId == createdCase.CaseId);
        Assert.Contains(auditQuery.Entries, e => e.Action == "chamber.launch" && e.ResourceId == chamber.ChamberId);
        Assert.Contains(auditQuery.Entries, e => e.Action == "chamber.access_token.issued" && e.ResourceId == chamber.ChamberId);
        Assert.Contains(auditQuery.Entries, e => e.Action == "chamber.burn" && e.ResourceId == chamber.ChamberId);

        // 6. Verify CEF SIEM export returns valid CEF lines
        using var cefResp = await client.GetAsync("/api/v1/audit/export/cef");
        Assert.Equal(HttpStatusCode.OK, cefResp.StatusCode);

        var cefText = await cefResp.Content.ReadAsStringAsync();
        var cefLines = cefText.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.NotEmpty(cefLines);
        Assert.All(cefLines, line => Assert.StartsWith("CEF:0|NineLives|CyberSOAR|1.0|", line));
        Assert.Contains(cefLines, line => line.Contains("chamber.burn"));
    }

    [Fact]
    public async Task SentinelIncidentIngest_RejectsUnsignedAndAcceptsValidHmacSignedWebhook()
    {
        using var client = CreateIsolatedClient();

        const string sha256 = "a3f5c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b999";
        var payload = new SentinelIncidentWebhookPayload(
            IncidentId: "sentinel-inc-2026-01",
            IncidentNumber: 101,
            Title: "Suspicious C2 Beacon Activity",
            Description: $"Host contacted 198[.]51[.]100[.]99 with hash {sha256} exploiting CVE-2025-77777.",
            Severity: "High",
            SubscriptionId: "sub-test",
            ResourceGroupName: "rg-secops",
            WorkspaceName: "ws-sentinel",
            Entities:
            [
                new SentinelEntityDto("Ip", "198.51.100.99"),
                new SentinelEntityDto("FileHash", sha256),
                new SentinelEntityDto("Account", "victim@contoso.com")
            ],
            AutoLaunchDetonation: false,
            WriteBackToSentinel: false);

        var rawBodyBytes = JsonSerializer.SerializeToUtf8Bytes(
            payload,
            NineLivesJsonContext.Default.SentinelIncidentWebhookPayload);

        // 1. Unsigned webhook request MUST be rejected with 401
        using (var unsignedReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/sentinel/incidents/ingest"))
        {
            unsignedReq.Content = new ByteArrayContent(rawBodyBytes);
            unsignedReq.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            using var unsignedResp = await client.SendAsync(unsignedReq);
            Assert.Equal(HttpStatusCode.Unauthorized, unsignedResp.StatusCode);
        }

        // 2. Valid HMAC-SHA256 signed webhook MUST succeed with 200 and extract IoCs + audit trail
        var hmacValidator = new SentinelHmacValidator(
            Options.Create(new SentinelOptions { WebhookHmacSecret = TestSentinelHmacSecret }),
            NullLogger<SentinelHmacValidator>.Instance);

        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        var signature = hmacValidator.ComputeSignature(rawBodyBytes, timestamp);

        using var signedReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/sentinel/incidents/ingest");
        signedReq.Content = new ByteArrayContent(rawBodyBytes);
        signedReq.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        signedReq.Headers.Add(NineLivesAuthKeys.SentinelTimestampHeaderName, timestamp);
        signedReq.Headers.Add(NineLivesAuthKeys.SentinelSignatureHeaderName, signature);

        using var signedResp = await client.SendAsync(signedReq);
        Assert.Equal(HttpStatusCode.OK, signedResp.StatusCode);

        var ingestResult = await signedResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.SentinelIngestResponse);
        Assert.NotNull(ingestResult);
        Assert.Equal("MicrosoftSentinel", ingestResult!.Case.Source);
        Assert.Equal("sentinel-inc-2026-01", ingestResult.Case.SentinelIncidentId);
        Assert.Contains(ingestResult.Case.ExtractedIocs, i => i.Type == IocType.IpAddress && i.Value == "198.51.100.99");
        Assert.Contains(ingestResult.Case.ExtractedIocs, i => i.Type == IocType.Sha256 && i.Value == sha256);
        Assert.Contains(ingestResult.Case.ExtractedIocs, i => i.Type == IocType.Cve && i.Value == "CVE-2025-77777");
        Assert.Contains(ingestResult.Case.ExtractedIocs, i => i.Type == IocType.Email && i.Value == "victim@contoso.com");

        // Verify audit trail recorded sentinel.incident.ingest and remains valid
        using var auditClient = CreateIsolatedClient();
        auditClient.DefaultRequestHeaders.Add(NineLivesAuthKeys.ApiKeyHeaderName, TestSoarApiKey);
        using var auditResp = await auditClient.GetAsync("/api/v1/audit?limit=100");
        Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);

        var audit = await auditResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.AuditQueryResponse);
        Assert.NotNull(audit);
        Assert.True(audit!.ChainHealth.IsValid, audit.ChainHealth.FailureReason);
        Assert.Contains(audit.Entries, e => e.Action == "sentinel.incident.ingest" && e.ResourceId == ingestResult.Case.CaseId);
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

    private static async Task<string> DevLoginAsync(HttpClient client, string email, IReadOnlyList<string> roles)
    {
        var req = new DevLoginRequest(email, email, roles);
        using var resp = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login",
            req,
            NineLivesJsonContext.Default.DevLoginRequest);
        resp.EnsureSuccessStatusCode();

        var body = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString);
        Assert.NotNull(body);
        return body!["token"];
    }

    private static string GetSingleHeader(HttpResponseMessage response, string headerName)
    {
        Assert.True(response.Headers.TryGetValues(headerName, out var values), $"Expected header '{headerName}' to be present.");
        return Assert.Single(values!);
    }

    public sealed class NineLivesApiFactory : WebApplicationFactory<Program>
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
                    ["Security:SessionCookieName"] = "ninelives_test_session",
                    ["Security:RateLimitRequestsPerMinute"] = "1000",
                    ["Security:ApiKeys:0:Name"] = "test-soar-bot",
                    ["Security:ApiKeys:0:Secret"] = TestSoarApiKey,
                    ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.SoarAutomation
                });
            });
        }
    }
}
