using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Saml;
using Xunit;

namespace NineLives.Tests;

public sealed class RbacAndEntraMappingTests : IClassFixture<RbacAndEntraMappingTests.RbacApiFactory>
{
    private const string SpEntityId = "https://ninelives.corp.local/saml/metadata";
    private const string SpAcsUrl = "https://ninelives.corp.local/saml/acs";
    private const string SpSloUrl = "https://ninelives.corp.local/saml/slo";
    private const string ConfiguredIdpEntityId = "https://sts.windows.net/99999999-aaaa-bbbb-cccc-dddddddddddd/";
    private const string ConfiguredIdpSsoUrl = "https://login.microsoftonline.com/99999999-aaaa-bbbb-cccc-dddddddddddd/saml2";

    private const string ViewerGroupGuid = "11111111-1111-1111-1111-111111111111";
    private const string AnalystGroupGuid = "22222222-2222-2222-2222-222222222222";
    private const string OperatorGroupGuid = "33333333-3333-3333-3333-333333333333";
    private const string AdminGroupGuid = "44444444-4444-4444-4444-444444444444";

    private readonly RbacApiFactory _factory;

    public RbacAndEntraMappingTests(RbacApiFactory factory)
    {
        _factory = factory;
    }

    // =========================================================================
    // 1. Granular RBAC Policy Matrix Unit Tests
    // =========================================================================

    [Fact]
    public void RbacPolicy_RoleDefinitionsAndPermissions_MatchEnterpriseLeastPrivilegeMatrix()
    {
        var defs = NineLivesRbacPolicy.GetRoleDefinitions();
        Assert.Equal(5, defs.Count);

        foreach (var def in defs)
        {
            Assert.Equal($"NineLives.{def.Role}", def.EntraAppRoleValue);
            Assert.False(string.IsNullOrWhiteSpace(def.Description));
            Assert.NotEmpty(def.Permissions);
        }

        var viewer = NineLivesRbacPolicy.GetRolePermissions(NineLivesRoles.SocViewer);
        Assert.Equal(4, viewer.Count);
        Assert.Contains(NineLivesPermissions.CasesRead, viewer);
        Assert.Contains(NineLivesPermissions.ChambersRead, viewer);
        Assert.Contains(NineLivesPermissions.AuditRead, viewer);
        Assert.DoesNotContain(NineLivesPermissions.CasesCreate, viewer);
        Assert.DoesNotContain(NineLivesPermissions.CasesUpdate, viewer);

        // Whoever can read the whole ledger can also save it, and only the export leaves an entry
        Assert.Contains(NineLivesPermissions.AuditExport, viewer);

        var analyst = NineLivesRbacPolicy.GetRolePermissions(NineLivesRoles.SocAnalyst);
        Assert.Equal(11, analyst.Count);
        Assert.All(viewer, p => Assert.Contains(p, analyst));
        Assert.Contains(NineLivesPermissions.CasesCreate, analyst);
        Assert.Contains(NineLivesPermissions.CasesUpdate, analyst);
        Assert.Contains(NineLivesPermissions.InspectUrl, analyst);
        Assert.Contains(NineLivesPermissions.EnrichCyberbro, analyst);
        Assert.Contains(NineLivesPermissions.ArtifactsAnalyze, analyst);
        Assert.Contains(NineLivesPermissions.AuditExport, analyst);
        Assert.Contains(NineLivesPermissions.SentinelWriteback, analyst);
        Assert.DoesNotContain(NineLivesPermissions.ChambersLaunch, analyst);
        Assert.DoesNotContain(NineLivesPermissions.ChambersAccess, analyst);
        Assert.DoesNotContain(NineLivesPermissions.ChambersBurn, analyst);

        var op = NineLivesRbacPolicy.GetRolePermissions(NineLivesRoles.DetonationOperator);
        Assert.Equal(14, op.Count);
        Assert.All(analyst, p => Assert.Contains(p, op));
        Assert.Contains(NineLivesPermissions.ChambersLaunch, op);
        Assert.Contains(NineLivesPermissions.ChambersAccess, op);
        Assert.Contains(NineLivesPermissions.ChambersBurn, op);
        Assert.DoesNotContain(NineLivesPermissions.AdminAuditShip, op);
        Assert.DoesNotContain(NineLivesPermissions.AdminRbacRead, op);
        Assert.DoesNotContain(NineLivesPermissions.ChambersQuarantine, op);
        Assert.Contains(NineLivesPermissions.DefenderHunt, analyst);
        Assert.DoesNotContain(NineLivesPermissions.DefenderBlock, op);

        var soar = NineLivesRbacPolicy.GetRolePermissions(NineLivesRoles.SoarAutomation);
        Assert.Equal(13, soar.Count);
        Assert.Contains(NineLivesPermissions.SentinelIngest, soar);
        Assert.Contains(NineLivesPermissions.ChambersLaunch, soar);
        Assert.Contains(NineLivesPermissions.ChambersBurn, soar);
        Assert.DoesNotContain(NineLivesPermissions.ChambersAccess, soar);
        Assert.DoesNotContain(NineLivesPermissions.AuditExport, soar);
        Assert.DoesNotContain(NineLivesPermissions.DefenderBlock, soar);
        Assert.DoesNotContain(NineLivesPermissions.AdminRbacRead, soar);

        var admin = NineLivesRbacPolicy.GetRolePermissions(NineLivesRoles.PlatformAdmin);
        Assert.Equal(NineLivesPermissions.All.Count, admin.Count);
        Assert.Contains(NineLivesPermissions.AdminAuditShip, admin);
        Assert.Contains(NineLivesPermissions.AdminRbacRead, admin);
        Assert.Contains(NineLivesPermissions.ChambersQuarantine, admin);
        Assert.Contains(NineLivesPermissions.SentinelIngest, admin);
    }

    // =========================================================================
    // 2. Entra ID Security Group GUID, App Role & Fail-Closed SAML Mapping Tests
    // =========================================================================

    [Theory]
    [InlineData(ViewerGroupGuid, NineLivesRoles.SocViewer)]
    [InlineData(AnalystGroupGuid, NineLivesRoles.SocAnalyst)]
    [InlineData(OperatorGroupGuid, NineLivesRoles.DetonationOperator)]
    [InlineData(AdminGroupGuid, NineLivesRoles.PlatformAdmin)]
    public void SamlEntraMapping_SecurityGroupGuids_MapToDistinctRoles(string groupGuid, string expectedRole)
    {
        using var cert = CreateSelfSignedIdpCert();
        var sp = CreateSamlSp(cert, requireMappedRole: true);
        var req = sp.CreateAuthnRequest();

        var responseEl = BuildSignedSamlResponse(
            cert,
            req.RequestId,
            attributeName: "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
            claimValues: [groupGuid]);

        var result = sp.ValidateSamlResponse(EncodeBase64(responseEl));

        Assert.True(result.IsValid, result.Error);
        var mappedRole = Assert.Single(result.MappedRoles);
        Assert.Equal(expectedRole, mappedRole);
    }

    [Theory]
    [InlineData("http://schemas.microsoft.com/ws/2008/06/identity/claims/role", "NineLives.DetonationOperator", NineLivesRoles.DetonationOperator)]
    [InlineData("http://schemas.microsoft.com/ws/2008/06/identity/claims/role", "NineLives.SocAnalyst", NineLivesRoles.SocAnalyst)]
    [InlineData("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/role", "NineLives.SocViewer", NineLivesRoles.SocViewer)]
    [InlineData("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/role", "ninelives.platformadmin", NineLivesRoles.PlatformAdmin)]
    [InlineData("roles", "SocAnalyst", NineLivesRoles.SocAnalyst)]
    public void SamlEntraMapping_AppRolePrefixAndDirectRoleClaims_MapCaseInsensitively(
        string attributeName,
        string claimValue,
        string expectedRole)
    {
        using var cert = CreateSelfSignedIdpCert();
        var sp = CreateSamlSp(cert, requireMappedRole: true);
        var req = sp.CreateAuthnRequest();

        var responseEl = BuildSignedSamlResponse(
            cert,
            req.RequestId,
            attributeName: attributeName,
            claimValues: [claimValue]);

        var result = sp.ValidateSamlResponse(EncodeBase64(responseEl));

        Assert.True(result.IsValid, result.Error);
        var mappedRole = Assert.Single(result.MappedRoles);
        Assert.Equal(expectedRole, mappedRole);
    }

    [Fact]
    public void SamlEntraMapping_MultiGroupUnion_CombinesRolesAndDeduplicatesPermissions()
    {
        using var cert = CreateSelfSignedIdpCert();
        var sp = CreateSamlSp(cert, requireMappedRole: true);
        var req = sp.CreateAuthnRequest();

        var responseEl = BuildSignedSamlResponse(
            cert,
            req.RequestId,
            attributeName: "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
            claimValues: [AnalystGroupGuid, OperatorGroupGuid, "NineLives.SoarAutomation", "unmapped-group-guid"]);

        var result = sp.ValidateSamlResponse(EncodeBase64(responseEl));

        Assert.True(result.IsValid, result.Error);
        Assert.Equal(3, result.MappedRoles.Count);
        Assert.Contains(NineLivesRoles.SocAnalyst, result.MappedRoles);
        Assert.Contains(NineLivesRoles.DetonationOperator, result.MappedRoles);
        Assert.Contains(NineLivesRoles.SoarAutomation, result.MappedRoles);

        var resolvedPerms = NineLivesRbacPolicy.ResolvePermissions(result.MappedRoles);
        Assert.Contains(NineLivesPermissions.CasesCreate, resolvedPerms);
        Assert.Contains(NineLivesPermissions.ChambersAccess, resolvedPerms);
        Assert.Contains(NineLivesPermissions.AuditExport, resolvedPerms);
        Assert.Contains(NineLivesPermissions.SentinelIngest, resolvedPerms);
        Assert.DoesNotContain(NineLivesPermissions.AdminRbacRead, resolvedPerms);

        // Verify sorted and deduplicated
        var sortedCopy = resolvedPerms.OrderBy(p => p, StringComparer.Ordinal).ToList();
        Assert.Equal(sortedCopy, resolvedPerms);
        Assert.Equal(resolvedPerms.Count, resolvedPerms.Distinct(StringComparer.Ordinal).Count());
    }

    /// <summary>The person learns whom to ask, and the administrator what to change.</summary>
    [Theory]
    [InlineData("http://schemas.microsoft.com/ws/2008/06/identity/claims/groups", "00000000-0000-0000-0000-000000000000",
        "None of its groups and roles is mapped: 00000000-0000-0000-0000-000000000000")]
    [InlineData("http://schemas.microsoft.com/claims/groups.link", "https://graph.windows.net/t/users/u/getMemberObjects",
        "Entra ID has left out its groups, because there are more than 150. Choose \"Groups assigned to the application\" for the group claim, or use app roles.")]
    [InlineData("http://schemas.microsoft.com/identity/claims/tenantid", "t", "The identity provider sent no groups or roles for it.")]
    public void SamlEntraMapping_RequireMappedRoleTrue_FailsClosedForUnmappedUser(string attribute, string value, string why)
    {
        using var cert = CreateSelfSignedIdpCert();
        var sp = CreateSamlSp(cert, requireMappedRole: true);

        var result = sp.ValidateSamlResponse(EncodeBase64(BuildSignedSamlResponse(cert, sp.CreateAuthnRequest().RequestId, attribute, [value])));

        Assert.False(result.IsValid);
        Assert.Equal("This account has no NineLives role. Ask an administrator to add it to a NineLives group.", result.Error);
        Assert.Equal($"entra-user@contoso.com has no NineLives role. {why}", result.Detail);
    }

    [Fact]
    public void SamlEntraMapping_RequireMappedRoleFalse_FallsBackToDefaultRole()
    {
        using var cert = CreateSelfSignedIdpCert();
        var sp = CreateSamlSp(cert, requireMappedRole: false);
        var req = sp.CreateAuthnRequest();

        var responseEl = BuildSignedSamlResponse(
            cert,
            req.RequestId,
            attributeName: "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
            claimValues: ["unmapped-group"]);

        var result = sp.ValidateSamlResponse(EncodeBase64(responseEl));

        Assert.True(result.IsValid, result.Error);
        var role = Assert.Single(result.MappedRoles);
        Assert.Equal(NineLivesRoles.SocViewer, role);
    }

    // =========================================================================
    // 3. Zero-Leak Unauthenticated /auth/status & /healthz Tests
    // =========================================================================

    [Fact]
    public async Task ZeroLeakUnauthenticated_AuthStatusAndHealthz_HideIdpAndActiveChambers()
    {
        // Launch an active chamber as DetonationOperator first
        using var operatorClient = await CreateAuthenticatedClientAsync("op-leak-test@corp.local", [NineLivesRoles.DetonationOperator]);
        var chamber = await LaunchChamberAsync(operatorClient, DetonationChamber.WithoutCase);

        try
        {
            // Unauthenticated probe must see zero IdP entity ID, empty permissions, and 0 active chambers
            using var anonClient = CreateClient();

            using var statusResp = await anonClient.GetAsync("/api/v1/auth/status");
            Assert.Equal(HttpStatusCode.OK, statusResp.StatusCode);
            var anonStatus = await statusResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.SamlStatusResponse);
            Assert.NotNull(anonStatus);
            Assert.False(anonStatus!.Authenticated);
            Assert.Null(anonStatus.Principal);
            Assert.Null(anonStatus.IdpEntityId);
            Assert.True(anonStatus.DevBootstrapEnabled);
            Assert.NotNull(anonStatus.Permissions);
            Assert.Empty(anonStatus.Permissions!);

            using var healthResp = await anonClient.GetAsync("/healthz");
            Assert.Equal(HttpStatusCode.OK, healthResp.StatusCode);
            var anonHealth = await healthResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.HealthStatusResponse);
            Assert.NotNull(anonHealth);
            Assert.Equal(0, anonHealth!.ActiveChambers);

            // Authenticated session sees full IdP metadata, permissions, and live active chamber count
            using var authStatusResp = await operatorClient.GetAsync("/api/v1/auth/status");
            Assert.Equal(HttpStatusCode.OK, authStatusResp.StatusCode);
            var authStatus = await authStatusResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.SamlStatusResponse);
            Assert.NotNull(authStatus);
            Assert.True(authStatus!.Authenticated);
            Assert.NotNull(authStatus.Principal);
            Assert.Equal(ConfiguredIdpEntityId, authStatus.IdpEntityId);
            Assert.Contains(NineLivesPermissions.ChambersLaunch, authStatus.Permissions!);
            Assert.Contains(NineLivesPermissions.ChambersAccess, authStatus.Permissions!);

            using var authHealthResp = await operatorClient.GetAsync("/healthz");
            Assert.Equal(HttpStatusCode.OK, authHealthResp.StatusCode);
            var authHealth = await authHealthResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.HealthStatusResponse);
            Assert.NotNull(authHealth);
            Assert.True(authHealth!.ActiveChambers >= 1);
        }
        finally
        {
            await operatorClient.PostAsJsonAsync(
                $"/api/v1/chambers/{chamber.ChamberId}/burn",
                new BurnChamberRequest("Cleanup zero-leak test"),
                NineLivesJsonContext.Default.BurnChamberRequest);
        }
    }

    // =========================================================================
    // 4. Full HTTP RBAC Enforcement Matrix Across All 5 Roles
    // =========================================================================

    [Fact]
    public async Task RbacEndpoints_MeAndMatrix_EnforceAuthenticationAndPlatformAdminOnly()
    {
        using var anonClient = CreateClient();
        using (var unauthMe = await anonClient.GetAsync("/api/v1/rbac/me"))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, unauthMe.StatusCode);
        }
        using (var unauthMatrix = await anonClient.GetAsync("/api/v1/rbac/matrix"))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, unauthMatrix.StatusCode);
        }

        // Non-admin roles can call /rbac/me but get 403 on /rbac/matrix
        foreach (var role in new[]
        {
            NineLivesRoles.SocViewer,
            NineLivesRoles.SocAnalyst,
            NineLivesRoles.DetonationOperator,
            NineLivesRoles.SoarAutomation
        })
        {
            using var client = await CreateAuthenticatedClientAsync($"{role.ToLowerInvariant()}@corp.local", [role]);

            using var meResp = await client.GetAsync("/api/v1/rbac/me");
            Assert.Equal(HttpStatusCode.OK, meResp.StatusCode);
            var me = await meResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.RbacMeResponse);
            Assert.NotNull(me);
            Assert.Equal(NineLivesRbacPolicy.ResolvePermissions([role]), me!.Permissions);

            using var matrixResp = await client.GetAsync("/api/v1/rbac/matrix");
            Assert.Equal(HttpStatusCode.Forbidden, matrixResp.StatusCode);
        }

        // PlatformAdmin gets full RBAC matrix including GroupToRoleMap and RequireMappedRole
        using var adminClient = await CreateAuthenticatedClientAsync("admin@corp.local", [NineLivesRoles.PlatformAdmin]);
        using var adminMatrixResp = await adminClient.GetAsync("/api/v1/rbac/matrix");
        Assert.Equal(HttpStatusCode.OK, adminMatrixResp.StatusCode);

        var matrix = await adminMatrixResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.RbacMatrixResponse);
        Assert.NotNull(matrix);
        Assert.True(matrix!.RequireMappedRole);
        Assert.Equal("NineLives.", matrix.AppRolePrefix);
        Assert.Equal(5, matrix.Roles.Count);
        Assert.Equal(NineLivesRoles.DetonationOperator, matrix.GroupToRoleMap[OperatorGroupGuid]);
    }

    [Fact]
    public async Task FullHttpRbacMatrix_EnforcesExactPermissionsAcrossAllFiveRoles()
    {
        using var viewerClient = await CreateAuthenticatedClientAsync("viewer@corp.local", [NineLivesRoles.SocViewer]);
        using var analystClient = await CreateAuthenticatedClientAsync("analyst@corp.local", [NineLivesRoles.SocAnalyst]);
        using var operatorClient = await CreateAuthenticatedClientAsync("operator@corp.local", [NineLivesRoles.DetonationOperator]);
        using var soarClient = await CreateAuthenticatedClientAsync("soar@corp.local", [NineLivesRoles.SoarAutomation]);
        using var adminClient = await CreateAuthenticatedClientAsync("admin@corp.local", [NineLivesRoles.PlatformAdmin]);

        var allClients = new (string Role, HttpClient Client)[]
        {
            (NineLivesRoles.SocViewer, viewerClient),
            (NineLivesRoles.SocAnalyst, analystClient),
            (NineLivesRoles.DetonationOperator, operatorClient),
            (NineLivesRoles.SoarAutomation, soarClient),
            (NineLivesRoles.PlatformAdmin, adminClient)
        };

        // 1. Read endpoints: all 5 roles allowed (200)
        foreach (var (_, client) in allClients)
        {
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/cases")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/chambers")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/audit")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/audit/verify")).StatusCode);
        }

        // 2. POST /api/v1/cases (LaunchDetonationChamber = false): SocViewer -> 403; SocAnalyst+ -> 201
        var triageCaseReq = new CreateCaseRequest(
            Title: "RBAC Matrix Case",
            RawInput: "198.51.100.42",
            TargetUrl: null,
            Severity: "Medium",
            RunCyberbro: false,
            RunPhishingInspection: false,
            LaunchDetonationChamber: false);

        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.PostAsJsonAsync("/api/v1/cases", triageCaseReq, NineLivesJsonContext.Default.CreateCaseRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await analystClient.PostAsJsonAsync("/api/v1/cases", triageCaseReq, NineLivesJsonContext.Default.CreateCaseRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await operatorClient.PostAsJsonAsync("/api/v1/cases", triageCaseReq, NineLivesJsonContext.Default.CreateCaseRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await soarClient.PostAsJsonAsync("/api/v1/cases", triageCaseReq, NineLivesJsonContext.Default.CreateCaseRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await adminClient.PostAsJsonAsync("/api/v1/cases", triageCaseReq, NineLivesJsonContext.Default.CreateCaseRequest)).StatusCode);

        // 3. POST /api/v1/cases (LaunchDetonationChamber = true): SocViewer & SocAnalyst -> 403; Operator/Soar/Admin -> 201
        var detonateCaseReq = new CreateCaseRequest(
            Title: "RBAC Matrix Detonation Case",
            RawInput: null,
            TargetUrl: "https://1.1.1.1/login",
            Severity: "High",
            RunCyberbro: false,
            RunPhishingInspection: false,
            LaunchDetonationChamber: true);

        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.PostAsJsonAsync("/api/v1/cases", detonateCaseReq, NineLivesJsonContext.Default.CreateCaseRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await analystClient.PostAsJsonAsync("/api/v1/cases", detonateCaseReq, NineLivesJsonContext.Default.CreateCaseRequest)).StatusCode);

        using var opDetonateResp = await operatorClient.PostAsJsonAsync("/api/v1/cases", detonateCaseReq, NineLivesJsonContext.Default.CreateCaseRequest);
        Assert.Equal(HttpStatusCode.Created, opDetonateResp.StatusCode);
        var opCase = await opDetonateResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase);
        Assert.NotNull(opCase);
        Assert.NotEmpty(opCase!.Chambers);
        var liveChamberId = opCase.Chambers[0].ChamberId;

        // 4. POST /api/v1/chambers/launch: SocViewer & SocAnalyst -> 403; Operator, Soar, Admin -> 201
        var launchReq = new LaunchChamberRequest(opCase.CaseId, "https://1.1.1.1/test", null, NekoBrowserProfile.Firefox, 10);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.PostAsJsonAsync("/api/v1/chambers/launch", launchReq, NineLivesJsonContext.Default.LaunchChamberRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await analystClient.PostAsJsonAsync("/api/v1/chambers/launch", launchReq, NineLivesJsonContext.Default.LaunchChamberRequest)).StatusCode);

        using var soarLaunchResp = await soarClient.PostAsJsonAsync("/api/v1/chambers/launch", launchReq, NineLivesJsonContext.Default.LaunchChamberRequest);
        Assert.Equal(HttpStatusCode.Created, soarLaunchResp.StatusCode);
        var soarChamber = await soarLaunchResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber);
        Assert.NotNull(soarChamber);

        // 5. POST /api/v1/chambers/{id}/token: SocViewer, SocAnalyst, SoarAutomation -> 403; DetonationOperator, PlatformAdmin -> 200
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.PostAsync($"/api/v1/chambers/{liveChamberId}/token", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await analystClient.PostAsync($"/api/v1/chambers/{liveChamberId}/token", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await soarClient.PostAsync($"/api/v1/chambers/{liveChamberId}/token", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await operatorClient.PostAsync($"/api/v1/chambers/{liveChamberId}/token", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await adminClient.PostAsync($"/api/v1/chambers/{liveChamberId}/token", null)).StatusCode);

        // 5b. Admin Quarantine & Release controls: PlatformAdmin ONLY; quarantine locks /token (423) and /authorize (403)
        var quarantineReq = new QuarantineChamberRequest("RBAC quarantine check", TerminateUpstreamSession: false);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.PostAsJsonAsync($"/api/v1/chambers/{liveChamberId}/quarantine", quarantineReq, NineLivesJsonContext.Default.QuarantineChamberRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await analystClient.PostAsJsonAsync($"/api/v1/chambers/{liveChamberId}/quarantine", quarantineReq, NineLivesJsonContext.Default.QuarantineChamberRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await operatorClient.PostAsJsonAsync($"/api/v1/chambers/{liveChamberId}/quarantine", quarantineReq, NineLivesJsonContext.Default.QuarantineChamberRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await soarClient.PostAsJsonAsync($"/api/v1/chambers/{liveChamberId}/quarantine", quarantineReq, NineLivesJsonContext.Default.QuarantineChamberRequest)).StatusCode);

        using var adminQuarantineResp = await adminClient.PostAsJsonAsync($"/api/v1/chambers/{liveChamberId}/quarantine", quarantineReq, NineLivesJsonContext.Default.QuarantineChamberRequest);
        Assert.Equal(HttpStatusCode.OK, adminQuarantineResp.StatusCode);
        var quarantinedChamber = await adminQuarantineResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber);
        Assert.Equal(ChamberStatus.Quarantined, quarantinedChamber!.Status);

        // Quarantined workspace rejects token issuance (423 Locked) and /authorize (403 Forbidden)
        Assert.Equal(HttpStatusCode.Locked, (await operatorClient.PostAsync($"/api/v1/chambers/{liveChamberId}/token", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await operatorClient.GetAsync($"/api/v1/chambers/{liveChamberId}/authorize")).StatusCode);

        // Non-admins cannot release; PlatformAdmin can release back to Running
        var releaseReq = new ReleaseChamberRequest("RBAC release check");
        Assert.Equal(HttpStatusCode.Forbidden, (await operatorClient.PostAsJsonAsync($"/api/v1/chambers/{liveChamberId}/release", releaseReq, NineLivesJsonContext.Default.ReleaseChamberRequest)).StatusCode);
        using var adminReleaseResp = await adminClient.PostAsJsonAsync($"/api/v1/chambers/{liveChamberId}/release", releaseReq, NineLivesJsonContext.Default.ReleaseChamberRequest);
        Assert.Equal(HttpStatusCode.OK, adminReleaseResp.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await operatorClient.PostAsync($"/api/v1/chambers/{liveChamberId}/token", null)).StatusCode);

        // 6. POST /api/v1/chambers/{id}/burn: SocViewer & SocAnalyst -> 403; Operator, Soar, Admin -> 200
        var burnReq = new BurnChamberRequest("RBAC matrix burn check");
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.PostAsJsonAsync($"/api/v1/chambers/{liveChamberId}/burn", burnReq, NineLivesJsonContext.Default.BurnChamberRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await analystClient.PostAsJsonAsync($"/api/v1/chambers/{liveChamberId}/burn", burnReq, NineLivesJsonContext.Default.BurnChamberRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await operatorClient.PostAsJsonAsync($"/api/v1/chambers/{liveChamberId}/burn", burnReq, NineLivesJsonContext.Default.BurnChamberRequest)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await soarClient.PostAsJsonAsync($"/api/v1/chambers/{soarChamber!.ChamberId}/burn", burnReq, NineLivesJsonContext.Default.BurnChamberRequest)).StatusCode);

        // 7. GET /api/v1/audit/export/cef: SoarAutomation -> 403; SocViewer, SocAnalyst, DetonationOperator, PlatformAdmin -> 200
        Assert.Equal(HttpStatusCode.OK, (await viewerClient.GetAsync("/api/v1/audit/export/cef")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await soarClient.GetAsync("/api/v1/audit/export/cef")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await analystClient.GetAsync("/api/v1/audit/export/cef")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await operatorClient.GetAsync("/api/v1/audit/export/cef")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await adminClient.GetAsync("/api/v1/audit/export/cef")).StatusCode);

        // 8. POST /api/v1/sentinel/incidents/ingest (without HMAC): Viewer, Analyst, Operator -> 403; SoarAutomation & PlatformAdmin -> 200
        var sentinelPayload = new SentinelIncidentWebhookPayload(
            IncidentId: "inc-rbac-01",
            IncidentNumber: 42,
            Title: "RBAC Sentinel Ingest Test",
            Description: "Test 198.51.100.7",
            Severity: "Medium",
            SubscriptionId: null,
            ResourceGroupName: null,
            WorkspaceName: null,
            Entities: null,
            AutoLaunchDetonation: false,
            WriteBackToSentinel: false);

        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.PostAsJsonAsync("/api/v1/sentinel/incidents/ingest", sentinelPayload, NineLivesJsonContext.Default.SentinelIncidentWebhookPayload)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await analystClient.PostAsJsonAsync("/api/v1/sentinel/incidents/ingest", sentinelPayload, NineLivesJsonContext.Default.SentinelIncidentWebhookPayload)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await operatorClient.PostAsJsonAsync("/api/v1/sentinel/incidents/ingest", sentinelPayload, NineLivesJsonContext.Default.SentinelIncidentWebhookPayload)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await soarClient.PostAsJsonAsync("/api/v1/sentinel/incidents/ingest", sentinelPayload, NineLivesJsonContext.Default.SentinelIncidentWebhookPayload)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await adminClient.PostAsJsonAsync("/api/v1/sentinel/incidents/ingest", sentinelPayload, NineLivesJsonContext.Default.SentinelIncidentWebhookPayload)).StatusCode);

        // 9. POST /api/v1/audit/ship-sentinel: PlatformAdmin ONLY
        Assert.Equal(HttpStatusCode.Forbidden, (await viewerClient.PostAsync("/api/v1/audit/ship-sentinel", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await analystClient.PostAsync("/api/v1/audit/ship-sentinel", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await operatorClient.PostAsync("/api/v1/audit/ship-sentinel", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await soarClient.PostAsync("/api/v1/audit/ship-sentinel", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await adminClient.PostAsync("/api/v1/audit/ship-sentinel", null)).StatusCode);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private HttpClient CreateClient() =>
        _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            HandleCookies = false,
            AllowAutoRedirect = false
        });

    private async Task<HttpClient> CreateAuthenticatedClientAsync(string email, IReadOnlyList<string> roles)
    {
        var client = CreateClient();
        using var resp = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login",
            new DevLoginRequest(email, email, roles),
            NineLivesJsonContext.Default.DevLoginRequest);
        resp.EnsureSuccessStatusCode();

        var body = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString);
        Assert.NotNull(body);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", body!["token"]);
        return client;
    }

    private static async Task<DetonationChamber> LaunchChamberAsync(HttpClient client, string caseId)
    {
        using var resp = await client.PostAsJsonAsync(
            "/api/v1/chambers/launch",
            new LaunchChamberRequest(caseId, "https://1.1.1.1/login", null, NekoBrowserProfile.Firefox, 10),
            NineLivesJsonContext.Default.LaunchChamberRequest);
        resp.EnsureSuccessStatusCode();
        var chamber = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber);
        Assert.NotNull(chamber);
        return chamber!;
    }

    private static X509Certificate2 CreateSelfSignedIdpCert()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest(
            "CN=NineLives Entra Test IdP",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        return req.CreateSelfSigned(now.AddHours(-1), now.AddHours(24));
    }

    private static Saml2ServiceProvider CreateSamlSp(X509Certificate2 idpCert, bool requireMappedRole)
    {
        var opts = new Saml2Options
        {
            Enabled = true,
            EntityId = SpEntityId,
            AssertionConsumerServiceUrl = SpAcsUrl,
            SingleLogoutUrl = SpSloUrl,
            IdpEntityId = ConfiguredIdpEntityId,
            IdpSsoUrl = ConfiguredIdpSsoUrl,
            IdpSigningCertificatesPem = [idpCert.ExportCertificatePem()],
            ClockSkewSeconds = 120,
            AllowIdpInitiated = false,
            RequireMappedRole = requireMappedRole,
            AppRolePrefix = "NineLives.",
            DefaultRole = NineLivesRoles.SocViewer,
            GroupToRoleMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [ViewerGroupGuid] = NineLivesRoles.SocViewer,
                [AnalystGroupGuid] = NineLivesRoles.SocAnalyst,
                [OperatorGroupGuid] = NineLivesRoles.DetonationOperator,
                [AdminGroupGuid] = NineLivesRoles.PlatformAdmin
            }
        };

        return new Saml2ServiceProvider(
            Options.Create(opts),
            NullLogger<Saml2ServiceProvider>.Instance);
    }

    private static XElement BuildSignedSamlResponse(
        X509Certificate2 signingCert,
        string inResponseTo,
        string attributeName,
        IReadOnlyList<string> claimValues)
    {
        var now = DateTimeOffset.UtcNow;
        var issueInstant = now.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        var notBefore = now.AddMinutes(-1).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        var notOnOrAfter = now.AddMinutes(5).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

        var saml = Saml2ServiceProvider.SamlNamespace;
        var samlp = Saml2ServiceProvider.SamlpNamespace;

        var claimAttr = new XElement(saml + "Attribute", new XAttribute("Name", attributeName));
        foreach (var val in claimValues)
        {
            claimAttr.Add(new XElement(saml + "AttributeValue", val));
        }

        var assertionEl = new XElement(
            saml + "Assertion",
            new XAttribute("ID", "_assert_" + Guid.NewGuid().ToString("N")),
            new XAttribute("Version", "2.0"),
            new XAttribute("IssueInstant", issueInstant),
            new XElement(saml + "Issuer", ConfiguredIdpEntityId),
            new XElement(
                saml + "Subject",
                new XElement(
                    saml + "NameID",
                    new XAttribute("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"),
                    "entra-user@contoso.com"),
                new XElement(
                    saml + "SubjectConfirmation",
                    new XAttribute("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer"),
                    new XElement(
                        saml + "SubjectConfirmationData",
                        new XAttribute("Recipient", SpAcsUrl),
                        new XAttribute("NotOnOrAfter", notOnOrAfter),
                        new XAttribute("InResponseTo", inResponseTo)))),
            new XElement(
                saml + "Conditions",
                new XAttribute("NotBefore", notBefore),
                new XAttribute("NotOnOrAfter", notOnOrAfter),
                new XElement(
                    saml + "AudienceRestriction",
                    new XElement(saml + "Audience", SpEntityId))),
            new XElement(
                saml + "AttributeStatement",
                new XElement(
                    saml + "Attribute",
                    new XAttribute("Name", "http://schemas.microsoft.com/identity/claims/displayname"),
                    new XElement(saml + "AttributeValue", "Entra Analyst")),
                new XElement(
                    saml + "Attribute",
                    new XAttribute("Name", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"),
                    new XElement(saml + "AttributeValue", "entra-user@contoso.com")),
                claimAttr));

        var responseEl = new XElement(
            samlp + "Response",
            new XAttribute(XNamespace.Xmlns + "samlp", samlp.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "saml", saml.NamespaceName),
            new XAttribute("ID", "_resp_" + Guid.NewGuid().ToString("N")),
            new XAttribute("Version", "2.0"),
            new XAttribute("IssueInstant", issueInstant),
            new XAttribute("Destination", SpAcsUrl),
            new XAttribute("InResponseTo", inResponseTo),
            new XElement(saml + "Issuer", ConfiguredIdpEntityId),
            new XElement(
                samlp + "Status",
                new XElement(
                    samlp + "StatusCode",
                    new XAttribute("Value", "urn:oasis:names:tc:SAML:2.0:status:Success"))),
            assertionEl);

        XmlDsigVerifier.SignElement(responseEl.Element(saml + "Assertion")!, signingCert);
        return responseEl;
    }

    private static string EncodeBase64(XElement element) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(element.ToString(SaveOptions.DisableFormatting)));

    public sealed class RbacApiFactory : WebApplicationFactory<Program>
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
                    ["Security:EnableDevBootstrapAuth"] = "true",
                    ["Security:RequireHttpsCookies"] = "false",
                    ["Security:SessionCookieName"] = "ninelives_rbac_test_session",
                    ["Security:RateLimitRequestsPerMinute"] = "2000",
                    ["Saml2:Enabled"] = "true",
                    ["Saml2:IdpEntityId"] = ConfiguredIdpEntityId,
                    ["Saml2:IdpSsoUrl"] = ConfiguredIdpSsoUrl,
                    ["Saml2:RequireMappedRole"] = "true",
                    ["Saml2:AppRolePrefix"] = "NineLives.",
                    [$"Saml2:GroupToRoleMap:{ViewerGroupGuid}"] = NineLivesRoles.SocViewer,
                    [$"Saml2:GroupToRoleMap:{AnalystGroupGuid}"] = NineLivesRoles.SocAnalyst,
                    [$"Saml2:GroupToRoleMap:{OperatorGroupGuid}"] = NineLivesRoles.DetonationOperator,
                    [$"Saml2:GroupToRoleMap:{AdminGroupGuid}"] = NineLivesRoles.PlatformAdmin
                });
            });
        }
    }
}
