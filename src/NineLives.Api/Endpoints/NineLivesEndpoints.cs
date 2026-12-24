using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Orchestrator.Export;
using NineLives.Security.Logging;
using NineLives.Security.Middleware;

namespace NineLives.Api.Endpoints;

public static class NineLivesEndpoints
{
    private static readonly DateTimeOffset StartedAtUtc = DateTimeOffset.UtcNow;

    // A full ledger scan grows with history, so probes and scrapes share one result for this long.
    private static readonly TimeSpan ProbeVerificationMaxAge = TimeSpan.FromSeconds(30);

    public static void MapNineLivesEndpoints(this WebApplication app)
    {
        MapHealthAndMetrics(app);
        MapSamlAndAuth(app);
        MapRbacEndpoints(app);
        MapCasesAndAnalysis(app);
        MapDetonationChambers(app);
        MapDefender(app);
        MapSentinelSoar(app);
        MapAuditEndpoints(app);
        MapCyberbroLiveProxy(app);
    }

    private static void MapHealthAndMetrics(WebApplication app)
    {
        app.MapGet("/healthz", async (
            HttpContext http,
            IAuditAndCaseStore store,
            IOptions<CyberbroOptions> cyberbroOptions,
            IOptions<Saml2Options> samlOptions,
            IOptions<SentinelOptions> sentinelOptions,
            IOptions<KasmOptions> kasmOptions,
            IDefenderClient defender,
            CancellationToken ct) =>
        {
            var activeChambersCount = http.GetPrincipal() is not null
                ? (int)(await store.GetStatisticsAsync(ct)).ActiveChambers
                : 0;

            var response = new HealthStatusResponse(
                Service: "NineLives Cyber SOAR",
                Version: BuildInfo.Version,
                Runtime: $".NET {Environment.Version}",
                IsNativeAot: !RuntimeFeature.IsDynamicCodeSupported,
                Status: "Healthy",
                ActiveChambers: activeChambersCount,
                CyberbroConfigured: cyberbroOptions.Value.Enabled,
                SamlEnabled: samlOptions.Value.Enabled,
                SentinelConfigured: sentinelOptions.Value.Enabled,
                TimestampUtc: DateTimeOffset.UtcNow,
                DetonationProvider: kasmOptions.Value.Enabled ? "KasmCE" : "NekoDocker",
                DefenderEnabled: defender.IsEnabled);

            return Results.Ok(response);
        });

        app.MapGet("/readyz", async (IAuditAndCaseStore store, CancellationToken ct) =>
        {
            var verification = await store.GetRecentAuditVerificationAsync(ProbeVerificationMaxAge, ct);
            if (!verification.IsValid)
            {
                return Results.Json(
                    new ErrorResponse("AuditChainCompromised", verification.FailureReason ?? "Audit ledger integrity check failed."),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status503ServiceUnavailable);
            }

            return Results.Ok(verification);
        });

        app.MapGet("/metrics", async (
            HttpContext http,
            IAuditAndCaseStore store,
            IOptions<NineLivesSecurityOptions> securityOptions,
            ISentinelSoarClient sentinelClient,
            CancellationToken ct) =>
        {
            if (securityOptions.Value.RequireAuthForMetrics &&
                RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AuditRead))
            {
                return errorResult!;
            }

            var statistics = await store.GetStatisticsAsync(ct);
            var verification = await store.GetRecentAuditVerificationAsync(ProbeVerificationMaxAge, ct);
            var uptimeSeconds = (DateTimeOffset.UtcNow - StartedAtUtc).TotalSeconds;
            var isAot = !RuntimeFeature.IsDynamicCodeSupported ? 1 : 0;

            var sb = new StringBuilder(512);
            sb.AppendLine("# HELP ninelives_active_chambers Current number of active ephemeral detonation chambers.");
            sb.AppendLine("# TYPE ninelives_active_chambers gauge");
            sb.Append("ninelives_active_chambers ").AppendLine(statistics.ActiveChambers.ToString(CultureInfo.InvariantCulture));
            sb.AppendLine("# HELP ninelives_quarantined_chambers Current number of administrator-quarantined workspaces.");
            sb.AppendLine("# TYPE ninelives_quarantined_chambers gauge");
            sb.Append("ninelives_quarantined_chambers ").AppendLine(statistics.QuarantinedChambers.ToString(CultureInfo.InvariantCulture));
            sb.AppendLine("# HELP ninelives_total_chambers Total detonation chambers provisioned.");
            sb.AppendLine("# TYPE ninelives_total_chambers counter");
            sb.Append("ninelives_total_chambers ").AppendLine(statistics.TotalChambers.ToString(CultureInfo.InvariantCulture));
            sb.AppendLine("# HELP ninelives_total_cases Total investigation cases stored.");
            sb.AppendLine("# TYPE ninelives_total_cases gauge");
            sb.Append("ninelives_total_cases ").AppendLine(statistics.TotalCases.ToString(CultureInfo.InvariantCulture));
            sb.AppendLine("# HELP ninelives_audit_entries_total Total immutable audit ledger entries.");
            sb.AppendLine("# TYPE ninelives_audit_entries_total counter");
            sb.Append("ninelives_audit_entries_total ").AppendLine(verification.TotalEntries.ToString(CultureInfo.InvariantCulture));
            sb.AppendLine("# HELP ninelives_audit_chain_valid 1 if the SHA-256 audit hash chain is intact, 0 if tampered.");
            sb.AppendLine("# TYPE ninelives_audit_chain_valid gauge");
            sb.Append("ninelives_audit_chain_valid ").AppendLine(verification.IsValid ? "1" : "0");
            AppendGauge(sb, "ninelives_terminating_chambers", "Sessions whose upstream teardown has not been confirmed yet.", statistics.TerminatingChambers);
            AppendGauge(sb, "ninelives_active_cases", "Cases that are not closed.", statistics.ActiveCases);
            AppendGauge(sb, "ninelives_unassigned_cases", "Cases that are neither closed nor assigned.", statistics.UnassignedCases);
            if (sentinelClient.CanShipAudit)
            {
                var pending = Math.Max(0, verification.TotalEntries - await store.GetAuditShippingPositionAsync(ct));
                AppendGauge(sb, "ninelives_audit_unshipped_entries", "Audit entries Sentinel has not accepted yet.", pending);
            }

            sb.AppendLine("# HELP ninelives_native_aot 1 if running as a compiled .NET Native AOT binary.");
            sb.AppendLine("# TYPE ninelives_native_aot gauge");
            sb.Append("ninelives_native_aot ").AppendLine(isAot.ToString(CultureInfo.InvariantCulture));
            sb.AppendLine("# HELP ninelives_uptime_seconds Process uptime in seconds.");
            sb.AppendLine("# TYPE ninelives_uptime_seconds gauge");
            sb.Append("ninelives_uptime_seconds ").AppendLine(uptimeSeconds.ToString("F2", CultureInfo.InvariantCulture));

            return Results.Text(sb.ToString(), "text/plain; version=0.0.4; charset=utf-8");
        });
    }

    private static void AppendGauge(StringBuilder sb, string name, string help, long value) =>
        sb.Append("# HELP ").Append(name).Append(' ').AppendLine(help)
            .Append("# TYPE ").Append(name).AppendLine(" gauge")
            .Append(name).Append(' ').AppendLine(value.ToString(CultureInfo.InvariantCulture));

    private static void MapSamlAndAuth(WebApplication app)
    {
        app.MapGet("/saml/metadata", HandleSamlMetadata);
        app.MapGet("/api/auth/saml/metadata", HandleSamlMetadata);

        app.MapGet("/saml/login", HandleSamlLogin);
        app.MapGet("/api/auth/saml/login", HandleSamlLogin);

        app.MapPost("/saml/acs", HandleSamlAcs);
        app.MapPost("/api/auth/saml/acs", HandleSamlAcs);

        app.MapMethods("/saml/slo", ["GET", "POST"], HandleSamlSlo);
        app.MapMethods("/api/auth/saml/slo", ["GET", "POST"], HandleSamlSlo);

        app.MapGet("/api/v1/auth/status", (
            HttpContext http,
            IOptions<Saml2Options> samlOptions,
            IOptions<NineLivesSecurityOptions> securityOptions) =>
        {
            var opts = samlOptions.Value;
            var secOpts = securityOptions.Value;
            var principal = http.GetPrincipal();

            if (principal is null)
            {
                return Results.Ok(new SamlStatusResponse(
                    Enabled: opts.Enabled,
                    EntityId: opts.EntityId,
                    AcsUrl: opts.AssertionConsumerServiceUrl,
                    MetadataUrl: "/saml/metadata",
                    IdpEntityId: null,
                    Authenticated: false,
                    Principal: null,
                    DevBootstrapEnabled: secOpts.EnableDevBootstrapAuth,
                    Permissions: []));
            }

            return Results.Ok(new SamlStatusResponse(
                Enabled: opts.Enabled,
                EntityId: opts.EntityId,
                AcsUrl: opts.AssertionConsumerServiceUrl,
                MetadataUrl: "/saml/metadata",
                IdpEntityId: string.IsNullOrWhiteSpace(opts.IdpEntityId) ? null : opts.IdpEntityId,
                Authenticated: true,
                Principal: principal,
                DevBootstrapEnabled: secOpts.EnableDevBootstrapAuth,
                Permissions: NineLivesRbacPolicy.ResolvePermissions(principal.Roles)));
        });

        app.MapPost("/api/v1/auth/dev-login", async (
            HttpContext http,
            DevLoginRequest request,
            ISessionTokenService sessionService,
            IOptions<NineLivesSecurityOptions> securityOptions,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            var secOpts = securityOptions.Value;
            if (!secOpts.EnableDevBootstrapAuth)
            {
                return Results.Json(
                    new ErrorResponse("Forbidden", "Developer bootstrap authentication is disabled in this environment."),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status403Forbidden);
            }

            if (string.IsNullOrWhiteSpace(request.Email))
            {
                return Results.Json(
                    new ErrorResponse("ValidationError", "Email is required."),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status400BadRequest);
            }

            var roles = request.Roles is { Count: > 0 }
                ? request.Roles.Where(r => NineLivesRoles.All.Contains(r, StringComparer.OrdinalIgnoreCase)).ToList()
                : new List<string> { NineLivesRoles.PlatformAdmin };

            if (roles.Count == 0)
            {
                roles.Add(NineLivesRoles.SocViewer);
            }

            var now = DateTimeOffset.UtcNow;
            var expiresAt = now.AddMinutes(Math.Clamp(secOpts.SessionTtlMinutes, 5, 1440));
            var principal = new AuthenticatedPrincipal(
                Subject: request.Email.Trim(),
                DisplayName: string.IsNullOrWhiteSpace(request.DisplayName) ? request.Email.Trim() : request.DisplayName.Trim(),
                Email: request.Email.Trim(),
                Roles: roles,
                AuthMethod: "DevBootstrap",
                SessionId: $"dev-{Guid.NewGuid():N}"[..16],
                IssuedAtUtc: now,
                ExpiresAtUtc: expiresAt);

            var token = sessionService.IssueSessionToken(principal);
            AppendSessionCookie(http, secOpts, token, expiresAt);

            await store.AppendAuditAsync(
                actor: principal.Email,
                actorRole: principal.PrimaryRole,
                authMethod: "DevBootstrap",
                sourceIp: http.GetClientIp(),
                action: "auth.dev_login",
                resourceType: "Session",
                resourceId: principal.SessionId,
                outcome: "Success",
                detailsJson: "{}",
                ct: ct);

            return Results.Ok(new Dictionary<string, string>
            {
                ["token"] = token,
                ["sessionId"] = principal.SessionId,
                ["subject"] = principal.Subject,
                ["role"] = principal.PrimaryRole
            });
        });

        app.MapPost("/api/v1/auth/logout", async (
            HttpContext http,
            IOptions<NineLivesSecurityOptions> securityOptions,
            IAuditAndCaseStore store,
            ISessionRevocationStore revocations,
            CancellationToken ct) =>
        {
            var principal = http.GetPrincipal();
            await EndSessionAsync(http, principal, securityOptions.Value, revocations, ct);

            await store.AppendAuditAsync(
                actor: principal?.Email ?? "anonymous",
                actorRole: principal?.PrimaryRole ?? "None",
                authMethod: principal?.AuthMethod ?? "None",
                sourceIp: http.GetClientIp(),
                action: "auth.logout",
                resourceType: "Session",
                resourceId: principal?.SessionId ?? "none",
                outcome: "Success",
                detailsJson: "{}",
                ct: ct);

            return Results.Ok(new Dictionary<string, string> { ["status"] = "signed_out" });
        });
    }

    private static void MapRbacEndpoints(WebApplication app)
    {
        app.MapGet("/api/v1/rbac/me", (HttpContext http) =>
        {
            var principal = http.GetPrincipal();
            if (principal is null)
            {
                return Results.Json(
                    new ErrorResponse("Unauthorized", "Authentication required via Enterprise SAML 2.0 SSO, session token, or scoped API key."),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status401Unauthorized);
            }

            var response = new RbacMeResponse(
                Subject: principal.Subject,
                Email: principal.Email,
                DisplayName: principal.DisplayName,
                AuthMethod: principal.AuthMethod,
                Roles: principal.Roles,
                Permissions: NineLivesRbacPolicy.ResolvePermissions(principal.Roles));

            return Results.Ok(response);
        });

        app.MapGet("/api/v1/rbac/matrix", (
            HttpContext http,
            IOptions<Saml2Options> samlOptions) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AdminRbacRead))
            {
                return errorResult!;
            }

            var opts = samlOptions.Value;
            var groupMap = new Dictionary<string, string>(opts.GroupToRoleMap, StringComparer.OrdinalIgnoreCase);

            var response = new RbacMatrixResponse(
                RequireMappedRole: opts.RequireMappedRole,
                DefaultRole: opts.DefaultRole,
                AppRolePrefix: opts.AppRolePrefix,
                Roles: NineLivesRbacPolicy.GetRoleDefinitions(),
                GroupToRoleMap: groupMap);

            return Results.Ok(response);
        });
    }

    private static void MapCasesAndAnalysis(WebApplication app)
    {
        // Sentinel comments link here. The console reads the case ID from the address after sign-in.
        app.MapGet("/cases/{caseId}", (IWebHostEnvironment environment) =>
            Results.File(environment.WebRootFileProvider.GetFileInfo("index.html").PhysicalPath!, "text/html; charset=utf-8"));

        app.MapGet("/api/v1/cases", async (
            HttpContext http,
            IAuditAndCaseStore store,
            int? limit,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            var cases = await store.ListCasesAsync(Math.Clamp(limit ?? 50, 1, 200), ct);
            return Results.Ok(cases.Select(c => c.WithoutChamberAccessUrls()).ToList());
        });

        app.MapGet("/api/v1/cases/queue", async (
            HttpContext http,
            IAuditAndCaseStore store,
            IIocExtractor iocExtractor,
            string? status,
            string? assignedTo,
            string? verdict,
            string? q,
            string? sort,
            int? limit,
            int? offset,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (!TryParseStatuses(status, out var statuses) || !TryParseOptional<ThreatVerdict>(verdict, out var parsedVerdict))
            {
                return Results.Json(
                    new ErrorResponse("ValidationError", "Unknown status or verdict filter."),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status400BadRequest);
            }

            var response = await store.QueryCasesAsync(
                new CaseQuery(
                    Statuses: statuses,
                    AssignedTo: string.Equals(assignedTo, "me", StringComparison.OrdinalIgnoreCase) ? principal!.Email : assignedTo,
                    Unassigned: string.Equals(assignedTo, "none", StringComparison.OrdinalIgnoreCase),
                    Verdict: parsedVerdict,
                    // Analysts paste indicators defanged, but they are stored as they were seen.
                    Search: q is null ? null : iocExtractor.Refang(q),
                    MostUrgentFirst: string.Equals(sort, "urgent", StringComparison.OrdinalIgnoreCase),
                    Limit: limit ?? 50,
                    Offset: offset ?? 0),
                ct);
            return Results.Ok(response with { Cases = response.Cases.Select(c => c.WithoutChamberAccessUrls()).ToList() });
        });

        app.MapPatch("/api/v1/cases/{caseId}", async (
            HttpContext http,
            string caseId,
            UpdateCaseRequest request,
            IDetonationWorkflowService workflow,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesUpdate))
            {
                return errorResult!;
            }

            try
            {
                var updated = await workflow.UpdateCaseAsync(caseId, request, principal!, http.GetClientIp(), ct);
                return updated is null ? CaseNotFound(caseId) : Results.Ok(updated.WithoutChamberAccessUrls());
            }
            catch (ArgumentException ex)
            {
                return Results.Json(new ErrorResponse("ValidationError", ex.Message), NineLivesJsonContext.Default.ErrorResponse, statusCode: 400);
            }
            catch (InvalidOperationException ex)
            {
                return Results.Json(
                    new ErrorResponse("CaseChanged", ex.Message),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status409Conflict);
            }
        });

        app.MapGet("/api/v1/cases/{caseId}", async (
            HttpContext http,
            string caseId,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            var found = await store.GetCaseAsync(caseId, ct);
            return found is null
                ? Results.Json(new ErrorResponse("NotFound", $"Case '{caseId}' not found."), NineLivesJsonContext.Default.ErrorResponse, statusCode: 404)
                : Results.Ok(found.WithoutChamberAccessUrls());
        });

        app.MapGet("/api/v1/cases/{caseId}/export/stix", async (
            HttpContext http,
            string caseId,
            IAuditAndCaseStore store,
            IIndicatorPolicy indicatorPolicy,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.CasesRead))
            {
                return errorResult!;
            }

            if (await store.GetCaseAsync(caseId, ct) is not { } found)
            {
                return CaseNotFound(caseId);
            }

            await store.AppendAuditAsync(
                actor: principal!.Email,
                actorRole: principal.PrimaryRole,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: "case.export.stix",
                resourceType: "InvestigationCase",
                resourceId: caseId,
                outcome: "Success",
                detailsJson: "{}",
                ct: ct);

            return Results.File(StixBundleBuilder.Build(found, indicatorPolicy), "application/stix+json;version=2.1", $"{found.CaseId}.stix.json");
        });

        app.MapPost("/api/v1/cases", async (
            HttpContext http,
            CreateCaseRequest request,
            IDetonationWorkflowService workflow,
            CancellationToken ct) =>
        {
            var requiredPermission = request.LaunchDetonationChamber
                ? NineLivesPermissions.ChambersLaunch
                : NineLivesPermissions.CasesCreate;

            if (RequirePermission(http, out var principal, out var errorResult, requiredPermission))
            {
                return errorResult!;
            }

            try
            {
                var created = await workflow.CreateAndTriageCaseAsync(request, principal!, http.GetClientIp(), ct);
                return Results.Created($"/api/v1/cases/{created.CaseId}", created.WithoutChamberAccessUrls());
            }
            catch (ArgumentException ex)
            {
                return Results.Json(new ErrorResponse("ValidationError", ex.Message), NineLivesJsonContext.Default.ErrorResponse, statusCode: 400);
            }
            catch (InvalidOperationException ex)
            {
                return Results.Json(
                    new ErrorResponse("PolicyViolation", ex.Message),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status400BadRequest);
            }
        });

        app.MapPost("/api/v1/inspect/url", async (
            HttpContext http,
            InspectUrlRequest request,
            IPhishingInspector inspector,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.InspectUrl))
            {
                return errorResult!;
            }

            if (string.IsNullOrWhiteSpace(request.Url))
            {
                return Results.Json(new ErrorResponse("ValidationError", "Url is required."), NineLivesJsonContext.Default.ErrorResponse, statusCode: 400);
            }

            var result = await inspector.InspectAsync(request.Url, ct);
            await store.AppendAuditAsync(
                actor: principal!.Email,
                actorRole: principal.PrimaryRole,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: result.BlockedReason is not null ? "phishing.inspect.blocked_ssrf" : "phishing.inspect",
                resourceType: "Url",
                resourceId: request.CaseId ?? "standalone",
                outcome: result.BlockedReason is not null ? "Denied" : "Success",
                detailsJson: SerializeDetails("url", request.Url, "verdict", result.Verdict.ToString(), "riskScore", result.RiskScore.ToString(CultureInfo.InvariantCulture)),
                ct: ct);

            return Results.Ok(result);
        });

        app.MapPost("/api/v1/enrich/cyberbro", async (
            HttpContext http,
            EnrichIocsRequest request,
            ICyberbroClient cyberbro,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.EnrichCyberbro))
            {
                return errorResult!;
            }

            var report = await cyberbro.AnalyzeAsync(request.RawText, request.Engines, ct);
            await store.AppendAuditAsync(
                actor: principal!.Email,
                actorRole: principal.PrimaryRole,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: "cyberbro.enrich",
                resourceType: "ThreatIntel",
                resourceId: string.IsNullOrWhiteSpace(report.AnalysisId) ? "none" : report.AnalysisId,
                outcome: report.Completed ? "Success" : "Degraded",
                detailsJson: SerializeDetails("malicious", report.MaliciousEngineCount.ToString(CultureInfo.InvariantCulture)),
                ct: ct);

            return Results.Ok(report);
        });

        app.MapPost("/api/v1/artifacts/analyze", async (
            HttpContext http,
            AnalyzeSampleRequest request,
            IDetonationWorkflowService workflow,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ArtifactsAnalyze))
            {
                return errorResult!;
            }

            try
            {
                var result = await workflow.AnalyzeSampleForCaseAsync(request, principal!, http.GetClientIp(), ct);
                return Results.Ok(result);
            }
            catch (KeyNotFoundException ex)
            {
                return Results.Json(new ErrorResponse("NotFound", ex.Message), NineLivesJsonContext.Default.ErrorResponse, statusCode: 404);
            }
            catch (ArgumentException ex)
            {
                return Results.Json(new ErrorResponse("ValidationError", ex.Message), NineLivesJsonContext.Default.ErrorResponse, statusCode: 400);
            }
            catch (InvalidOperationException ex)
            {
                return Results.Json(new ErrorResponse("PolicyViolation", ex.Message), NineLivesJsonContext.Default.ErrorResponse, statusCode: 400);
            }
        });
    }

    private static void MapDetonationChambers(WebApplication app)
    {
        app.MapGet("/api/v1/chambers", async (
            HttpContext http,
            IAuditAndCaseStore store,
            bool? activeOnly,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.ChambersRead))
            {
                return errorResult!;
            }

            var chambers = await store.ListChambersAsync(activeOnly ?? false, ct);
            return Results.Ok(chambers.Select(c => c.WithoutAccessUrl()).ToList());
        });

        app.MapGet("/api/v1/chambers/{chamberId}", async (
            HttpContext http,
            string chamberId,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.ChambersRead))
            {
                return errorResult!;
            }

            var chamber = await store.GetChamberAsync(chamberId, ct);
            return chamber is null
                ? Results.Json(new ErrorResponse("NotFound", $"Chamber '{chamberId}' not found."), NineLivesJsonContext.Default.ErrorResponse, statusCode: 404)
                : Results.Ok(chamber.WithoutAccessUrl());
        });

        app.MapGet("/api/v1/chambers/{chamberId}/authorize", HandleChamberAuthorize);

        app.MapPost("/api/v1/chambers/launch", async (
            HttpContext http,
            LaunchChamberRequest request,
            INekoChamberOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersLaunch))
            {
                return errorResult!;
            }

            try
            {
                var chamber = await orchestrator.LaunchChamberAsync(
                    caseId: request.CaseId,
                    targetUrl: request.TargetUrl,
                    sampleSha256: request.SampleSha256,
                    profile: request.BrowserProfile,
                    ttlMinutes: request.TtlMinutes,
                    actor: AuditActor.From(principal!, http.GetClientIp()),
                    ct: ct);

                return Results.Created($"/api/v1/chambers/{chamber.ChamberId}", chamber.WithoutAccessUrl());
            }
            catch (ArgumentException ex)
            {
                return Results.Json(new ErrorResponse("ValidationError", ex.Message), NineLivesJsonContext.Default.ErrorResponse, statusCode: 400);
            }
            catch (InvalidOperationException ex)
            {
                return Results.Json(new ErrorResponse("ChamberLaunchRejected", ex.Message), NineLivesJsonContext.Default.ErrorResponse, statusCode: 400);
            }
        });

        app.MapPost("/api/v1/chambers/{chamberId}/token", async (
            HttpContext http,
            string chamberId,
            IAuditAndCaseStore store,
            ISessionTokenService sessionService,
            INekoChamberOrchestrator orchestrator,
            IOptions<NineLivesSecurityOptions> securityOptions,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersAccess))
            {
                return errorResult!;
            }

            var chamber = await store.GetChamberAsync(chamberId, ct);
            if (chamber is null)
            {
                return Results.Json(new ErrorResponse("ChamberUnavailable", "Chamber does not exist or is no longer running."), NineLivesJsonContext.Default.ErrorResponse, statusCode: 404);
            }

            if (chamber.Status == ChamberStatus.Quarantined)
            {
                await store.AppendAuditAsync(
                    actor: principal!.Email,
                    actorRole: principal.PrimaryRole,
                    authMethod: principal.AuthMethod,
                    sourceIp: http.GetClientIp(),
                    action: "chamber.access_token.denied",
                    resourceType: "DetonationChamber",
                    resourceId: chamber.ChamberId,
                    outcome: "Denied",
                    detailsJson: SerializeDetails("reason", "Workspace is quarantined by an administrator."),
                    ct: ct);

                return Results.Json(
                    new ErrorResponse("ChamberQuarantined", $"Workspace '{chamber.ChamberId}' is quarantined by an administrator ({chamber.QuarantineReason ?? "containment hold"})."),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status423Locked);
            }

            if (chamber.Status != ChamberStatus.Running)
            {
                return Results.Json(new ErrorResponse("ChamberUnavailable", "Chamber does not exist or is no longer running."), NineLivesJsonContext.Default.ErrorResponse, statusCode: 404);
            }

            var tokenExpiry = DateTimeOffset.UtcNow.AddMinutes(5);
            if (chamber.ExpiresAtUtc < tokenExpiry)
            {
                tokenExpiry = chamber.ExpiresAtUtc;
            }

            var token = sessionService.IssueChamberAccessToken(chamber.ChamberId, principal!.Email, tokenExpiry);
            AppendChamberCookie(http, securityOptions.Value, chamber.ChamberId, token, tokenExpiry);

            await store.AppendAuditAsync(
                actor: principal.Email,
                actorRole: principal.PrimaryRole,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: "chamber.access_token.issued",
                resourceType: "DetonationChamber",
                resourceId: chamber.ChamberId,
                outcome: "Success",
                detailsJson: SerializeDetails("expiresAtUtc", tokenExpiry.ToString("O")),
                ct: ct);

            var isKasmFragmentUrl = chamber.AccessUrl.Contains('#');
            var cleanAccessUrl = isKasmFragmentUrl || chamber.AccessUrl.EndsWith('/')
                ? chamber.AccessUrl
                : chamber.AccessUrl + "/";
            var roomPassword = orchestrator.TryGetEphemeralRoomPassword(chamber.ChamberId);

            return Results.Ok(new ChamberAccessTokenResponse(
                ChamberId: chamber.ChamberId,
                AccessUrl: AppendTokenPreservingFragment(cleanAccessUrl, token),
                EphemeralToken: token,
                ExpiresAtUtc: tokenExpiry,
                CleanAccessUrl: cleanAccessUrl,
                RoomPassword: roomPassword));
        });

        app.MapPost("/api/v1/chambers/{chamberId}/burn", async (
            HttpContext http,
            string chamberId,
            BurnChamberRequest? request,
            INekoChamberOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersBurn))
            {
                return errorResult!;
            }

            var reason = NormalizeReason(request?.Reason, "Manual analyst burn");

            var burned = await orchestrator.BurnChamberAsync(chamberId, reason, AuditActor.From(principal!, http.GetClientIp()), ct);
            return burned is null
                ? Results.Json(new ErrorResponse("NotFound", $"Chamber '{chamberId}' not found."), NineLivesJsonContext.Default.ErrorResponse, statusCode: 404)
                : Results.Ok(burned.WithoutAccessUrl());
        });

        app.MapPost("/api/v1/chambers/{chamberId}/quarantine", async (
            HttpContext http,
            string chamberId,
            QuarantineChamberRequest? request,
            INekoChamberOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersQuarantine))
            {
                return errorResult!;
            }

            var reason = NormalizeReason(request?.Reason, "Administrator quarantined workspace for containment");

            try
            {
                var quarantined = await orchestrator.QuarantineChamberAsync(
                    chamberId,
                    reason,
                    AuditActor.From(principal!, http.GetClientIp()),
                    request?.TerminateUpstreamSession ?? false,
                    ct);

                return quarantined is null
                    ? Results.Json(new ErrorResponse("NotFound", $"Chamber '{chamberId}' not found."), NineLivesJsonContext.Default.ErrorResponse, statusCode: 404)
                    : Results.Ok(quarantined.WithoutAccessUrl());
            }
            catch (InvalidOperationException ex)
            {
                return Results.Json(
                    new ErrorResponse("InvalidChamberState", ex.Message),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status409Conflict);
            }
        });

        app.MapPost("/api/v1/chambers/{chamberId}/release", async (
            HttpContext http,
            string chamberId,
            ReleaseChamberRequest? request,
            INekoChamberOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.ChambersQuarantine))
            {
                return errorResult!;
            }

            var reason = NormalizeReason(request?.Reason, "Administrator released workspace from quarantine");

            try
            {
                var released = await orchestrator.ReleaseChamberAsync(
                    chamberId,
                    reason,
                    AuditActor.From(principal!, http.GetClientIp()),
                    ct);

                return released is null
                    ? Results.Json(new ErrorResponse("NotFound", $"Chamber '{chamberId}' not found."), NineLivesJsonContext.Default.ErrorResponse, statusCode: 404)
                    : Results.Ok(released.WithoutAccessUrl());
            }
            catch (InvalidOperationException ex)
            {
                return Results.Json(
                    new ErrorResponse("InvalidChamberState", ex.Message),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status409Conflict);
            }
        });
    }

    private static void MapDefender(WebApplication app)
    {
        app.MapPost("/api/v1/cases/{caseId}/defender/hunt", async (
            HttpContext http,
            string caseId,
            IDefenderClient defender,
            IDetonationWorkflowService workflow,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.DefenderHunt))
            {
                return errorResult!;
            }

            if (!defender.IsEnabled)
            {
                return DefenderDisabled();
            }

            var updated = await workflow.HuntCaseAsync(caseId, principal!, http.GetClientIp(), ct);
            return updated is null ? CaseNotFound(caseId) : Results.Ok(updated.WithoutChamberAccessUrls());
        });

        app.MapGet("/api/v1/cases/{caseId}/defender/block-options", async (
            HttpContext http,
            string caseId,
            IDefenderClient defender,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.DefenderBlock))
            {
                return errorResult!;
            }

            return await store.GetCaseAsync(caseId, ct) is { } found
                ? Results.Ok(defender.GetBlockOptions(found))
                : CaseNotFound(caseId);
        });

        app.MapPost("/api/v1/cases/{caseId}/defender/block", async (
            HttpContext http,
            string caseId,
            DefenderBlockRequest request,
            IDefenderClient defender,
            IDetonationWorkflowService workflow,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.DefenderBlock))
            {
                return errorResult!;
            }

            if (!defender.IsEnabled)
            {
                return DefenderDisabled();
            }

            try
            {
                var updated = await workflow.BlockCaseIndicatorsAsync(caseId, request, principal!, http.GetClientIp(), ct);
                return updated is null ? CaseNotFound(caseId) : Results.Ok(updated.WithoutChamberAccessUrls());
            }
            catch (ArgumentException ex)
            {
                return Results.Json(new ErrorResponse("ValidationError", ex.Message), NineLivesJsonContext.Default.ErrorResponse, statusCode: 400);
            }
        });
    }

    private static IResult DefenderDisabled() => Results.Json(
        new ErrorResponse("DefenderNotConfigured", "Microsoft Defender integration is disabled. Set Defender:Enabled and grant the application permissions."),
        NineLivesJsonContext.Default.ErrorResponse,
        statusCode: StatusCodes.Status503ServiceUnavailable);

    private static IResult CaseNotFound(string caseId) => Results.Json(
        new ErrorResponse("NotFound", $"Case '{caseId}' not found."),
        NineLivesJsonContext.Default.ErrorResponse,
        statusCode: StatusCodes.Status404NotFound);

    private static void MapSentinelSoar(WebApplication app)
    {
        app.MapPost("/api/v1/sentinel/incidents/ingest", async (
            HttpContext http,
            ISentinelHmacValidator hmacValidator,
            IDetonationWorkflowService workflow,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            using var ms = new MemoryStream();
            await http.Request.Body.CopyToAsync(ms, ct);
            var rawBody = ms.ToArray();

            var principal = http.GetPrincipal();
            var hasSoarPermission = principal is not null && principal.HasPermission(NineLivesPermissions.SentinelIngest);

            var sigHeader = http.Request.Headers[NineLivesAuthKeys.SentinelSignatureHeaderName].ToString();
            var tsHeader = http.Request.Headers[NineLivesAuthKeys.SentinelTimestampHeaderName].ToString();
            var hmacValid = !string.IsNullOrWhiteSpace(sigHeader) &&
                            hmacValidator.ValidateSignature(rawBody, sigHeader, string.IsNullOrWhiteSpace(tsHeader) ? null : tsHeader);

            if (!hmacValid && !hasSoarPermission)
            {
                await store.AppendAuditAsync(
                    actor: principal?.Email ?? "unauthenticated",
                    actorRole: principal?.PrimaryRole ?? "None",
                    authMethod: principal?.AuthMethod ?? "SentinelWebhook",
                    sourceIp: http.GetClientIp(),
                    action: "sentinel.ingest.rejected",
                    resourceType: "SentinelIncident",
                    resourceId: "unknown",
                    outcome: "Denied",
                    detailsJson: SerializeDetails("reason", "Invalid HMAC signature and missing sentinel:ingest permission"),
                    ct: ct);

                if (principal is not null)
                {
                    return Results.Json(
                        new ErrorResponse("Forbidden", $"Insufficient permissions for role '{principal.PrimaryRole}'. Required permission: '{NineLivesPermissions.SentinelIngest}'."),
                        NineLivesJsonContext.Default.ErrorResponse,
                        statusCode: StatusCodes.Status403Forbidden);
                }

                return Results.Json(
                    new ErrorResponse("Unauthorized", "Valid Sentinel HMAC signature or SoarAutomation credential required."),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status401Unauthorized);
            }

            SentinelIncidentWebhookPayload? payload;
            try
            {
                payload = JsonSerializer.Deserialize(rawBody, NineLivesJsonContext.Default.SentinelIncidentWebhookPayload);
            }
            catch (JsonException)
            {
                return Results.Json(
                    new ErrorResponse("InvalidPayload", "Malformed Sentinel incident webhook JSON payload."),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status400BadRequest);
            }

            if (payload is null || string.IsNullOrWhiteSpace(payload.IncidentId) || string.IsNullOrWhiteSpace(payload.Title))
            {
                return Results.Json(
                    new ErrorResponse("ValidationError", "IncidentId and Title are required."),
                    NineLivesJsonContext.Default.ErrorResponse,
                    statusCode: StatusCodes.Status400BadRequest);
            }

            var effectivePrincipal = principal ?? new AuthenticatedPrincipal(
                Subject: "sentinel-playbook",
                DisplayName: "Microsoft Sentinel Playbook",
                Email: "sentinel-soar@azure.local",
                Roles: [NineLivesRoles.SoarAutomation],
                AuthMethod: "SentinelHMAC",
                SessionId: $"hmac-{Guid.NewGuid():N}"[..16],
                IssuedAtUtc: DateTimeOffset.UtcNow,
                ExpiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5));

            var result = await workflow.HandleSentinelIncidentAsync(payload, effectivePrincipal, http.GetClientIp(), ct);
            return Results.Ok(result with { Case = result.Case.WithoutChamberAccessUrls() });
        });

        app.MapPost("/api/v1/sentinel/cases/{caseId}/writeback", async (
            HttpContext http,
            string caseId,
            IDetonationWorkflowService workflow,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.SentinelWriteback))
            {
                return errorResult!;
            }

            return await workflow.WriteBackCaseAsync(caseId, principal!, http.GetClientIp(), ct) is { } writeBack
                ? Results.Ok(writeBack)
                : CaseNotFound(caseId);
        });
    }

    private static void MapAuditEndpoints(WebApplication app)
    {
        app.MapGet("/api/v1/audit", async (
            HttpContext http,
            IAuditAndCaseStore store,
            int? limit,
            long? afterSequenceId,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AuditRead))
            {
                return errorResult!;
            }

            var entries = await store.GetAuditEntriesAsync(Math.Clamp(limit ?? 100, 1, 1000), afterSequenceId, ct);
            var health = await store.GetRecentAuditVerificationAsync(TimeSpan.Zero, ct);
            return Results.Ok(new AuditQueryResponse(entries, entries.Count, health));
        });

        app.MapGet("/api/v1/audit/verify", async (
            HttpContext http,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AuditRead))
            {
                return errorResult!;
            }

            var verification = await store.VerifyAuditChainAsync(ct);
            return Results.Ok(verification);
        });

        app.MapGet("/api/v1/audit/export/cef", async (
            HttpContext http,
            IAuditAndCaseStore store,
            IAuditHashChain hashChain,
            int? limit,
            long? afterSequenceId,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.AuditExport))
            {
                return errorResult!;
            }

            var entries = await store.GetAuditEntriesAsync(Math.Clamp(limit ?? 500, 1, 5000), afterSequenceId, ct);
            if (entries.Count > 0)
            {
                // Lets a collector page through the whole ledger by passing this back as afterSequenceId
                http.Response.Headers["X-NineLives-Last-Sequence-Id"] =
                    entries.Max(e => e.SequenceId).ToString(CultureInfo.InvariantCulture);
            }

            // A collector that reads until nothing is left would otherwise always find the entry for its previous request.
            const string exportAction = "audit.export";
            if (entries.Any(e => e.Action != exportAction || e.Actor != principal!.Email))
            {
                await store.AppendAuditAsync(
                    actor: principal!.Email,
                    actorRole: principal.PrimaryRole,
                    authMethod: principal.AuthMethod,
                    sourceIp: http.GetClientIp(),
                    action: exportAction,
                    resourceType: "AuditLedger",
                    resourceId: "cef",
                    outcome: "Success",
                    detailsJson: SerializeDetails("entries", entries.Count.ToString(CultureInfo.InvariantCulture)),
                    ct: ct);
            }

            var sb = new StringBuilder(entries.Count * 180);
            foreach (var entry in entries)
            {
                sb.AppendLine(hashChain.FormatAsCef(entry));
            }

            return Results.Text(sb.ToString(), "text/plain; charset=utf-8");
        });

        app.MapPost("/api/v1/audit/ship-sentinel", async (
            HttpContext http,
            IAuditShipper shipper,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AdminAuditShip))
            {
                return errorResult!;
            }

            var result = await shipper.ShipPendingAsync(ct);
            return Results.Ok(new Dictionary<string, string>
            {
                ["shipped"] = result.Succeeded ? "true" : "false",
                ["entryCount"] = result.Shipped.ToString(CultureInfo.InvariantCulture)
            });
        });
    }

    private static bool RequirePermission(
        HttpContext http,
        out AuthenticatedPrincipal? principal,
        out IResult? errorResult,
        string requiredPermission)
    {
        principal = http.GetPrincipal();
        if (principal is null)
        {
            errorResult = Results.Json(
                new ErrorResponse("Unauthorized", "Authentication required via Enterprise SAML 2.0 SSO, session token, or scoped API key."),
                NineLivesJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status401Unauthorized);
            return true;
        }

        if (!principal.HasPermission(requiredPermission))
        {
            errorResult = Results.Json(
                new ErrorResponse("Forbidden", $"Insufficient permissions for role '{principal.PrimaryRole}'. Required permission: '{requiredPermission}'."),
                NineLivesJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status403Forbidden);
            return true;
        }

        errorResult = null;
        return false;
    }

    private static void AppendSessionCookie(
        HttpContext http,
        NineLivesSecurityOptions opts,
        string token,
        DateTimeOffset expiresAt)
    {
        http.Response.Cookies.Append(opts.SessionCookieName, token, new CookieOptions
        {
            HttpOnly = true,
            Secure = opts.RequireHttpsCookies,
            SameSite = SameSiteMode.Lax,
            Expires = expiresAt,
            Path = "/",
            IsEssential = true
        });
    }

    private static async Task EndSessionAsync(
        HttpContext http,
        AuthenticatedPrincipal? principal,
        NineLivesSecurityOptions opts,
        ISessionRevocationStore revocations,
        CancellationToken ct)
    {
        ClearSessionCookie(http, opts);

        // Session tokens are stateless, so a copied cookie would otherwise stay valid until it expires.
        // API keys are configured credentials rather than sessions and are not affected.
        if (principal is not null && !string.Equals(principal.AuthMethod, "ApiKey", StringComparison.Ordinal))
        {
            await revocations.RevokeSessionAsync(principal.SessionId, principal.ExpiresAtUtc, ct);
        }
    }

    private static void ClearSessionCookie(HttpContext http, NineLivesSecurityOptions opts)
    {
        http.Response.Cookies.Delete(opts.SessionCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = opts.RequireHttpsCookies,
            SameSite = SameSiteMode.Lax,
            Path = "/"
        });
    }

    private static void AppendChamberCookie(
        HttpContext http,
        NineLivesSecurityOptions opts,
        string chamberId,
        string token,
        DateTimeOffset expiresAt)
    {
        if (string.IsNullOrWhiteSpace(opts.ChamberCookieName))
        {
            return;
        }

        var cookiePath = opts.ChamberCookieName.StartsWith("__Host-", StringComparison.Ordinal)
            ? "/"
            : $"/chambers/{chamberId}";

        http.Response.Cookies.Append(opts.ChamberCookieName, token, new CookieOptions
        {
            HttpOnly = true,
            Secure = opts.RequireHttpsCookies,
            SameSite = SameSiteMode.Lax,
            Expires = expiresAt,
            Path = cookiePath,
            IsEssential = true
        });
    }

    private static async Task<IResult> HandleChamberAuthorize(
        HttpContext http,
        string chamberId,
        IAuditAndCaseStore store,
        ISessionTokenService sessionService,
        IOptions<NineLivesSecurityOptions> securityOptions,
        CancellationToken ct)
    {
        var chamber = await store.GetChamberAsync(chamberId, ct);
        if (chamber is null)
        {
            return Results.Json(
                new ErrorResponse("NotFound", $"Chamber '{chamberId}' not found."),
                NineLivesJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status404NotFound);
        }

        if (chamber.Status == ChamberStatus.Quarantined)
        {
            var actor = http.GetPrincipal()?.Email ?? "anonymous";
            await store.AppendAuditAsync(
                actor: actor,
                actorRole: http.GetPrincipal()?.PrimaryRole ?? "None",
                authMethod: http.GetPrincipal()?.AuthMethod ?? "ChamberToken",
                sourceIp: http.GetClientIp(),
                action: "chamber.authorize.denied",
                resourceType: "DetonationChamber",
                resourceId: chamber.ChamberId,
                outcome: "Denied",
                detailsJson: SerializeDetails("reason", "Workspace is quarantined by an administrator."),
                ct: ct);

            return Results.Json(
                new ErrorResponse("ChamberQuarantined", $"Workspace '{chamber.ChamberId}' is quarantined by an administrator."),
                NineLivesJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status403Forbidden);
        }

        if (chamber.Status != ChamberStatus.Running || chamber.ExpiresAtUtc <= DateTimeOffset.UtcNow)
        {
            return Results.Json(
                new ErrorResponse("ChamberUnavailable", "Chamber is not running or has expired."),
                NineLivesJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status403Forbidden);
        }

        var secOpts = securityOptions.Value;

        // (a) Short-lived AES-256-GCM chamber access token via ?token=, X-NineLives-Chamber-Token, or chamber cookie
        var queryToken = http.Request.Query["token"].ToString();
        var headerToken = http.Request.Headers[NineLivesAuthKeys.ChamberTokenHeaderName].ToString();
        string? cookieToken = null;
        if (!string.IsNullOrWhiteSpace(secOpts.ChamberCookieName))
        {
            http.Request.Cookies.TryGetValue(secOpts.ChamberCookieName, out cookieToken);
        }

        if (!string.IsNullOrWhiteSpace(queryToken) &&
            sessionService.ValidateChamberAccessToken(queryToken, chamber.ChamberId, out var querySubject))
        {
            AppendChamberCookie(http, secOpts, chamber.ChamberId, queryToken.Trim(), chamber.ExpiresAtUtc);
            var subject = querySubject ?? "chamber-token";
            http.Response.Headers["X-NineLives-Subject"] = subject;
            return Results.Ok(new Dictionary<string, string>
            {
                ["status"] = "authorized",
                ["chamberId"] = chamber.ChamberId,
                ["subject"] = subject
            });
        }

        if (!string.IsNullOrWhiteSpace(headerToken) &&
            sessionService.ValidateChamberAccessToken(headerToken, chamber.ChamberId, out var headerSubject))
        {
            AppendChamberCookie(http, secOpts, chamber.ChamberId, headerToken.Trim(), chamber.ExpiresAtUtc);
            var subject = headerSubject ?? "chamber-token";
            http.Response.Headers["X-NineLives-Subject"] = subject;
            return Results.Ok(new Dictionary<string, string>
            {
                ["status"] = "authorized",
                ["chamberId"] = chamber.ChamberId,
                ["subject"] = subject
            });
        }

        if (!string.IsNullOrWhiteSpace(cookieToken) &&
            sessionService.ValidateChamberAccessToken(cookieToken, chamber.ChamberId, out var cookieSubject))
        {
            var subject = cookieSubject ?? "chamber-token";
            http.Response.Headers["X-NineLives-Subject"] = subject;
            return Results.Ok(new Dictionary<string, string>
            {
                ["status"] = "authorized",
                ["chamberId"] = chamber.ChamberId,
                ["subject"] = subject
            });
        }

        // (b) Authenticated NineLives session principal with chambers:access permission (DetonationOperator / PlatformAdmin)
        var principal = http.GetPrincipal();
        if (principal is not null)
        {
            if (principal.HasPermission(NineLivesPermissions.ChambersAccess))
            {
                http.Response.Headers["X-NineLives-Subject"] = principal.Email;
                return Results.Ok(new Dictionary<string, string>
                {
                    ["status"] = "authorized",
                    ["chamberId"] = chamber.ChamberId,
                    ["subject"] = principal.Email
                });
            }

            await store.AppendAuditAsync(
                actor: principal.Email,
                actorRole: principal.PrimaryRole,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: "chamber.authorize.denied",
                resourceType: "DetonationChamber",
                resourceId: chamber.ChamberId,
                outcome: "Denied",
                detailsJson: SerializeDetails("reason", $"Insufficient role '{principal.PrimaryRole}' for detonation chamber access."),
                ct: ct);

            return Results.Json(
                new ErrorResponse("Forbidden", $"Insufficient role '{principal.PrimaryRole}'. DetonationOperator or PlatformAdmin required."),
                NineLivesJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status403Forbidden);
        }

        await store.AppendAuditAsync(
            actor: "anonymous",
            actorRole: "None",
            authMethod: "ChamberToken",
            sourceIp: http.GetClientIp(),
            action: "chamber.authorize.denied",
            resourceType: "DetonationChamber",
            resourceId: chamber.ChamberId,
            outcome: "Denied",
            detailsJson: SerializeDetails("reason", "Valid chamber access token or DetonationOperator session required."),
            ct: ct);

        return Results.Json(
            new ErrorResponse("Unauthorized", "Valid chamber access token or DetonationOperator session required."),
            NineLivesJsonContext.Default.ErrorResponse,
            statusCode: StatusCodes.Status401Unauthorized);
    }

    private static void MapCyberbroLiveProxy(WebApplication app)
    {
        app.MapGet("/cyberbro", HandleCyberbroRootProxy);
        app.MapPost("/analyze", HandleCyberbroPassThrough);
        app.MapGet("/results/{analysisId}", HandleCyberbroPassThrough);
        app.MapGet("/graph/{analysisId}", HandleCyberbroPassThrough);
        app.MapGet("/export/{analysisId}", HandleCyberbroPassThrough);
        app.MapGet("/history", HandleCyberbroPassThrough);
        app.MapGet("/stats", HandleCyberbroPassThrough);
        app.MapGet("/about", HandleCyberbroPassThrough);
        app.MapGet("/static/{**assetPath}", HandleCyberbroPassThrough);
        app.MapGet("/api/is_analysis_complete/{analysisId}", HandleCyberbroPassThrough);
        app.MapGet("/api/results/{analysisId}", HandleCyberbroPassThrough);
    }

    private static Task<IResult> HandleCyberbroRootProxy(
        HttpContext http,
        IHttpClientFactory httpClientFactory,
        IOptions<CyberbroOptions> cyberbroOptions,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        return ProxyToCyberbroAsync(http, "/", auditOpen: true, httpClientFactory, cyberbroOptions.Value, store, ct);
    }

    private static Task<IResult> HandleCyberbroPassThrough(
        HttpContext http,
        IHttpClientFactory httpClientFactory,
        IOptions<CyberbroOptions> cyberbroOptions,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        var path = http.Request.Path.Value ?? "/";
        if (path.Contains("..", StringComparison.Ordinal) || path.Contains('\\'))
        {
            return Task.FromResult<IResult>(Results.BadRequest(
                new ErrorResponse("InvalidPath", "Disallowed path characters.")));
        }

        return ProxyToCyberbroAsync(http, path, auditOpen: false, httpClientFactory, cyberbroOptions.Value, store, ct);
    }

    private static async Task<IResult> ProxyToCyberbroAsync(
        HttpContext http,
        string upstreamPath,
        bool auditOpen,
        IHttpClientFactory httpClientFactory,
        CyberbroOptions opts,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.EnrichCyberbro))
        {
            return errorResult!;
        }

        if (auditOpen)
        {
            await store.AppendAuditAsync(
                actor: principal!.Email,
                actorRole: principal.PrimaryRole,
                authMethod: principal.AuthMethod,
                sourceIp: http.GetClientIp(),
                action: "cyberbro.live_ui.open",
                resourceType: "ThreatIntel",
                resourceId: "cyberbro-live",
                outcome: opts.Enabled ? "Success" : "Degraded",
                detailsJson: SerializeDetails("enabled", opts.Enabled ? "true" : "false"),
                ct: ct);
        }

        if (!opts.Enabled)
        {
            const string offlineHtml = """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                  <meta charset="UTF-8">
                  <title>Threat Intel Live Preview</title>
                  <style>
                    body { margin: 0; padding: 2rem; background: #f4f5f7; color: #172b4d; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
                    .box { max-width: 38rem; margin: 2rem auto; padding: 1.5rem; border: 1px solid #dfe1e6; border-left: 4px solid #0c66e4; border-radius: 6px; background: #ffffff; box-shadow: 0 1px 3px rgba(9, 30, 66, 0.08); }
                    h2 { margin: 0 0 0.5rem; color: #172b4d; font-size: 1.05rem; font-weight: 700; }
                    p { margin: 0; color: #44546f; font-size: 0.88rem; line-height: 1.55; }
                  </style>
                </head>
                <body>
                  <div class="box" data-testid="cyberbro-offline-preview">
                    <h2>Live Threat Intel Preview (Dry-Run Mode)</h2>
                    <p>The live Cyberbro sidecar is currently disabled in this test environment. On homelab or production, this live preview streams the authenticated Cyberbro workbench directly behind NineLives SSO and RBAC.</p>
                  </div>
                </body>
                </html>
                """;
            return Results.Text(offlineHtml, "text/html; charset=utf-8");
        }

        var query = http.Request.QueryString.HasValue ? http.Request.QueryString.Value : string.Empty;
        var targetUri = $"{upstreamPath}{query}";

        using var upstreamRequest = new HttpRequestMessage(new HttpMethod(http.Request.Method), targetUri);

        if (HttpMethods.IsPost(http.Request.Method))
        {
            using var ms = new MemoryStream();
            await http.Request.Body.CopyToAsync(ms, ct);
            var bodyContent = new ByteArrayContent(ms.ToArray());
            if (!string.IsNullOrWhiteSpace(http.Request.ContentType))
            {
                bodyContent.Headers.TryAddWithoutValidation("Content-Type", http.Request.ContentType);
            }

            upstreamRequest.Content = bodyContent;
        }

        try
        {
            var client = httpClientFactory.CreateClient("cyberbro-proxy");
            using var upstreamResponse = await client.SendAsync(
                upstreamRequest,
                HttpCompletionOption.ResponseHeadersRead,
                ct);

            http.Response.StatusCode = (int)upstreamResponse.StatusCode;

            if (upstreamResponse.Headers.Location is { } location)
            {
                // Rewrite absolute internal upstream redirects to safe relative paths
                var locValue = location.IsAbsoluteUri ? location.PathAndQuery : location.ToString();
                if (!locValue.StartsWith('/'))
                {
                    locValue = "/" + locValue;
                }

                http.Response.Headers["Location"] = locValue;
            }

            if (upstreamResponse.Content.Headers.ContentType is { } contentType)
            {
                http.Response.ContentType = contentType.ToString();
            }

            await using var upstreamStream = await upstreamResponse.Content.ReadAsStreamAsync(ct);
            await upstreamStream.CopyToAsync(http.Response.Body, ct);
            return Results.Empty;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return Results.Json(
                new ErrorResponse("ThreatIntelUnavailable", $"Unable to reach internal threat intel service: {Redactor.Sanitize(ex.Message)}"),
                NineLivesJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status502BadGateway);
        }
    }

    private static string AppendTokenPreservingFragment(string accessUrl, string token)
    {
        var encodedToken = Uri.EscapeDataString(token);
        var hashIndex = accessUrl.IndexOf('#');
        if (hashIndex >= 0)
        {
            var beforeHash = accessUrl[..hashIndex];
            var fragment = accessUrl[hashIndex..];
            var separator = beforeHash.Contains('?') ? "&" : "?";
            return $"{beforeHash}{separator}token={encodedToken}{fragment}";
        }

        var sep = accessUrl.Contains('?') ? "&" : "?";
        return $"{accessUrl}{sep}token={encodedToken}";
    }

    /// <summary>Accepts one status, <c>active</c> for everything still to be worked, or <c>all</c>.</summary>
    private static bool TryParseStatuses(string? value, out IReadOnlyList<CaseStatus>? statuses)
    {
        statuses = string.Equals(value, "active", StringComparison.OrdinalIgnoreCase) ? [CaseStatus.Open, CaseStatus.InProgress] : null;
        if (statuses is not null || !TryParseOptional<CaseStatus>(value, out var status))
        {
            return statuses is not null;
        }

        statuses = status is { } single ? [single] : null;
        return true;
    }

    /// <summary>Reasons are stored in the ledger forever, so they are limited to a readable length.</summary>
    private static string NormalizeReason(string? reason, string fallback)
    {
        const int maxLength = 500;
        var trimmed = reason?.Trim();
        return string.IsNullOrEmpty(trimmed) ? fallback : trimmed.Length > maxLength ? trimmed[..maxLength] : trimmed;
    }

    private static bool TryParseOptional<TEnum>(string? value, out TEnum? parsed)
        where TEnum : struct, Enum
    {
        parsed = null;
        if (string.IsNullOrWhiteSpace(value) || string.Equals(value, "all", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!Enum.TryParse<TEnum>(value, ignoreCase: true, out var result) || !Enum.IsDefined(result))
        {
            return false;
        }

        parsed = result;
        return true;
    }

    private static bool IsSafeRelativePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        // Browsers drop tabs and newlines while parsing, which would turn "/\t/evil.example" into "//evil.example".
        return path.StartsWith('/') &&
               !path.StartsWith("//", StringComparison.Ordinal) &&
               !path.Contains('\\') &&
               !path.Any(char.IsControl);
    }

    private static IResult HandleSamlMetadata(ISaml2ServiceProvider saml)
    {
        var xml = saml.BuildServiceProviderMetadataXml();
        return Results.Text(xml, "application/samlmetadata+xml; charset=utf-8");
    }

    private const string SamlRequestCookieName = "__Host-ninelives_saml";
    private const int MaxConcurrentSignIns = 5;

    private static bool SignInIsTiedToBrowser(Saml2Options saml, NineLivesSecurityOptions security) =>
        saml.RequireSameBrowser && security.RequireHttpsCookies;

    /// <summary>The sign-ins this browser has started. More than one, because several tabs can sign in at once.</summary>
    private static string[] StartedSignIns(HttpContext http) =>
        http.Request.Cookies[SamlRequestCookieName]?.Split('.', StringSplitOptions.RemoveEmptyEntries) ?? [];

    private static void StoreStartedSignIns(HttpContext http, IEnumerable<string> requestIds, TimeSpan lifetime) =>
        http.Response.Cookies.Append(SamlRequestCookieName, string.Join('.', requestIds.TakeLast(MaxConcurrentSignIns)), new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            // The identity provider posts the response from its own site, and Lax cookies are not sent with that.
            SameSite = SameSiteMode.None,
            MaxAge = lifetime,
            Path = "/",
            IsEssential = true
        });

    private static async Task<IResult> HandleSamlLogin(
        HttpContext http,
        ISaml2ServiceProvider saml,
        IOptions<Saml2Options> samlOptions,
        IOptions<NineLivesSecurityOptions> securityOptions,
        IAuditAndCaseStore store,
        string? relayState,
        CancellationToken ct)
    {
        var opts = samlOptions.Value;
        if (!opts.Enabled || string.IsNullOrWhiteSpace(opts.IdpSsoUrl))
        {
            return Results.Json(
                new ErrorResponse("SamlNotConfigured", "SAML 2.0 SSO IdP endpoint (Saml2:IdpSsoUrl) is not configured."),
                NineLivesJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status503ServiceUnavailable);
        }

        var safeRelayState = IsSafeRelativePath(relayState) ? relayState : "/";
        var authnRequest = saml.CreateAuthnRequest(safeRelayState);
        if (SignInIsTiedToBrowser(opts, securityOptions.Value))
        {
            StoreStartedSignIns(http, [.. StartedSignIns(http), authnRequest.RequestId], TimeSpan.FromMinutes(Math.Max(1, opts.AuthnRequestTtlMinutes)));
        }

        await store.AppendAuditAsync(
            actor: "anonymous",
            actorRole: "None",
            authMethod: "SAML2",
            sourceIp: http.GetClientIp(),
            action: "saml.authn_request.issued",
            resourceType: "SamlAuthnRequest",
            resourceId: authnRequest.RequestId,
            outcome: "Success",
            detailsJson: "{}",
            ct: ct);

        return Results.Redirect(authnRequest.RedirectUrl, permanent: false);
    }

    private static async Task<IResult> HandleSamlAcs(
        HttpContext http,
        ISaml2ServiceProvider saml,
        ISessionTokenService sessionService,
        IOptions<Saml2Options> samlOptions,
        IOptions<NineLivesSecurityOptions> securityOptions,
        IAuditAndCaseStore store,
        CancellationToken ct)
    {
        if (!http.Request.HasFormContentType)
        {
            return Results.Json(
                new ErrorResponse("InvalidRequest", "SAML ACS requires application/x-www-form-urlencoded POST."),
                NineLivesJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status400BadRequest);
        }

        var form = await http.Request.ReadFormAsync(ct);
        var samlResponse = form["SAMLResponse"].ToString();
        var relayState = form["RelayState"].ToString();

        var validation = saml.ValidateSamlResponse(samlResponse);
        if (validation is { IsValid: true, InResponseTo: { Length: > 0 } requestId } && SignInIsTiedToBrowser(samlOptions.Value, securityOptions.Value))
        {
            var started = StartedSignIns(http);
            if (started.Contains(requestId, StringComparer.Ordinal))
            {
                StoreStartedSignIns(http, started.Where(id => id != requestId), TimeSpan.FromMinutes(Math.Max(1, samlOptions.Value.AuthnRequestTtlMinutes)));
            }
            else
            {
                validation = validation with { IsValid = false, Error = "This sign-in was started in another browser. Open NineLives and sign in again." };
            }
        }

        if (!validation.IsValid || string.IsNullOrWhiteSpace(validation.NameId))
        {
            var safeReason = Redactor.Sanitize(validation.Error ?? "SAML assertion validation failed");
            await store.AppendAuditAsync(
                actor: "anonymous",
                actorRole: "None",
                authMethod: "SAML2",
                sourceIp: http.GetClientIp(),
                action: "saml.acs.rejected",
                resourceType: "SamlAssertion",
                resourceId: validation.AssertionId ?? "unknown",
                outcome: "Denied",
                detailsJson: SerializeDetails("reason", safeReason),
                ct: ct);

            return SignInRefused(http, safeReason);
        }

        var secOpts = securityOptions.Value;
        var now = DateTimeOffset.UtcNow;
        // SAML Conditions/@NotOnOrAfter governs the short assertion validation window (typically 5 min in Authentik/Entra),
        // NOT the authenticated application session lifetime. Use configured SessionTtlMinutes (default 8 hours).
        var sessionExpiry = now.AddMinutes(Math.Clamp(secOpts.SessionTtlMinutes, 5, 1440));

        var principal = new AuthenticatedPrincipal(
            Subject: validation.NameId,
            DisplayName: validation.DisplayName ?? validation.NameId,
            Email: validation.Email ?? validation.NameId,
            Roles: validation.MappedRoles,
            AuthMethod: "SAML2",
            SessionId: $"sess-{Guid.NewGuid():N}"[..20],
            IssuedAtUtc: now,
            ExpiresAtUtc: sessionExpiry);

        var token = sessionService.IssueSessionToken(principal);
        AppendSessionCookie(http, secOpts, token, sessionExpiry);

        await store.AppendAuditAsync(
            actor: principal.Email,
            actorRole: principal.PrimaryRole,
            authMethod: "SAML2",
            sourceIp: http.GetClientIp(),
            action: "saml.acs.authenticated",
            resourceType: "Session",
            resourceId: principal.SessionId,
            outcome: "Success",
            detailsJson: SerializeDetails("assertionId", validation.AssertionId ?? "unknown"),
            ct: ct);

        var redirectTarget = IsSafeRelativePath(relayState) ? relayState : "/";
        return Results.Redirect(redirectTarget, permanent: false);
    }

    /// <summary>The identity provider sends a person here, so a browser gets a page with a way forward instead of JSON.</summary>
    private static IResult SignInRefused(HttpContext http, string reason)
    {
        if (!http.Request.Headers.Accept.ToString().Contains("text/html", StringComparison.OrdinalIgnoreCase))
        {
            return Results.Json(
                new ErrorResponse("SamlValidationFailed", reason),
                NineLivesJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status401Unauthorized);
        }

        var page = $"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
              <meta charset="UTF-8">
              <meta name="viewport" content="width=device-width, initial-scale=1">
              <title>Sign-in refused - NineLives</title>
              <link rel="stylesheet" href="/styles.css">
            </head>
            <body>
              <main class="refused-page">
                <h1>Sign-in was refused</h1>
                <p>{WebUtility.HtmlEncode(reason)}</p>
                <p><a class="btn btn-primary" href="/saml/login">Sign In Again</a></p>
                <p class="cell-sub">If this keeps happening, send your administrator this reference: {WebUtility.HtmlEncode(http.TraceIdentifier)}</p>
              </main>
            </body>
            </html>
            """;
        return Results.Text(page, "text/html; charset=utf-8", statusCode: StatusCodes.Status401Unauthorized);
    }

    private static async Task<IResult> HandleSamlSlo(
        HttpContext http,
        IOptions<NineLivesSecurityOptions> securityOptions,
        IAuditAndCaseStore store,
        ISessionRevocationStore revocations,
        CancellationToken ct)
    {
        var principal = http.GetPrincipal();
        await EndSessionAsync(http, principal, securityOptions.Value, revocations, ct);

        await store.AppendAuditAsync(
            actor: principal?.Email ?? "anonymous",
            actorRole: principal?.PrimaryRole ?? "None",
            authMethod: principal?.AuthMethod ?? "SAML2",
            sourceIp: http.GetClientIp(),
            action: "saml.slo.completed",
            resourceType: "Session",
            resourceId: principal?.SessionId ?? "none",
            outcome: "Success",
            detailsJson: "{}",
            ct: ct);

        return Results.Redirect("/", permanent: false);
    }

    private static string SerializeDetails(params string[] kvPairs)
    {
        var dict = new Dictionary<string, string>(kvPairs.Length / 2, StringComparer.Ordinal);
        for (var i = 0; i + 1 < kvPairs.Length; i += 2)
        {
            dict[kvPairs[i]] = kvPairs[i + 1];
        }

        return JsonSerializer.Serialize(dict, NineLivesJsonContext.Default.DictionaryStringString);
    }
}
