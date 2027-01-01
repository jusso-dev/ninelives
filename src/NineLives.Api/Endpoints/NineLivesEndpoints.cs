using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Orchestrator.Connections;
using NineLives.Core.Serialization;
using NineLives.Security.Auth;
using NineLives.Security.Logging;
using NineLives.Orchestrator.Neko;
using NineLives.Security.Middleware;
using NineLives.Security.Saml;

namespace NineLives.Api.Endpoints;

public static partial class NineLivesEndpoints
{
    private static readonly DateTimeOffset StartedAtUtc = DateTimeOffset.UtcNow;

    // The project setting switches dynamic code off in an ordinary build, too, but that one has its program in a library
    internal static readonly bool IsNativeAot = !RuntimeFeature.IsDynamicCodeSupported && !File.Exists(Path.Combine(AppContext.BaseDirectory, "NineLives.Api.dll"));

    // A full ledger scan grows with history, so probes and scrapes share one result for this long.
    private static readonly TimeSpan ProbeVerificationMaxAge = TimeSpan.FromSeconds(30);

    public static void MapNineLivesEndpoints(this WebApplication app)
    {
        MapHealthAndMetrics(app);
        MapSamlAndAuth(app);
        MapRbacEndpoints(app);
        MapCasesAndAnalysis(app);
        MapBlockList(app);
        MapDetonationChambers(app);
        MapDefender(app);
        MapSentinelSoar(app);
        MapAuditEndpoints(app);
        MapReportEndpoints(app);
        MapSystemEndpoints(app);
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
                IsNativeAot: IsNativeAot,
                Status: "Healthy",
                ActiveChambers: activeChambersCount,
                CyberbroConfigured: cyberbroOptions.Value.Enabled,
                SamlEnabled: samlOptions.Value.Enabled,
                SentinelConfigured: sentinelOptions.Value.Enabled,
                TimestampUtc: DateTimeOffset.UtcNow,
                DetonationProvider: kasmOptions.Value.Enabled ? "KasmCE" : "NekoDocker",
                DefenderEnabled: defender.IsEnabled,
                EmailRemovalEnabled: defender.CanRemoveEmails);

            return Results.Ok(response);
        });

        app.MapGet("/readyz", async (IAuditAndCaseStore store, CancellationToken ct) =>
        {
            var verification = await store.GetRecentAuditVerificationAsync(ProbeVerificationMaxAge, ct);
            if (!verification.IsValid)
            {
                return Refuse(StatusCodes.Status503ServiceUnavailable, new ErrorResponse("AuditChainCompromised", verification.FailureReason ?? "Audit ledger integrity check failed."));
            }

            // Queue summaries can still work while audit writes and the reads that require them fail.
            if ((await store.GetStorageHealthAsync(ProbeVerificationMaxAge, ct)).Problem is { } problem)
            {
                return Refuse(StatusCodes.Status503ServiceUnavailable, new ErrorResponse("StorageUnavailable", $"NineLives cannot save anything. {problem}"));
            }

            return Results.Ok(verification);
        });

        app.MapGet("/metrics", async (
            HttpContext http,
            IAuditAndCaseStore store,
            IOptions<NineLivesSecurityOptions> securityOptions,
            IOptions<Saml2Options> samlOptions,
            ISentinelSoarClient sentinelClient,
            ConnectionMonitor monitor,
            StartupWarnings warnings,
            SettingsInForce settings,
            CancellationToken ct) =>
        {
            if (securityOptions.Value.RequireAuthForMetrics && !http.Items.ContainsKey(NineLivesAuthKeys.IsMonitoring) &&
                RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AuditRead))
            {
                return errorResult!;
            }

            var statistics = await store.GetStatisticsAsync(ct);
            var verification = await store.GetRecentAuditVerificationAsync(ProbeVerificationMaxAge, ct);
            var uptimeSeconds = (DateTimeOffset.UtcNow - StartedAtUtc).TotalSeconds;
            var isAot = IsNativeAot ? 1 : 0;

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
            var storage = await store.GetStorageHealthAsync(ProbeVerificationMaxAge, ct);
            AppendGauge(sb, "ninelives_storage_writable", "1 if the database takes changes, 0 if nothing can be saved, for example because the disk is full.", storage.Problem is null ? 1 : 0);
            if (storage is { FreeBytes: { } free, DatabaseBytes: { } size })
            {
                AppendGauge(sb, "ninelives_storage_free_bytes", "Free space on the disk with the database.", free);
                AppendGauge(sb, "ninelives_database_bytes", "Size of the database.", size);
            }

            AppendGauge(sb, "ninelives_terminating_chambers", "Sessions whose upstream teardown has not been confirmed yet.", statistics.TerminatingChambers);
            AppendGauge(sb, "ninelives_active_cases", "Cases that are not closed.", statistics.ActiveCases);
            AppendGauge(sb, "ninelives_unassigned_cases", "Cases that are neither closed nor assigned.", statistics.UnassignedCases);
            if (sentinelClient.CanShipAudit)
            {
                var backlog = await store.GetAuditBacklogAsync(ct);
                AppendGauge(sb, "ninelives_audit_backlog_available", "1 if the local ledger and shipping cursor could be reconciled.", backlog is null ? 0 : 1);
                if (backlog is not null)
                {
                    AppendGauge(sb, "ninelives_audit_unshipped_entries", "Local audit entries waiting for acknowledgement.", backlog.Waiting);
                    AppendGauge(sb, "ninelives_audit_unshipped_seconds", "Age of the oldest entry waiting for acknowledgement.",
                        backlog.OldestUtc is { } oldest ? (long)Math.Max(0, (backlog.MeasuredUtc - oldest).TotalSeconds) : 0);
                    AppendGauge(sb, "ninelives_audit_ledger_head", "Latest local ledger sequence at the backlog measurement.", backlog.Head);
                    if (backlog.Acknowledged is { } acknowledged)
                    {
                        AppendGauge(sb, "ninelives_audit_acknowledged_sequence", "Last sequence acknowledged locally, if recorded.", acknowledged);
                    }
                }
            }

            if (samlOptions.Value is { Enabled: true } saml && IdpCertificates.LastExpiryUtc(saml.IdpSigningCertificatesPem) is { } expiry)
            {
                AppendGauge(sb, "ninelives_saml_certificate_days_left", "Days until the last known signing certificate of the identity provider ends.",
                    (long)Math.Floor((expiry - DateTimeOffset.UtcNow).TotalDays));
            }

            sb.AppendLine("# HELP ninelives_connection_failing 1 for an active request problem or a failed check awaiting a successful check. Zero does not establish current health.");
            sb.AppendLine("# TYPE ninelives_connection_failing gauge");
            foreach (var connection in ConnectionsOf(settings, monitor, warnings).Where(c => c.IsEnabled))
            {
                sb.Append("ninelives_connection_failing{connection=\"").Append(connection.Name).Append("\"} ").AppendLine(connection.Problem is null && connection.CheckProblem is null ? "0" : "1");
            }

            sb.AppendLine("# HELP ninelives_newest_case_timestamp_seconds When a playbook or script has last brought a case in.");
            sb.AppendLine("# TYPE ninelives_newest_case_timestamp_seconds gauge");
            foreach (var source in await SourcesOfAsync(settings, store, ct))
            {
                if (source.NewestUtc is { } newest)
                {
                    var name = source.Name.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);
                    sb.Append("ninelives_newest_case_timestamp_seconds{source=\"").Append(name).Append("\",kind=\"").Append(source.Kind).Append("\"} ").AppendLine(newest.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));
                }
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

    private static void MapRbacEndpoints(WebApplication app)
    {
        app.MapGet("/api/v1/rbac/me", (
            HttpContext http,
            StartupWarnings warnings,
            NekoFirewallChecker firewallChecker,
            IOptions<NekoOptions> nekoOptions) =>
        {
            var principal = http.GetPrincipal();
            if (principal is null)
            {
                return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("Unauthorized", SayWhoIsMissing(http)));
            }

            var response = new RbacMeResponse(
                Subject: principal.Subject,
                Email: principal.Email,
                DisplayName: principal.DisplayName,
                AuthMethod: principal.AuthMethod,
                Roles: principal.Roles,
                Permissions: principal.Permissions,
                NekoFirewallWarning: NekoFirewallWarningFor(principal, warnings, firewallChecker, nekoOptions));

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
        }).RequirePermission(NineLivesPermissions.AdminRbacRead);

        // People are not the only ones who get in, and nobody signs in or leaves with a key
        app.MapGet("/api/v1/rbac/keys", (HttpContext http, SettingsInForce settings, KeyUse use) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AdminRbacRead))
            {
                return errorResult!;
            }

            var keys = settings.Security.ApiKeys.Where(k => !string.IsNullOrWhiteSpace(k.Secret))
                .Select(k => new AccessKey(k.Name, k.RolesInForce, k.Permissions, use.LastOf(k.Name))).ToList();
            foreach (var (name, secret, address) in new[]
            {
                (KeyUse.Metrics, settings.Security.MetricsToken, "/metrics"),
                (KeyUse.BlockList, settings.Security.BlockListToken, NineLivesAuthKeys.BlockListPath),
                (KeyUse.Webhook, settings.Sentinel.WebhookHmacSecret, "/api/v1/sentinel/incidents/ingest")
            })
            {
                if (!string.IsNullOrWhiteSpace(secret))
                {
                    keys.Add(new AccessKey(name, [], [address], use.LastOf(name)));
                }
            }

            return Results.Ok<IReadOnlyList<AccessKey>>(keys);
        }).RequirePermission(NineLivesPermissions.AdminRbacRead);

        app.MapGet("/api/v1/sessions", async (HttpContext http, ISessionRevocationStore sessions, CancellationToken ct) =>
            RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AdminRbacRead) ? errorResult! : Results.Ok(await sessions.GetSessionsAsync(ct)))
            .RequirePermission(NineLivesPermissions.AdminRbacRead);

        // The identity provider decides who can sign in, but a session goes on for hours after an account was disabled there,
        // and a browser tab streaming a chamber would keep streaming until the chamber itself is destroyed.
        app.MapPost("/api/v1/sessions/end", async (HttpContext http, EndSessionsRequest request, ISessionRevocationStore sessions, IAuditAndCaseStore store, INekoChamberOrchestrator orchestrator, TimeProvider clock, CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.AdminSessions))
            {
                return errorResult!;
            }

            var person = request.Person?.Trim();
            if (string.IsNullOrEmpty(person) || person.Length > 320 || person.Any(char.IsControl))
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", "Enter the exact sign-in address, up to 320 characters."));
            }

            return Results.Ok(await EndPersonAsync(person, AuditActor.From(principal!, http.GetClientIp()), sessions, store, orchestrator, clock));
        }).RequirePermission(NineLivesPermissions.AdminSessions);
    }

    private static async Task<List<string>> CutOffAsync(string person, ISessionRevocationStore sessions, DateTimeOffset endedAt,
        IReadOnlyList<SignedInSession> signedIn, bool endOwned)
    {
        var ended = new List<string>();
        // Block every entry point before any individual writes or slow provider calls.
        await sessions.RecordSessionsEndedAsync(person, endedAt, CancellationToken.None, endOwned);
        foreach (var session in signedIn.Where(s => s.Person.Equals(person, StringComparison.OrdinalIgnoreCase)))
        {
            if (await sessions.RevokeSessionAsync(session.SessionId, session.ExpiresAtUtc, CancellationToken.None))
            {
                ended.Add(session.SessionId);
            }
        }

        return ended;
    }

    private static async Task<EndSessionsResult> EndPersonAsync(string person, AuditActor actor, ISessionRevocationStore sessions,
        IAuditAndCaseStore store, INekoChamberOrchestrator orchestrator, TimeProvider clock)
    {
        // Once validated, finish revoking sessions, destroying active chambers, and writing the audit entry even if the caller disconnects.
        var endedAt = clock.GetUtcNow();
        var signedIn = await sessions.GetSessionsAsync(CancellationToken.None);
        var ended = await CutOffAsync(person, sessions, endedAt, signedIn, false);

        // Destroy running or starting chambers launched or opened by this person concurrently so a slow upstream deletion cannot delay other chambers.
        var chambersEnded = new System.Collections.Concurrent.ConcurrentBag<string>();
        var chambersFailed = new System.Collections.Concurrent.ConcurrentBag<string>();
        var activeChambers = await store.ListChambersAsync(activeOnly: true, CancellationToken.None);
        var targets = activeChambers.Where(c =>
            (c.CreatedBy.Equals(person, StringComparison.OrdinalIgnoreCase) ||
             (c.OpenedBy ?? []).Any(o => o.Person.Equals(person, StringComparison.OrdinalIgnoreCase)))).ToList();

        await Parallel.ForEachAsync(
            targets,
            new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = CancellationToken.None },
            async (chamber, _) =>
            {
                try
                {
                    var result = chamber.Status is ChamberStatus.Running or ChamberStatus.Provisioning
                        ? await orchestrator.BurnActiveChamberAsync(chamber.ChamberId, $"Sessions ended for {person}", actor, CancellationToken.None)
                        : chamber;
                    if (result is { Status: ChamberStatus.Terminating } or
                        { Status: ChamberStatus.Quarantined, UpstreamTerminated: false, QuarantineWarning: not null })
                    {
                        chambersFailed.Add(chamber.ChamberId);
                    }
                    if (result is { Status: ChamberStatus.Burned })
                    {
                        chambersEnded.Add(chamber.ChamberId);
                    }
                }
                catch (UpstreamServiceException)
                {
                    // BurnActiveChamberAsync already moved the chamber to Terminating (blocking access) and queued reaper retries.
                    chambersFailed.Add(chamber.ChamberId);
                }
            });

        var endedChambers = chambersEnded.Order(StringComparer.Ordinal).ToList();
        var failedChambers = chambersFailed.Order(StringComparer.Ordinal).ToList();
        // A missing-ID launch is already Failed. Re-read after the burns to include both earlier and newly interrupted launches.
        var manualChambers = (await store.UnconfirmedChambersAsync(CancellationToken.None)).Items
            .Where(c => c.Status == nameof(ChamberStatus.Failed) && c.Owner.Equals(person, StringComparison.OrdinalIgnoreCase))
            .OrderBy(c => c.ChamberId, StringComparer.Ordinal).ToList();
        var manualInstructions = manualChambers.Count == 0 ? null : manualChambers.Select(c =>
        {
            var label = c.Provider == "Docker" ? "ninelives.chamber_id=" : DetonationChamber.SearchHint;
            return $"{c.ChamberId}: Check {c.Provider} for {label}{c.ChamberId} and remove any running session. Record the provider check.";
        }).ToList();
        var outcome = failedChambers.Count == 0 && manualChambers.Count == 0 ? "Success" : "Degraded";

        await store.AppendAuditAsync(new LedgerEntry(
            actor, "session.end", "Person", person, outcome,
            new()
            {
                ["ended"] = ended.Count.ToString(CultureInfo.InvariantCulture),
                ["sessions"] = string.Join(", ", ended),
                ["chambersEnded"] = endedChambers.Count.ToString(CultureInfo.InvariantCulture),
                ["chambersFailed"] = failedChambers.Count.ToString(CultureInfo.InvariantCulture),
                ["chambersNeedingManualCleanup"] = manualChambers.Count.ToString(CultureInfo.InvariantCulture),
                ["chambers"] = string.Join(", ", endedChambers.Concat(failedChambers).Concat(manualChambers.Select(x => x.ChamberId)))
            }));
        return new EndSessionsResult(person, ended.Count, endedChambers.Count, failedChambers.Count, manualChambers.Count, manualInstructions) { Unconfirmed = failedChambers };
    }

    /// <summary>
    /// Refuses a number that is out of range. A script that asks for 500 and gets 200 would believe that it has everything.
    /// </summary>
    private static IResult? RefuseUnlessInRange(string name, int? value, int min, int max) => value is null || (value >= min && value <= max) ? null
        : Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", $"The parameter '{name}' must be {(max == int.MaxValue ? $"{min} or more" : $"from {min} to {max}")}."));

    private static IResult CaseNotFound(string caseId) => Refuse(StatusCodes.Status404NotFound, new ErrorResponse("NotFound", $"Case '{caseId}' not found."));

    /// <summary>A header that a proxy has dropped looks like a wrong key otherwise.</summary>
    private static string SayWhoIsMissing(HttpContext http) => http.Request.Headers.ContainsKey(NineLivesAuthKeys.ApiKeyHeaderName)
        ? "The API key is not known. It is wrong, or an operator has replaced it."
        : "Sign in, or send an API key in the header X-Api-Key. The request had neither a session nor a key.";

    private sealed record RequiredPermissions(params string[] AnyOf);

    private sealed record RequiresDevBootstrap;

    private static RouteHandlerBuilder RequirePermission(this RouteHandlerBuilder builder, params string[] anyOf) =>
        builder.WithMetadata(new RequiredPermissions(anyOf));

    /// <summary>
    /// Enforces authentication and RBAC before Minimal API binds or deserializes request bodies, so unauthenticated,
    /// revoked, or low-privilege callers receive 401/403 instead of 400 schema validation errors.
    /// </summary>
    public static async Task EnforcePermissionsAsync(HttpContext http, RequestDelegate next)
    {
        if (http.GetEndpoint() is { } endpoint)
        {
            if (endpoint.Metadata.GetMetadata<RequiresDevBootstrap>() is not null &&
                !http.RequestServices.GetRequiredService<IOptions<NineLivesSecurityOptions>>().Value.EnableDevBootstrapAuth)
            {
                await Refuse(StatusCodes.Status403Forbidden, new ErrorResponse("Forbidden", "Developer bootstrap authentication is disabled in this environment.")).ExecuteAsync(http);
                return;
            }

            if (endpoint.Metadata.GetMetadata<RequiredPermissions>() is { AnyOf.Length: > 0 } required)
            {
                var principal = http.GetPrincipal();
                if (principal is null || !required.AnyOf.Any(principal.HasPermission))
                {
                    RequirePermission(http, out _, out var errorResult, required.AnyOf[0]);
                    await errorResult!.ExecuteAsync(http);
                    return;
                }
            }
        }

        await next(http);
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
            if (http.Request.Headers.ContainsKey(NineLivesAuthKeys.ApiKeyHeaderName))
            {
                AuditRefusal(http, "auth.api_key.rejected", "ApiKey", requiredPermission, "The API key is not known.");
            }

            errorResult = Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("Unauthorized", SayWhoIsMissing(http)));
            return true;
        }

        if (!principal.HasPermission(requiredPermission))
        {
            AuditRefusal(http, "auth.permission.denied", principal.AuthMethod, requiredPermission, $"The role does not have this permission: {http.Request.Method} {Redactor.Sanitize(http.Request.Path.Value)}");
            errorResult = Refuse(StatusCodes.Status403Forbidden, new ErrorResponse("Forbidden", principal.OnlyPermissions is { } only
                ? $"This API key is limited to {string.Join(", ", only)}. Required permission: '{requiredPermission}'."
                : $"Insufficient permissions for role '{principal.RoleNames}'. Required permission: '{requiredPermission}'."));
            return true;
        }

        errorResult = null;
        return false;
    }

    /// <summary>Written after the answer, so that a refusal takes as long as before and never fails because of the ledger.</summary>
    private static void AuditRefusal(HttpContext http, string action, string authMethod, string permission, string reason)
    {
        var store = http.RequestServices.GetRequiredService<IAuditAndCaseStore>();
        http.Response.OnCompleted(() => AuditOpenEndpointAsync(http, store, action, authMethod, "Permission", permission, reason));
    }

    private static string? NekoFirewallWarningFor(
        AuthenticatedPrincipal principal,
        StartupWarnings warnings,
        NekoFirewallChecker firewallChecker,
        IOptions<NekoOptions> nekoOptions) =>
        principal.HasPermission(NineLivesPermissions.ChambersLaunch) &&
        firewallChecker.IsApplicable &&
        !nekoOptions.Value.AllowUnverifiedFirewall
            ? warnings.GetCheckState(StartupWarnings.NekoFirewallKey).Warning
            : null;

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

        // Parsing alone also takes numbers, and adds up several names to another one
        if (Enum.GetNames<TEnum>().FirstOrDefault(name => string.Equals(name, value.Trim(), StringComparison.OrdinalIgnoreCase)) is not { } known)
        {
            return false;
        }

        parsed = Enum.Parse<TEnum>(known);
        return true;
    }

    /// <summary>Records what anyone can cause without signing in. A flood of the same thing is recorded in part.</summary>
    private static async Task AuditOpenEndpointAsync(
        HttpContext http,
        IAuditAndCaseStore store,
        string action,
        string authMethod,
        string resourceType,
        string resourceId,
        string reason,
        string outcome = "Denied")
    {
        var principal = http.GetPrincipal();
        var source = principal is null ? http.GetClientIp() : $"{principal.Email} {resourceId}";
        if (!http.RequestServices.GetRequiredService<AuditFloodGuard>().ShouldRecord(action, source, out var attempt))
        {
            return;
        }

        await store.AppendAuditAsync(
            actor: principal?.Email ?? "anonymous",
            actorRole: principal?.RoleNames ?? "None",
            authMethod: principal?.AuthMethod ?? authMethod,
            sourceIp: http.GetClientIp(),
            action: action,
            resourceType: resourceType,
            resourceId: resourceId,
            outcome: outcome,
            detailsJson: SerializeDetails("reason", AuditFloodGuard.Describe(reason, attempt)));
    }

    /// <summary>Every refusal has the same body, with the ID under which the log has the request.</summary>
    private static Refusal Refuse(int statusCode, ErrorResponse error) => new(statusCode, error);

    private sealed class Refusal(int statusCode, ErrorResponse error) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext) => Results.Json(
            error with { CorrelationId = error.CorrelationId ?? httpContext.TraceIdentifier },
            NineLivesJsonContext.Default.ErrorResponse,
            statusCode: statusCode).ExecuteAsync(httpContext);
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
