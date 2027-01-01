using System.Globalization;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Connections;
using NineLives.Orchestrator.Neko;
using NineLives.Orchestrator.Notifications;
using NineLives.Security.Middleware;
using NineLives.Security.Saml;

namespace NineLives.Api.Endpoints;

/// <summary>For the administrator: does it work, and what is set?</summary>
public static partial class NineLivesEndpoints
{
    private static readonly SemaphoreSlim EmergencyAcknowledgement = new(1, 1);

    private static void MapSystemEndpoints(WebApplication app)
    {
        app.MapGet("/api/v1/system", async (HttpContext http, IAuditAndCaseStore store, ConnectionMonitor monitor, StartupWarnings warnings, SettingsInForce settings, ISentinelSoarClient shipper, CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AdminSystem))
            {
                return errorResult!;
            }

            var uncheckedCalendarInvites = await store.CountUncheckedCalendarInvitesAsync(ct);
            IReadOnlyList<string> allWarnings = uncheckedCalendarInvites > 0
                ? [.. warnings.All, $"{uncheckedCalendarInvites.ToString(CultureInfo.InvariantCulture)} calendar invitation{(uncheckedCalendarInvites == 1 ? string.Empty : "s")} from before v1.2.4 {(uncheckedCalendarInvites == 1 ? "was" : "were")} judged Benign without opening {(uncheckedCalendarInvites == 1 ? "its" : "their")} links. Open Cases to review and re-check them."]
                : warnings.All;

            var emergency = await store.PendingEmergencyUseAsync(ct);
            if (emergency is not null)
            {
                allWarnings = [.. allWarnings, $"Emergency sign-in by {emergency.Person} at {emergency.AtUtc:u}. Awaiting review: {emergency.Pending}. Check the ledger, end access and rotate credentials."];
            }
            var backlog = shipper.CanShipAudit ? await store.GetAuditBacklogAsync(ct) : null;
            return Results.Ok(new SystemStatusResponse(
                BuildInfo.Version, BuildInfo.Commit, StartedAtUtc, ConnectionsOf(settings, monitor, warnings), allWarnings, await store.GetStorageHealthAsync(TimeSpan.FromSeconds(10), ct), DescribeSettings(settings, shipper, backlog), await SourcesOfAsync(settings, store, ct), DescribeJobs(settings, shipper), DescribeSecrets(settings))
            {
                EmergencyUse = emergency,
                AuditShippingEnabled = shipper.CanShipAudit,
                AuditBacklog = backlog
            });
        }).RequirePermission(NineLivesPermissions.AdminSystem);

        app.MapPost("/api/v1/system/emergency/{entryId}/acknowledge", async (HttpContext http, string entryId,
            IAuditAndCaseStore store, SettingsInForce settings, CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.AdminSystem))
            {
                return errorResult!;
            }
            if (principal!.AuthMethod == "ApiKey" || settings.Security.IsEmergencyAccount(principal.Email))
            {
                return Refuse(403, new ErrorResponse("Forbidden", "Another administrator must review the emergency sign-in."));
            }
            await EmergencyAcknowledgement.WaitAsync(ct);
            try
            {
                var pending = await store.PendingEmergencyUseAsync(ct);
                if (pending is null || pending.EntryId != entryId)
                {
                    return Refuse(409, new ErrorResponse("ReviewChanged", "Refresh System and check the next emergency sign-in."));
                }
                if (pending.Person.Equals(principal.Email, StringComparison.OrdinalIgnoreCase))
                {
                    return Refuse(403, new ErrorResponse("Forbidden", "A different administrator must acknowledge this sign-in."));
                }
                await store.AppendAuditAsync(new LedgerEntry(AuditActor.From(principal, http.GetClientIp()),
                    "session.emergency.acknowledged", "AuditEntry", entryId, "Success", new()));
                return Results.NoContent();
            }
            finally
            {
                EmergencyAcknowledgement.Release();
            }
        }).RequirePermission(NineLivesPermissions.AdminSystem);

        // Asks each service once, and only reads (plus re-runs the Neko firewall probe in parallel when legacy Neko is active)
        app.MapPost("/api/v1/system/check", async (HttpContext http, ConnectionChecker checker, ConnectionMonitor monitor, NekoFirewallChecker firewallChecker, CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AdminSystem))
            {
                return errorResult!;
            }

            var serviceCheckTask = checker.CheckAsync(ct);
            Task<string?>? firewallTask = null;
            if (firewallChecker.IsApplicable)
            {
                // Run with its own bounded timeout; ProbeCompleted publishes the result into StartupWarnings even if this HTTP request disconnects.
                firewallTask = firewallChecker.CheckAsync(CancellationToken.None);
            }

            var results = new List<ConnectionCheck>(await serviceCheckTask);

            if (firewallTask is not null)
            {
                var problem = await firewallTask.WaitAsync(ct);
                results.Add(new ConnectionCheck("Neko chamber firewall", problem));
            }

            return Results.Ok<IReadOnlyList<ConnectionCheck>>(results);
        }).RequirePermission(NineLivesPermissions.AdminSystem);

        // Nothing else shows whether the messages arrive before one matters
        app.MapPost("/api/v1/system/test-message", async (HttpContext http, CaseNotificationService notifications, CancellationToken ct) =>
            RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.AdminSystem) ? errorResult!
            : Results.Ok(new ConnectionCheck(ConnectionMonitor.Teams, await notifications.SendTestAsync(AuditActor.From(principal!, http.GetClientIp()), ct))))
            .RequirePermission(NineLivesPermissions.AdminSystem);
    }

    /// <summary>The API keys that can create cases, and the signed webhook when it is set up.</summary>
    private static async Task<IReadOnlyList<CaseSource>> SourcesOfAsync(SettingsInForce settings, IAuditAndCaseStore store, CancellationToken ct)
    {
        const string webhook = "Signed webhook";
        string[] creating = [NineLivesPermissions.CasesCreate, NineLivesPermissions.ArtifactsAnalyze, NineLivesPermissions.SentinelIngest];
        var names = settings.Security.ApiKeys
            .Where(k => !string.IsNullOrWhiteSpace(k.Name) && !string.IsNullOrWhiteSpace(k.Secret) && k.RolesInForce.SelectMany(NineLivesRbacPolicy.GetRolePermissions).Intersect(creating).Any(p => k.Permissions.Count == 0 || k.Permissions.Contains(p, StringComparer.OrdinalIgnoreCase)))
            .Select(k => $"{k.Name}{Automation.ApiKeyDomain}").Distinct(StringComparer.Ordinal).ToList();
        if (!string.IsNullOrWhiteSpace(settings.Sentinel.WebhookHmacSecret))
        {
            names.Add(Automation.SentinelWebhook);
        }

        return [.. (await store.GetCaseSourcesAsync(names, DateTimeOffset.UtcNow, ct))
            .Select(s => s with { Name = s.Name == Automation.SentinelWebhook ? webhook : s.Name[..^Automation.ApiKeyDomain.Length] })];
    }

    /// <summary>Those that the settings switch on, and the others as switched off.</summary>
    private static IReadOnlyList<ConnectionState> ConnectionsOf(SettingsInForce settings, ConnectionMonitor monitor, StartupWarnings warnings)
    {
        var (sentinel, defender, kasm) = (settings.Sentinel.Enabled, settings.Defender.Enabled, settings.Kasm);
        var list = new List<ConnectionState>
        {
            monitor.Get(ConnectionMonitor.Entra) with { IsEnabled = sentinel || defender },
            monitor.Get(ConnectionMonitor.Sentinel) with { IsEnabled = sentinel },
            monitor.Get(ConnectionMonitor.Defender) with { IsEnabled = defender },
            monitor.Get(kasm.Enabled ? ConnectionMonitor.Kasm : ConnectionMonitor.Docker) with { IsEnabled = kasm.Enabled ? !kasm.DryRunMode : !settings.Neko.DryRunMode },
            monitor.Get(ConnectionMonitor.Cyberbro) with { IsEnabled = settings.Cyberbro.Enabled },
            monitor.Get(ConnectionMonitor.Teams) with { IsEnabled = settings.Notifications.Address is not null }
        };

        if (!kasm.Enabled && !settings.Neko.DryRunMode && warnings is not null)
        {
            var (isChecked, warning, checkedAt) = warnings.GetCheckState(StartupWarnings.NekoFirewallKey);
            list.Add(new ConnectionState(
                Name: "Neko chamber firewall",
                LastSuccessUtc: isChecked && warning is null ? checkedAt : null,
                LastFailureUtc: warning is not null ? checkedAt : null,
                Problem: warning)
            { IsEnabled = true });
        }

        var (proxyUri, proxyWarning) = OutboundProxy.InspectEnvironment();
        if (proxyUri is not null || proxyWarning is not null)
        {
            var state = monitor.Get(ConnectionMonitor.OutboundProxy) with { IsEnabled = true };
            list.Add(state.Problem is null && proxyWarning is not null ? state with { Problem = proxyWarning } : state);
        }

        return list;
    }

    private static IReadOnlyList<SystemSetting> DescribeSettings(SettingsInForce settings, ISentinelSoarClient shipper, AuditBacklog? backlog)
    {
        var (security, saml, defender, kasm, neko, storage) = (settings.Security, settings.Saml, settings.Defender, settings.Kasm, settings.Neko, settings.Storage);
        static string Count(double number, string one) => $"{number.ToString("0.#", CultureInfo.InvariantCulture)} {one}{(number is 1 ? string.Empty : "s")}";
        static string Duration(TimeSpan time) => time.TotalMinutes % 60 == 0 ? Count(time.TotalHours, "hour") : Count(time.TotalMinutes, "minute");
        var (everybody, admins) = (security.SessionLifetime([]), security.SessionLifetime([NineLivesRoles.PlatformAdmin]));
        var domains = defender.ProtectedDomains.Where(d => !string.IsNullOrWhiteSpace(d)).ToList();
        var (ttl, longest, places, hold, isSimulated) = kasm.Enabled
            ? (kasm.DefaultTtlMinutes, kasm.MaxTtlMinutes, kasm.MaxConcurrentChambers, kasm.QuarantineHoldHours, kasm.DryRunMode)
            : (neko.DefaultTtlMinutes, neko.MaxTtlMinutes, neko.MaxConcurrentChambers, neko.QuarantineHoldHours, neko.DryRunMode);
        var shipping = !shipper.CanShipAudit ? "Off" : backlog is null ? "Unknown. Check the ledger and shipping cursor."
            : $"{backlog.Waiting} waiting at {backlog.MeasuredUtc:u}. Ledger head {backlog.Head}. " +
              (backlog.Acknowledged is { } ack ? $"Last acknowledged sequence {ack}." : "No acknowledgement recorded.") +
              (backlog.OldestUtc is { } oldest ? $" Oldest waiting since {oldest:u}." : string.Empty) +
              " Verify ingestion in Sentinel separately.";
        var (proxyUri, proxyWarning) = OutboundProxy.InspectEnvironment();
        var outboundProxyValue = proxyUri is not null
            ? OutboundProxy.DisplayUrl(proxyUri)
            : proxyWarning is not null
                ? "Invalid (check warnings)"
                : "Direct (no proxy)";
        var (extraPorts, _) = SsrfGuard.NormalizeAdditionalPorts(security.AllowedOutboundWebPorts);
        var allPorts = SsrfGuard.StandardWebPorts.Concat(extraPorts).OrderBy(p => p).Select(p => p.ToString(CultureInfo.InvariantCulture));
        var externalContact = security.ExternalReportContact?.Trim();
        var mutedReporters = (security.MutedReporters ?? []).Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return
        [
            new("Your domains", domains.Count > 0 ? string.Join(", ", domains) : "None are set"),
            new("Outbound proxy", outboundProxyValue),
            new("Allowed outbound web ports", string.Join(", ", allPorts)),
            new("External report contact", !string.IsNullOrEmpty(externalContact) ? externalContact : "Exporter's own sign-in address"),
            new("Muted reporters", mutedReporters.Count > 0 ? $"{mutedReporters.Count.ToString(CultureInfo.InvariantCulture)} address{(mutedReporters.Count == 1 ? string.Empty : "es")} ({string.Join(", ", mutedReporters.Take(5))}{(mutedReporters.Count > 5 ? ", …" : string.Empty)})" : "None"),
            new("Closed cases", storage.DeleteClosedCasesAfterDays > 0 ? $"Deleted {Count(storage.DeleteClosedCasesAfterDays, "day")} after the last change" : "Kept for ever"),
            new("Copy of the ledger in Sentinel", shipping),
            new("Sessions", admins == everybody ? $"End after {Duration(everybody)}" : $"End after {Duration(everybody)}, those of administrators after {Duration(admins)}"),
            new("Session policy", $"{(security.SessionIdleMinutes == 0 ? "Idle lock off" : $"Idle lock after {security.SessionIdleMinutes} min")}. " +
                (security.SessionIdleMinutes == 0 || security.SessionIdleMinutes > 15 || everybody.TotalHours > 12
                    ? "Outside the 15 min idle / 12 hour limit."
                    : everybody.TotalHours < 12 || security.SessionIdleMinutes < 15 ? "Shorter than 15 min idle / 12 hours total." : "15 min idle / 12 hours total.")),
            new("Emergency access", string.IsNullOrWhiteSpace(security.EmergencyAccount) ? "No account set" :
                $"{security.EmergencyAccount.Trim()} ({(security.EmergencyAccessEnabled ? "enabled" : "disabled")})"),
            new("Certificate of the identity provider", !saml.Enabled ? "Single sign-on is off" : IdpCertificates.LastExpiryUtc(saml.IdpSigningCertificatesPem) is { } expiry ? $"Ends on {expiry.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}" : "None that can be read"),
            new("Removing emails", defender is { Enabled: true, AllowEmailRemoval: true } ? "Allowed for administrators" : "Off"),
            new("Messages to Teams", settings.Notifications.Address is null ? "Off" : $"{settings.Notifications.MinimumVerdict switch { ThreatVerdict.Malicious => "Malicious", ThreatVerdict.Suspicious => "Malicious and suspicious", _ => "All" }} cases from playbooks that nobody has, and reports with a message"),
            new("Chambers", $"{Count(ttl, "minute")}, at most {longest.ToString(CultureInfo.InvariantCulture)}, and {places.ToString(CultureInfo.InvariantCulture)} at once{(isSimulated ? ". Simulated, no browser is started" : string.Empty)}"),
            new("Quarantined chambers", hold > 0 ? $"Kept for {Count(hold, "hour")}" : "End when their own time is over"),
            new("Largest file", $"{(security.EffectiveMaxSampleSizeBytes / (1024.0 * 1024)).ToString("0.#", CultureInfo.InvariantCulture)} MiB"),
            new("Requests", security.RateLimitRequestsPerMinute > 0 ? $"At most {security.RateLimitRequestsPerMinute.ToString(CultureInfo.InvariantCulture)} a minute for each API key, and three times as many for each person" : "Not limited")
        ];
    }

    /// <summary>Internal background tasks running in NineLives so an administrator taking over knows every scheduled job.</summary>
    private static IReadOnlyList<SystemSetting> DescribeJobs(SettingsInForce settings, ISentinelSoarClient shipper) =>
    [
        new("Chamber expiry & teardown reaper", "Every 30 seconds — burns expired or terminating chambers and expires quarantine holds"),
        new("Connection recovery watch", "Every 2 minutes — retries failing external connections (including outbound proxy) until they recover"),
        new("Audit ledger integrity watch", "Every 5 minutes (full chain every 15 minutes) — verifies the SHA-256 audit hash chain and database disk space"),
        new("Closed-case retention sweep", settings.Storage.DeleteClosedCasesAfterDays > 0
            ? $"Every 6 hours — deletes closed cases untouched for {settings.Storage.DeleteClosedCasesAfterDays.ToString(CultureInfo.InvariantCulture)} days"
            : "Idle — closed cases are kept forever (Storage:DeleteClosedCasesAfterDays is 0)"),
        new("Sentinel audit ledger shipping", shipper.CanShipAudit
            ? "Every 1 minute (backoff up to 15 minutes on errors) — ships new audit ledger entries to the Sentinel Data Collection Rule"
            : "Off — Sentinel DCR endpoint or immutable ID is not configured"),
        new("Microsoft Teams alert queue", settings.Notifications.Address is not null
            ? "Active — sends case alerts to the configured Teams workflow webhook"
            : "Off — NOTIFICATIONS_WEBHOOK_URL is not configured")
    ];

    /// <summary>Inventory of which secrets and credentials are configured (presence only — never values).</summary>
    private static IReadOnlyList<SystemSetting> DescribeSecrets(SettingsInForce settings)
    {
        var (security, saml, kasm, sentinel, defender, notifications) =
            (settings.Security, settings.Saml, settings.Kasm, settings.Sentinel, settings.Defender, settings.Notifications);
        static string Status(bool isSet, string envHint) => isSet ? $"Configured ({envHint})" : $"Not set ({envHint})";
        var activeApiKeys = security.ApiKeys.Count(k => !string.IsNullOrWhiteSpace(k.Secret));
        return
        [
            new("Session & chamber encryption key", Status(!string.IsNullOrWhiteSpace(security.SessionEncryptionKeyBase64), "SECURITY_SESSION_ENCRYPTION_KEY_BASE64")),
            new("API keys", activeApiKeys > 0
                ? $"{activeApiKeys.ToString(CultureInfo.InvariantCulture)} configured (SOAR_API_KEY_SECRET / Security__ApiKeys__*) — see Access control -> Keys and tokens"
                : "None configured (SOAR_API_KEY_SECRET / Security__ApiKeys__0__Secret)"),
            new("SAML IdP signing certificate(s)", Status(IdpCertificates.LastExpiryUtc(saml.IdpSigningCertificatesPem) is not null, "SAML2_IDP_SIGNING_CERT_PEM / SAML2_IDP_SIGNING_CERT_PEM_NEXT")),
            new("Metrics bearer token", Status(!string.IsNullOrWhiteSpace(security.MetricsToken), "SECURITY_METRICS_TOKEN")),
            new("Firewall block-list token", Status(!string.IsNullOrWhiteSpace(security.BlockListToken), "SECURITY_BLOCK_LIST_TOKEN")),
            new("Kasm API credentials", kasm.Enabled
                ? Status(!string.IsNullOrWhiteSpace(kasm.ApiKey) && !string.IsNullOrWhiteSpace(kasm.ApiKeySecret), "KASM_API_KEY / KASM_API_KEY_SECRET")
                : "Not used (KASM_ENABLED=false)"),
            new("Azure Entra / Sentinel / Defender auth", !(sentinel.Enabled || defender.Enabled)
                ? "Not used (Sentinel and Defender off)"
                : sentinel.UseManagedIdentity
                    ? "Managed Identity (SENTINEL_USE_MANAGED_IDENTITY=true)"
                    : Status(!string.IsNullOrWhiteSpace(sentinel.ClientSecret), "SENTINEL_CLIENT_SECRET")),
            new("Sentinel webhook HMAC secret", Status(!string.IsNullOrWhiteSpace(sentinel.WebhookHmacSecret), "SENTINEL_WEBHOOK_HMAC_SECRET")),
            new("Microsoft Teams workflow webhook", Status(notifications.Address is not null, "NOTIFICATIONS_WEBHOOK_URL"))
        ];
    }
}
