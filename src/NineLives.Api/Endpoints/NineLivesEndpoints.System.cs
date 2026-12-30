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

            return Results.Ok(new SystemStatusResponse(
                BuildInfo.Version, BuildInfo.Commit, StartedAtUtc, ConnectionsOf(settings, monitor, warnings), allWarnings, await store.GetStorageHealthAsync(TimeSpan.FromSeconds(10), ct), await DescribeSettingsAsync(settings, shipper, store, ct), await SourcesOfAsync(settings, store, ct)));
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
            var (proxyUri, _) = OutboundProxy.InspectEnvironment();
            var proxyCheck = results.FirstOrDefault(r => r.Name == ConnectionMonitor.OutboundProxy);
            if (proxyCheck is not null)
            {
                var proxyHost = proxyUri is not null ? OutboundProxy.DisplayUrl(proxyUri) : "env";
                if (proxyCheck.Problem is null)
                {
                    monitor.Succeeded(ConnectionMonitor.OutboundProxy, proxyHost);
                }
                else
                {
                    monitor.Failed(ConnectionMonitor.OutboundProxy, proxyHost, proxyCheck.Problem, isOutage: true);
                }
            }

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

    private static async Task<IReadOnlyList<SystemSetting>> DescribeSettingsAsync(SettingsInForce settings, ISentinelSoarClient shipper, IAuditAndCaseStore store, CancellationToken ct)
    {
        var (security, saml, defender, kasm, neko, storage) = (settings.Security, settings.Saml, settings.Defender, settings.Kasm, settings.Neko, settings.Storage);
        static string Count(double number, string one) => $"{number.ToString("0.#", CultureInfo.InvariantCulture)} {one}{(number is 1 ? string.Empty : "s")}";
        static string Duration(TimeSpan time) => time.TotalHours >= 1 ? Count(time.TotalHours, "hour") : Count(time.TotalMinutes, "minute");
        var (everybody, admins) = (security.SessionLifetime([]), security.SessionLifetime([NineLivesRoles.PlatformAdmin]));
        var domains = defender.ProtectedDomains.Where(d => !string.IsNullOrWhiteSpace(d)).ToList();
        var (ttl, longest, places, hold, isSimulated) = kasm.Enabled
            ? (kasm.DefaultTtlMinutes, kasm.MaxTtlMinutes, kasm.MaxConcurrentChambers, kasm.QuarantineHoldHours, kasm.DryRunMode)
            : (neko.DefaultTtlMinutes, neko.MaxTtlMinutes, neko.MaxConcurrentChambers, neko.QuarantineHoldHours, neko.DryRunMode);
        var waiting = shipper.CanShipAudit ? Math.Max(0, (await store.GetRecentAuditVerificationAsync(ProbeVerificationMaxAge, ct)).TotalEntries - await store.GetAuditShippingPositionAsync(ct)) : 0;
        var (proxyUri, proxyWarning) = OutboundProxy.InspectEnvironment();
        var outboundProxyValue = proxyUri is not null
            ? OutboundProxy.DisplayUrl(proxyUri)
            : proxyWarning is not null
                ? "Invalid (check warnings)"
                : "Direct (no proxy)";
        return
        [
            new("Your domains", domains.Count > 0 ? string.Join(", ", domains) : "None are set"),
            new("Outbound proxy", outboundProxyValue),
            new("Closed cases", storage.DeleteClosedCasesAfterDays > 0 ? $"Deleted {Count(storage.DeleteClosedCasesAfterDays, "day")} after the last change" : "Kept for ever"),
            new("Copy of the ledger in Sentinel", !shipper.CanShipAudit ? "Off" : waiting == 0 ? "Up to date" : $"{Count(waiting, "entry").Replace("entrys", "entries", StringComparison.Ordinal)} waiting"),
            new("Sessions", admins == everybody ? $"End after {Duration(everybody)}" : $"End after {Duration(everybody)}, those of administrators after {Duration(admins)}"),
            new("Certificate of the identity provider", !saml.Enabled ? "Single sign-on is off" : IdpCertificates.LastExpiryUtc(saml.IdpSigningCertificatesPem) is { } expiry ? $"Ends on {expiry.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}" : "None that can be read"),
            new("Removing emails", defender is { Enabled: true, AllowEmailRemoval: true } ? "Allowed for administrators" : "Off"),
            new("Messages to Teams", settings.Notifications.Address is null ? "Off" : $"{settings.Notifications.MinimumVerdict switch { ThreatVerdict.Malicious => "Malicious", ThreatVerdict.Suspicious => "Malicious and suspicious", _ => "All" }} cases from playbooks that nobody has, and reports with a message"),
            new("Chambers", $"{Count(ttl, "minute")}, at most {longest.ToString(CultureInfo.InvariantCulture)}, and {places.ToString(CultureInfo.InvariantCulture)} at once{(isSimulated ? ". Simulated, no browser is started" : string.Empty)}"),
            new("Quarantined chambers", hold > 0 ? $"Kept for {Count(hold, "hour")}" : "End when their own time is over"),
            new("Largest file", $"{(security.EffectiveMaxSampleSizeBytes / (1024.0 * 1024)).ToString("0.#", CultureInfo.InvariantCulture)} MiB"),
            new("Requests", security.RateLimitRequestsPerMinute > 0 ? $"At most {security.RateLimitRequestsPerMinute.ToString(CultureInfo.InvariantCulture)} a minute for each API key, and three times as many for each person" : "Not limited")
        ];
    }
}
