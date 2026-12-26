using System.Globalization;
using System.Text;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Security.Middleware;

namespace NineLives.Api.Endpoints;

/// <summary>The audit ledger and its exports.</summary>
public static partial class NineLivesEndpoints
{
    private static void MapAuditEndpoints(WebApplication app)
    {
        app.MapGet("/api/v1/audit", async (
            HttpContext http,
            IAuditAndCaseStore store,
            IAuditHashChain hashChain,
            int? limit,
            long? afterSequenceId,
            string? q,
            string? outcome,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AuditRead))
            {
                return errorResult!;
            }

            var count = Math.Clamp(limit ?? 100, 1, 1000);
            // Reading the ledger page by page, oldest first, or the newest that match
            var (entries, matching) = afterSequenceId is not null
                ? (await store.GetAuditEntriesAsync(count, afterSequenceId, ct), 0)
                : await store.SearchAuditAsync(new AuditQuery(q, outcome, count), ct);

            // Everything is read again only every 15 minutes, but nobody should see an altered entry that is called valid
            var health = entries.Any(e => !hashChain.IsUnchanged(e))
                ? await store.VerifyAuditChainAsync(ct)
                : await store.GetRecentAuditVerificationAsync(TimeSpan.Zero, ct);
            return Results.Ok(new AuditQueryResponse(entries, entries.Count, health, afterSequenceId is null ? matching : health.TotalEntries));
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
            bool? complete,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.AuditExport))
            {
                return errorResult!;
            }

            if (complete == true)
            {
                return await ExportWholeLedgerAsync(http, store, hashChain, principal!, ct);
            }

            var entries = await store.GetAuditEntriesAsync(Math.Clamp(limit ?? 500, 1, 5000), afterSequenceId, ct);
            if ((entries.Count > 0 ? entries.Max(e => e.SequenceId) : afterSequenceId) is { } last)
            {
                // Lets a collector page through the whole ledger by passing this back as afterSequenceId
                http.Response.Headers["X-NineLives-Last-Sequence-Id"] = last.ToString(CultureInfo.InvariantCulture);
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

    /// <summary>A file with every entry up to now, oldest first, which is written while it is read.</summary>
    private static async Task<IResult> ExportWholeLedgerAsync(
        HttpContext http,
        IAuditAndCaseStore store,
        IAuditHashChain hashChain,
        AuthenticatedPrincipal principal,
        CancellationToken ct)
    {
        // Its own entry is the last one in the file, which shows where the file was meant to end
        var end = await store.AppendAuditAsync(
            actor: principal.Email,
            actorRole: principal.PrimaryRole,
            authMethod: principal.AuthMethod,
            sourceIp: http.GetClientIp(),
            action: "audit.export",
            resourceType: "AuditLedger",
            resourceId: "cef",
            outcome: "Success",
            detailsJson: SerializeDetails("entries", "all"),
            ct: ct);

        return Results.Stream(
            async output =>
            {
                await using var writer = new StreamWriter(output, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), leaveOpen: true);
                for (long after = 0; after < end.SequenceId;)
                {
                    var entries = await store.GetAuditEntriesAsync(1000, after, ct);
                    foreach (var entry in entries.Where(e => e.SequenceId <= end.SequenceId))
                    {
                        await writer.WriteLineAsync(hashChain.FormatAsCef(entry));
                    }

                    await writer.FlushAsync(ct);
                    after = entries.Count > 0 ? entries[^1].SequenceId : end.SequenceId;
                }
            },
            "text/plain; charset=utf-8",
            $"ninelives-audit-{end.TimestampUtc:yyyyMMdd-HHmmss}.cef");
    }
}
