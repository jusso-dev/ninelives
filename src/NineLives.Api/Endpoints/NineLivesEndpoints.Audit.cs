using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Security.Middleware;

namespace NineLives.Api.Endpoints;

/// <summary>The audit ledger and its exports.</summary>
public static partial class NineLivesEndpoints
{
    /// <summary>The ledger stores "M\u00FCller", which nobody finds in a spreadsheet.</summary>
    private static string WithPlainLetters(string json, out string? riskAvailability)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            riskAvailability = AuditRiskAvailability(document.RootElement);
            using var text = new MemoryStream();
            using (var writer = new Utf8JsonWriter(text, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            {
                document.WriteTo(writer);
            }

            return Encoding.UTF8.GetString(text.GetBuffer(), 0, (int)text.Length);
        }
        catch (JsonException)
        {
            riskAvailability = null;
            return json;
        }
    }

    private static string? AuditRiskAvailability(JsonElement details)
    {
        if (details.ValueKind != JsonValueKind.Object || !details.TryGetProperty("riskScore", out var raw))
        {
            return null;
        }

        var known = details.TryGetProperty("verdict", out var verdict) && Enum.TryParse<ThreatVerdict>(verdict.ToString(), out var parsed)
            ? parsed : ThreatVerdict.Unknown;
        return int.TryParse(raw.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var score)
            && RiskScores.Available(score, known) ? "yes" : "no";
    }

    private static void MapAuditEndpoints(WebApplication app)
    {
        app.MapGet("/api/v1/audit", async (
            HttpContext http,
            IAuditAndCaseStore store,
            IAuditHashChain hashChain,
            IIocExtractor iocExtractor,
            int? limit,
            long? afterSequenceId,
            string? q,
            string? actor,
            string? outcome,
            string? from,
            string? before,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var _, out var errorResult, NineLivesPermissions.AuditRead))
            {
                return errorResult!;
            }

            if (!TryParseTime(from, out var first) || !TryParseTime(before, out var end))
            {
                return UnknownTime();
            }

            if (afterSequenceId is not null && ((first ?? end) is not null || !string.IsNullOrWhiteSpace(q + actor + outcome)))
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", "'afterSequenceId' reads the whole ledger page by page, so it cannot be used with a filter."));
            }

            if (RefuseUnlessInRange("limit", limit, 1, 1000) is { } refusal)
            {
                return refusal;
            }

            var count = limit ?? 100;
            // Reading the ledger page by page, oldest first, or the newest that match
            var (entries, matching) = afterSequenceId is not null
                ? (await store.GetAuditEntriesAsync(count, afterSequenceId, ct), 0)
                : await store.SearchAuditAsync(new AuditQuery(q, outcome, count, first, end, Actor: actor) { RefangedSearch = q is null ? null : iocExtractor.Refang(q) }, ct);

            // Everything is read again only every 15 minutes, but nobody should see an altered entry that is called valid
            var health = entries.Any(e => !hashChain.IsUnchanged(e))
                ? await store.VerifyAuditChainAsync(ct)
                : await store.GetRecentAuditVerificationAsync(TimeSpan.Zero, ct);
            return Results.Ok(new AuditQueryResponse(entries, entries.Count, health, afterSequenceId is null ? matching : health.TotalEntries));
        }).RequirePermission(NineLivesPermissions.AuditRead);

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
        }).RequirePermission(NineLivesPermissions.AuditRead);

        // For an auditor or a manager: who did what in this month
        app.MapGet("/api/v1/audit/export.csv", async (HttpContext http, IAuditAndCaseStore store, IIocExtractor iocExtractor, ISessionRevocationStore sessions, string? q, string? actor, string? outcome, string? from, string? before, CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.AuditExport))
            {
                return errorResult!;
            }

            if (!TryParseTime(from, out var first) || !TryParseTime(before, out var end))
            {
                return UnknownTime();
            }

            var (entries, matching) = await store.SearchAuditAsync(new AuditQuery(q, outcome, From: first, Before: end, IsExport: true, Actor: actor) { RefangedSearch = q is null ? null : iocExtractor.Refang(q) }, ct);
            if (IsSessionEnded(principal!, sessions))
            {
                return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("SessionEnded", "Your sessions were ended by an administrator. Sign in again."));
            }

            if (matching > entries.Count)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", $"{matching} entries match, and a table can have {AuditQuery.MaxExport}. Choose a shorter time."));
            }

            var exported = await store.AppendAuditAsync(new LedgerEntry(
                AuditActor.From(principal!, http.GetClientIp()), "audit.export", "AuditLedger", "csv", "Success",
                new() { ["entries"] = entries.Count.ToString(CultureInfo.InvariantCulture), ["filters"] = http.Request.QueryString.Value ?? string.Empty }));
            string?[] headings = ["Entry", "Time (UTC)", "Actor", "Role", "Signed in with", "Address", "Action", "Kind", "Resource", "Outcome", "Details", "Hash", "Risk score available"];
            return Results.File(
                CsvTable.Write(entries.Select(e => (IReadOnlyList<string?>)
                [
                    e.SequenceId.ToString(CultureInfo.InvariantCulture), e.TimestampUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), e.Actor, e.ActorRole, e.AuthMethod, e.SourceIp,
                    e.Action, e.ResourceType, e.ResourceId, e.Outcome, WithPlainLetters(e.DetailsJson, out var available), e.EntryHash, available
                ]).Prepend(headings)),
                "text/csv; charset=utf-8",
                $"ninelives-ledger-{DateTimeOffset.UtcNow:yyyyMMdd-HHmm}-entry-{exported.SequenceId}.csv");
        }).RequirePermission(NineLivesPermissions.AuditExport);

        app.MapGet("/api/v1/audit/export/cef", async (
            HttpContext http,
            IAuditAndCaseStore store,
            IAuditHashChain hashChain,
            ISessionRevocationStore sessions,
            int? limit,
            long? afterSequenceId,
            bool? complete,
            CancellationToken ct) =>
        {
            if (RequirePermission(http, out var principal, out var errorResult, NineLivesPermissions.AuditExport))
            {
                return errorResult!;
            }

            if (RefuseUnlessInRange("limit", limit, 1, 5000) is { } refusal)
            {
                return refusal;
            }

            if (complete == true)
            {
                return await ExportWholeLedgerAsync(http, store, hashChain, sessions, principal!, ct);
            }

            var entries = await store.GetAuditEntriesAsync(limit ?? 500, afterSequenceId, ct);
            if (IsSessionEnded(principal!, sessions))
            {
                return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("SessionEnded", "Your sessions were ended by an administrator. Sign in again."));
            }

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
                    actorRole: principal.RoleNames,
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
        }).RequirePermission(NineLivesPermissions.AuditExport);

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
        }).RequirePermission(NineLivesPermissions.AdminAuditShip);
    }

    private static IResult UnknownTime() =>
        Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", "Write 'from' and 'before' as 2026-12-31 or 2026-12-31T08:00:00Z."));

    private static bool IsSessionEnded(AuthenticatedPrincipal principal, ISessionRevocationStore sessions) =>
        !principal.AuthMethod.Equals("ApiKey", StringComparison.OrdinalIgnoreCase) &&
        (sessions.Deadline(principal) == DateTimeOffset.MinValue ||
         (sessions.GetSessionsEndedBefore(principal.Email) is { } endedAt && principal.IssuedAtUtc <= endedAt));

    /// <summary>A file with every entry up to now, oldest first, which is written while it is read.</summary>
    private static async Task<IResult> ExportWholeLedgerAsync(
        HttpContext http,
        IAuditAndCaseStore store,
        IAuditHashChain hashChain,
        ISessionRevocationStore sessions,
        AuthenticatedPrincipal principal,
        CancellationToken ct)
    {
        if (IsSessionEnded(principal, sessions))
        {
            return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("SessionEnded", "Your sessions were ended by an administrator. Sign in again."));
        }

        // Its own entry is the last one in the file, which shows where the file was meant to end
        var end = await store.AppendAuditAsync(
            actor: principal.Email,
            actorRole: principal.RoleNames,
            authMethod: principal.AuthMethod,
            sourceIp: http.GetClientIp(),
            action: "audit.export",
            resourceType: "AuditLedger",
            resourceId: "cef",
            outcome: "Success",
            detailsJson: SerializeDetails("entries", "all"),
            ct: ct);

        http.Response.Headers["X-NineLives-Last-Sequence-Id"] = end.SequenceId.ToString(CultureInfo.InvariantCulture);

        return Results.Stream(
            async output =>
            {
                var writer = new StreamWriter(output, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), leaveOpen: true);
                var aborted = false;
                try
                {
                    async Task AbortIncompleteAsync(long sequenceWritten)
                    {
                        aborted = true;
                        try
                        {
                            using var markerTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                            markerTimeout.CancelAfter(TimeSpan.FromSeconds(2));
                            await writer.WriteLineAsync($"# INCOMPLETE: NineLives stopped this export at sequence {sequenceWritten.ToString(CultureInfo.InvariantCulture)} of {end.SequenceId.ToString(CultureInfo.InvariantCulture)} because the session ended.".AsMemory(), markerTimeout.Token);
                            await writer.FlushAsync(markerTimeout.Token);
                        }
                        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
                        {
                            // Best-effort marker: client already disconnected or stalled under backpressure.
                        }

                        http.Abort();
                    }

                    for (long after = 0; after < end.SequenceId;)
                    {
                        // Stop streaming immediately if an administrator ended this user's sessions mid-download.
                        // Write a clear non-CEF trailer before aborting so any partially saved file is unmistakably incomplete.
                        if (IsSessionEnded(principal, sessions))
                        {
                            await AbortIncompleteAsync(after);
                            return;
                        }

                        var entries = await store.GetAuditEntriesAsync(1000, after, ct);
                        if (IsSessionEnded(principal, sessions))
                        {
                            await AbortIncompleteAsync(after);
                            return;
                        }

                        foreach (var entry in entries.Where(e => e.SequenceId <= end.SequenceId))
                        {
                            if (IsSessionEnded(principal, sessions))
                            {
                                await AbortIncompleteAsync(entry.SequenceId - 1);
                                return;
                            }
                            await writer.WriteLineAsync(hashChain.FormatAsCef(entry));
                        }

                        await writer.FlushAsync(ct);
                        after = entries.Count > 0 ? entries[^1].SequenceId : end.SequenceId;
                    }
                }
                finally
                {
                    if (!aborted)
                    {
                        await writer.DisposeAsync();
                    }
                }
            },
            "text/plain; charset=utf-8",
            $"ninelives-audit-{end.TimestampUtc:yyyyMMdd-HHmmss}.cef");
    }
}
