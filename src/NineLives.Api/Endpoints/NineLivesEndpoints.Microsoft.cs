using System.Text.Json;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Middleware;

namespace NineLives.Api.Endpoints;

/// <summary>Microsoft Defender XDR and Microsoft Sentinel.</summary>
public static partial class NineLivesEndpoints
{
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

        MapDefenderUnblock(app);
    }

    private static void MapDefenderUnblock(WebApplication app) =>
        app.MapPost("/api/v1/cases/{caseId}/defender/unblock", async (
            HttpContext http,
            string caseId,
            DefenderUnblockRequest request,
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
                var updated = await workflow.UnblockCaseIndicatorsAsync(caseId, request, principal!, http.GetClientIp(), ct);
                return updated is null ? CaseNotFound(caseId) : Results.Ok(updated.WithoutChamberAccessUrls());
            }
            catch (ArgumentException ex)
            {
                return Results.Json(new ErrorResponse("ValidationError", ex.Message), NineLivesJsonContext.Default.ErrorResponse, statusCode: 400);
            }
        });

    private static IResult DefenderDisabled() => Results.Json(
        new ErrorResponse("DefenderNotConfigured", "Microsoft Defender integration is disabled. Set Defender:Enabled and grant the application permissions."),
        NineLivesJsonContext.Default.ErrorResponse,
        statusCode: StatusCodes.Status503ServiceUnavailable);

    private static void MapSentinelSoar(WebApplication app)
    {
        app.MapPost("/api/v1/sentinel/incidents/ingest", async (
            HttpContext http,
            ISentinelHmacValidator hmacValidator,
            IDetonationWorkflowService workflow,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            var rawBody = await ReadBodyAsync(http, ct);

            var principal = http.GetPrincipal();
            var hasSoarPermission = principal is not null && principal.HasPermission(NineLivesPermissions.SentinelIngest);

            var sigHeader = http.Request.Headers[NineLivesAuthKeys.SentinelSignatureHeaderName].ToString();
            var tsHeader = http.Request.Headers[NineLivesAuthKeys.SentinelTimestampHeaderName].ToString();
            var hmacValid = !string.IsNullOrWhiteSpace(sigHeader) &&
                            hmacValidator.ValidateSignature(rawBody, sigHeader, string.IsNullOrWhiteSpace(tsHeader) ? null : tsHeader);

            if (!hmacValid && !hasSoarPermission)
            {
                await AuditOpenEndpointAsync(
                    http, store, "sentinel.ingest.rejected", "SentinelWebhook", "SentinelIncident", "unknown",
                    "Invalid HMAC signature and missing sentinel:ingest permission");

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

            // Triage takes a minute and no longer needs the body
            rawBody = [];
            RequestBodyLimitMiddleware.Release(http);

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

    private static async Task<byte[]> ReadBodyAsync(HttpContext http, CancellationToken ct)
    {
        // The size is within the limit for this caller, so memory for exactly that much can be reserved
        using var buffer = new MemoryStream((int)(http.Request.ContentLength ?? 0));
        await http.Request.Body.CopyToAsync(buffer, ct);
        return buffer.Length == buffer.Capacity ? buffer.GetBuffer() : buffer.ToArray();
    }
}
