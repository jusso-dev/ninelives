using System.Text.Json;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Auth;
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
            return updated is null ? CaseNotFound(caseId) : Results.Ok(AnswerFor(updated, principal!));
        }).RequirePermission(NineLivesPermissions.DefenderHunt);

        app.MapPost("/api/v1/cases/{caseId}/defender/emails", async (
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

            var updated = await workflow.FindEmailCopiesAsync(caseId, principal!, http.GetClientIp(), ct);
            return updated is null ? CaseNotFound(caseId) : Results.Ok(AnswerFor(updated, principal!));
        }).RequirePermission(NineLivesPermissions.DefenderHunt);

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
        }).RequirePermission(NineLivesPermissions.DefenderBlock);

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
                return updated is null ? CaseNotFound(caseId) : Results.Ok(AnswerFor(updated, principal!));
            }
            catch (ArgumentException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.DefenderBlock);

        MapDefenderUnblock(app);
        MapEmailMove(app, "/api/v1/cases/{caseId}/defender/emails/remove", back: false);
        MapEmailMove(app, "/api/v1/cases/{caseId}/defender/emails/return", back: true);
    }

    private static void MapEmailMove(WebApplication app, string path, bool back) =>
        app.MapPost(path, async (
            HttpContext http,
            string caseId,
            DefenderEmailRequest request,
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

            if (!defender.CanRemoveEmails)
            {
                return Refuse(StatusCodes.Status503ServiceUnavailable, new ErrorResponse("EmailRemovalNotConfigured", "NineLives may not change mailboxes. Set Defender:AllowEmailRemoval and grant the application permission."));
            }

            try
            {
                var updated = await workflow.MoveEmailCopiesAsync(caseId, request, back, principal!, http.GetClientIp(), ct);
                return updated is null ? CaseNotFound(caseId) : Results.Ok(AnswerFor(updated, principal!));
            }
            catch (ArgumentException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.DefenderBlock);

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
                return updated is null ? CaseNotFound(caseId) : Results.Ok(AnswerFor(updated, principal!));
            }
            catch (ArgumentException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", ex.Message));
            }
        }).RequirePermission(NineLivesPermissions.DefenderBlock);

    private static IResult DefenderDisabled() => Refuse(StatusCodes.Status503ServiceUnavailable, new ErrorResponse("DefenderNotConfigured", "Microsoft Defender integration is disabled. Set Defender:Enabled and grant the application permissions."));

    private static void MapSentinelSoar(WebApplication app)
    {
        app.MapPost("/api/v1/sentinel/incidents/ingest", async (
            HttpContext http,
            ISentinelHmacValidator hmacValidator,
            KeyUse keyUse,
            IDetonationWorkflowService workflow,
            IAuditAndCaseStore store,
            CancellationToken ct) =>
        {
            var rawBody = await ReadBodyAsync(http, ct);

            var principal = http.GetPrincipal();
            var hasSoarPermission = principal is not null && principal.HasPermission(NineLivesPermissions.SentinelIngest);

            var sigHeader = http.Request.Headers[NineLivesAuthKeys.SentinelSignatureHeaderName].ToString();
            var tsHeader = http.Request.Headers[NineLivesAuthKeys.SentinelTimestampHeaderName].ToString();
            var problem = string.IsNullOrWhiteSpace(sigHeader)
                ? "The request has no signature and no API key with sentinel:ingest."
                : hmacValidator.FindProblem(rawBody, sigHeader, string.IsNullOrWhiteSpace(tsHeader) ? null : tsHeader);

            if (problem is not null && !hasSoarPermission)
            {
                await AuditOpenEndpointAsync(
                    http, store, "sentinel.ingest.rejected", "SentinelWebhook", "SentinelIncident", "unknown",
                    problem);

                if (principal is not null)
                {
                    return Refuse(StatusCodes.Status403Forbidden, new ErrorResponse("Forbidden", $"Insufficient permissions for role '{principal.RoleNames}'. Required permission: '{NineLivesPermissions.SentinelIngest}'."));
                }

                return Refuse(StatusCodes.Status401Unauthorized, new ErrorResponse("Unauthorized", "A valid signature or an API key with the role SoarAutomation is required. The audit ledger has the reason."));
            }

            SentinelIncidentWebhookPayload? payload;
            try
            {
                payload = JsonSerializer.Deserialize(rawBody, NineLivesJsonContext.Default.SentinelIncidentWebhookPayload);
            }
            catch (JsonException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("InvalidPayload", InvalidRequestException.From(ex).Message));
            }

            if (payload is null || string.IsNullOrWhiteSpace(payload.IncidentId) || string.IsNullOrWhiteSpace(payload.Title))
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", "IncidentId and Title are required."));
            }

            if (principal is null)
            {
                keyUse.Note(KeyUse.Webhook);
            }

            // Triage takes a minute and no longer needs the body
            rawBody = [];
            RequestBodyLimitMiddleware.Release(http);

            var effectivePrincipal = principal ?? new AuthenticatedPrincipal(
                Subject: "sentinel-playbook",
                DisplayName: "Microsoft Sentinel Playbook",
                Email: Automation.SentinelWebhook,
                Roles: [NineLivesRoles.SoarAutomation],
                AuthMethod: "SentinelHMAC",
                SessionId: $"hmac-{Guid.NewGuid():N}"[..16],
                IssuedAtUtc: DateTimeOffset.UtcNow,
                ExpiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(5));

            try
            {
                var result = await workflow.HandleSentinelIncidentAsync(payload, effectivePrincipal, http.GetClientIp(), ct);
                var answer = result.Existing
                    ? await ExistingCaseAnswerAsync(result.Case, effectivePrincipal, store)
                    : AnswerFor(result.Case, effectivePrincipal);
                return Results.Ok(result with { Case = answer });
            }
            catch (ArgumentException ex)
            {
                return Refuse(StatusCodes.Status400BadRequest, new ErrorResponse("ValidationError", ex.Message));
            }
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
        }).RequirePermission(NineLivesPermissions.SentinelWriteback);
    }

    private static async Task<byte[]> ReadBodyAsync(HttpContext http, CancellationToken ct)
    {
        // The size is within the limit for this caller, so memory for exactly that much can be reserved
        using var buffer = new MemoryStream((int)(http.Request.ContentLength ?? 0));
        await http.Request.Body.CopyToAsync(buffer, ct);
        return buffer.Length == buffer.Capacity ? buffer.GetBuffer() : buffer.ToArray();
    }
}
