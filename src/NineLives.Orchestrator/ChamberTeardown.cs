using System.Text.Json;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator;

/// <summary>
/// Records a burn whose upstream session could not be confirmed destroyed. The chamber stays
/// <see cref="ChamberStatus.Terminating"/>: access is denied, it still counts against the quota, and the reaper
/// retries. Reporting it as burned would leave a live detonation session that nothing tracks.
/// </summary>
internal static class ChamberTeardown
{
    public static async Task<DetonationChamber> RecordFailureAsync(
        IAuditAndCaseStore store,
        DetonationChamber chamber,
        string provider,
        string reason,
        AuditActor actor)
    {
        var terminating = chamber with { Status = ChamberStatus.Terminating, BurnReason = reason };
        await store.SaveChamberAsync(terminating, CancellationToken.None).ConfigureAwait(false);

        // The reaper retries every 30 seconds; one ledger entry per failed burn is enough.
        var isBackgroundRetry = chamber.Status == ChamberStatus.Terminating &&
                                actor.IsSystem;
        if (!isBackgroundRetry)
        {
            await store.AppendAuditAsync(
                actor: actor.Name,
                actorRole: actor.Role,
                authMethod: actor.AuthMethod,
                sourceIp: actor.SourceIp,
                action: "chamber.burn",
                resourceType: "DetonationChamber",
                resourceId: chamber.ChamberId,
                outcome: "Failed",
                detailsJson: JsonSerializer.Serialize(
                    new Dictionary<string, string>
                    {
                        ["provider"] = provider,
                        ["caseId"] = chamber.CaseId,
                        ["upstreamId"] = chamber.ContainerId,
                        ["reason"] = reason,
                        ["failure"] = "Upstream session could not be confirmed destroyed; retrying automatically."
                    },
                    OrchestratorJsonContext.Default.DictionaryStringString)).ConfigureAwait(false);
        }

        return terminating;
    }

    public static UpstreamServiceException Failure(DetonationChamber chamber) =>
        new($"Chamber '{chamber.ChamberId}' could not be destroyed upstream. Access is blocked and NineLives will keep retrying.");
}
