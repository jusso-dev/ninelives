using Microsoft.Extensions.Logging;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Orchestrator;

/// <summary>Keeps the copy of a chamber stored on its case current. Standalone chambers have no case to update.</summary>
internal static class ChamberCaseLink
{
    public static async Task SyncAsync(IAuditAndCaseStore store, DetonationChamber chamber, ILogger logger)
    {
        try
        {
            await store.UpdateCaseAsync(chamber.CaseId, c => c.WithChamber(chamber), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // The chamber record is authoritative, so a failed copy must not fail a launch, quarantine or burn.
            logger.LogWarning(ex, "Could not update chamber {ChamberId} on case {CaseId}.", chamber.ChamberId, chamber.CaseId);
        }
    }
}
