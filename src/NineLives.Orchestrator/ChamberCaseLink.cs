using Microsoft.Extensions.Logging;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;

namespace NineLives.Orchestrator;

/// <summary>Keeps the copy of a chamber stored on its case current. Standalone chambers have no case to update.</summary>
internal static class ChamberCaseLink
{
    /// <param name="done">What somebody has just done with the chamber, for the history of the case.</param>
    public static async Task SyncAsync(IAuditAndCaseStore store, DetonationChamber chamber, ILogger logger, CaseActivity? done = null)
    {
        try
        {
            await store.UpdateCaseAsync(
                chamber.CaseId, c => done is null ? c.WithChamber(chamber) : c.WithChamber(chamber).WithActivity(done.Actor, done.Summary, done.Comment), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // The chamber record is authoritative, so a failed copy must not fail a launch, quarantine or burn.
            logger.LogWarning(ex, "Could not update chamber {ChamberId} on case {CaseId}.", chamber.ChamberId, chamber.CaseId);
        }
    }

    public const string NotStarted = "The isolated browser was not started";

    /// <summary>Such as "an isolated Firefox with hxxps://a[.]example".</summary>
    public static string Describe(DetonationChamber chamber) =>
        $"an isolated {chamber.BrowserProfile}{(string.IsNullOrEmpty(chamber.TargetUrl) ? string.Empty : $" with {CaseExplainer.Defang(chamber.TargetUrl)}")}";
}
