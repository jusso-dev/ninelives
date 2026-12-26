using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Persistence;

/// <summary>
/// Checks the ledger also when nobody looks at the console or reads the metrics. What it finds goes into the log and, as an
/// entry, to Sentinel, where whoever has changed the ledger cannot remove it.
/// </summary>
public sealed class LedgerWatchService(IAuditAndCaseStore store, TimeProvider clock, ILogger<LedgerWatchService> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);
    private string? _reported;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (true)
            {
                try
                {
                    await CheckAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "The audit ledger could not be checked. This is tried again in {Minutes} minutes.", Interval.TotalMinutes);
                }

                await Task.Delay(Interval, clock, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // The service stops
        }
    }

    public async Task CheckAsync(CancellationToken ct)
    {
        var result = await store.GetRecentAuditVerificationAsync(TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
        if (result.IsValid || result.FailureReason == _reported)
        {
            return;
        }

        logger.LogCritical("The audit ledger was changed outside NineLives. {Reason}", result.FailureReason);
        var actor = AuditActor.System("ledger-watch");
        var details = new Dictionary<string, string> { ["reason"] = result.FailureReason ?? string.Empty };
        await store.AppendAuditAsync(
            actor.Name, actor.Role, actor.AuthMethod, actor.SourceIp, "audit.chain.broken", "AuditLedger",
            result.FirstBrokenSequenceId?.ToString(CultureInfo.InvariantCulture) ?? "unknown", "Failed",
            JsonSerializer.Serialize(details, OrchestratorJsonContext.Default.DictionaryStringString), ct).ConfigureAwait(false);

        // Only now, because an alarm that could not be written has to be written the next time
        _reported = result.FailureReason;
    }
}
