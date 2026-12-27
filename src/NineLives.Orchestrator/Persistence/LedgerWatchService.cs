using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Persistence;

/// <summary>
/// Checks the ledger and the disk also when nobody looks at the console or reads the metrics. What it finds goes into the log and, as an
/// entry, to Sentinel, where whoever has changed the ledger cannot remove it.
/// </summary>
public sealed class LedgerWatchService(IAuditAndCaseStore store, TimeProvider clock, ILogger<LedgerWatchService> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);
    private string? _reported;
    private string? _reportedMissing;
    private string? _reportedStorage;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (true)
            {
                try
                {
                    await CheckStorageAsync(stoppingToken).ConfigureAwait(false);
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

    /// <summary>The ledger cannot say that nothing can be saved any more, so this is only in the log, /readyz and the metrics.</summary>
    public async Task CheckStorageAsync(CancellationToken ct)
    {
        var storage = await store.GetStorageHealthAsync(TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
        var problem = storage.Problem ?? (storage.IsLow ? "The disk is almost full." : null);
        if (problem == _reportedStorage)
        {
            return;
        }

        _reportedStorage = problem;
        var megabytesLeft = storage.FreeBytes / (1024 * 1024);
        if (storage.Problem is not null)
        {
            logger.LogCritical("NineLives cannot save anything: no case, no sign-in and no entry in the ledger. {Problem} {MegabytesLeft} MB are free.", storage.Problem, megabytesLeft);
        }
        else if (problem is not null)
        {
            logger.LogWarning("The disk with the database has only {MegabytesLeft} MB left. When it is full, nobody can sign in.", megabytesLeft);
        }
        else
        {
            logger.LogInformation("The disk with the database has {MegabytesLeft} MB left, and NineLives can save again.", megabytesLeft);
        }
    }

    public async Task CheckAsync(CancellationToken ct)
    {
        var result = await store.GetRecentAuditVerificationAsync(TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
        if (store.MissingEntries is { } missing && missing != _reportedMissing)
        {
            await ReportAsync(missing, "newest entries", ct).ConfigureAwait(false);
            _reportedMissing = missing;
        }

        if (result.IsValid || result.FailureReason == _reported)
        {
            return;
        }

        await ReportAsync(result.FailureReason ?? string.Empty, result.FirstBrokenSequenceId?.ToString(CultureInfo.InvariantCulture) ?? "unknown", ct).ConfigureAwait(false);

        // Only now, because an alarm that could not be written has to be written the next time
        _reported = result.FailureReason;
    }

    private async Task ReportAsync(string reason, string where, CancellationToken ct)
    {
        logger.LogCritical("The audit ledger was changed outside NineLives. {Reason}", reason);
        var actor = AuditActor.System("ledger-watch");
        var details = new Dictionary<string, string> { ["reason"] = reason };
        await store.AppendAuditAsync(
            actor.Name, actor.Role, actor.AuthMethod, actor.SourceIp, "audit.chain.broken", "AuditLedger",
            where, "Failed",
            JsonSerializer.Serialize(details, OrchestratorJsonContext.Default.DictionaryStringString), ct).ConfigureAwait(false);
    }
}
