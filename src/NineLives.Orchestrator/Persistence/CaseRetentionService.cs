using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;

namespace NineLives.Orchestrator.Persistence;

/// <summary>Deletes closed cases some time after their last change, when the operator has asked for it.</summary>
public sealed class CaseRetentionService(
    IAuditAndCaseStore store,
    IOptions<StorageOptions> options,
    TimeProvider clock,
    ILogger<CaseRetentionService> logger) : BackgroundService
{
    private const int CasesAtOnce = 100;
    private static readonly TimeSpan Interval = TimeSpan.FromHours(6);

    // Somebody who notices a wrong number at the start still has time to stop the service
    private static readonly TimeSpan FirstDelay = TimeSpan.FromMinutes(15);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var days = options.Value.DeleteClosedCasesAfterDays;
        if (days <= 0)
        {
            return;
        }

        logger.LogWarning("Closed cases are deleted {Days} days after their last change (Storage:DeleteClosedCasesAfterDays), for the first time in {Minutes} minutes.", days, FirstDelay.TotalMinutes);
        try
        {
            for (var delay = FirstDelay; ; delay = Interval)
            {
                await Task.Delay(delay, clock, stoppingToken).ConfigureAwait(false);
                try
                {
                    await DeleteOldCasesAsync(days, stoppingToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "Old cases could not be deleted. This is tried again in {Hours} hours.", Interval.TotalHours);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // The service stops
        }
    }

    public async Task<int> DeleteOldCasesAsync(int days, CancellationToken ct)
    {
        var unchangedSince = clock.GetUtcNow().AddDays(-days);
        var total = 0;
        int count;
        do
        {
            // Few at once, because nobody else can change a case meanwhile
            count = await store.DeleteClosedCasesAsync(unchangedSince, CasesAtOnce, ct).ConfigureAwait(false);
            total += count;
        }
        while (count > 0);

        if (total > 0)
        {
            logger.LogInformation("Deleted {Count} closed cases and ended chambers that nobody had changed since {UnchangedSince:u}.", total, unchangedSince);
        }

        return total;
    }
}
