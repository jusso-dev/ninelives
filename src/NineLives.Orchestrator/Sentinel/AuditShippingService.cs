using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Orchestrator.Sentinel;

/// <summary>
/// Sends every audit entry to Microsoft Sentinel in order. The position is stored next to the ledger and only moves
/// once Azure accepts a batch, so an outage or restart delays entries but never skips one.
/// </summary>
public sealed class AuditShippingService(
    IAuditAndCaseStore store,
    ISentinelSoarClient sentinel,
    ILogger<AuditShippingService> logger) : BackgroundService, IAuditShipper
{
    private const int EntriesPerRead = 500;
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan MaxRetryDelay = TimeSpan.FromMinutes(15);

    private readonly SemaphoreSlim _shippingLock = new(1, 1);

    public async Task<AuditShippingResult> ShipPendingAsync(CancellationToken ct = default)
    {
        if (!sentinel.CanShipAudit)
        {
            return new AuditShippingResult(Succeeded: false, Shipped: 0);
        }

        await _shippingLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var shipped = 0L;
            var position = await store.GetAuditShippingPositionAsync(ct).ConfigureAwait(false);
            while (true)
            {
                var entries = await store.GetAuditEntriesAsync(EntriesPerRead, position, ct).ConfigureAwait(false);
                if (entries.Count == 0)
                {
                    return new AuditShippingResult(Succeeded: true, shipped);
                }

                var accepted = await sentinel.ShipAuditEntriesToDcrAsync(entries, ct).ConfigureAwait(false);
                if (accepted is { } last)
                {
                    shipped += entries.Count(e => e.SequenceId <= last);
                    position = last;
                    await store.SetAuditShippingPositionAsync(position, CancellationToken.None).ConfigureAwait(false);
                }

                if (accepted != entries[^1].SequenceId)
                {
                    return new AuditShippingResult(Succeeded: false, shipped);
                }
            }
        }
        finally
        {
            _shippingLock.Release();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!sentinel.CanShipAudit)
        {
            return;
        }

        var failures = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                failures = (await ShipPendingAsync(stoppingToken).ConfigureAwait(false)).Succeeded ? 0 : failures + 1;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                failures++;
                logger.LogError(ex, "Shipping audit entries to Sentinel failed.");
            }

            var delay = failures == 0 ? Interval : TimeSpan.FromMinutes(Math.Min(Math.Pow(2, failures - 1), MaxRetryDelay.TotalMinutes));
            if (failures > 0)
            {
                logger.LogWarning("Audit entries are waiting to be shipped to Sentinel; retrying in {DelayMinutes} minute(s).", delay.TotalMinutes);
            }

            try
            {
                await Task.Delay(delay, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public override void Dispose()
    {
        _shippingLock.Dispose();
        base.Dispose();
    }
}
