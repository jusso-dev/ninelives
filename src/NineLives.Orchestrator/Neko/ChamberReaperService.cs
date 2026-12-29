using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NineLives.Core.Interfaces;

namespace NineLives.Orchestrator.Neko;

public sealed class ChamberReaperService : BackgroundService
{
    private static readonly TimeSpan ReapInterval = TimeSpan.FromSeconds(30);

    private readonly INekoChamberOrchestrator _orchestrator;
    private readonly ILogger<ChamberReaperService> _logger;

    public ChamberReaperService(
        INekoChamberOrchestrator orchestrator,
        ILogger<ChamberReaperService> logger)
    {
        _orchestrator = orchestrator;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "NineLives ChamberReaperService started (sweep interval: {IntervalSeconds}s).",
            ReapInterval.TotalSeconds);

        using var timer = new PeriodicTimer(ReapInterval);

        try
        {
            // Sweep immediately on startup so chambers left terminating or expired across a crash are cleaned up right away.
            await SweepOnceAsync(stoppingToken).ConfigureAwait(false);

            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await SweepOnceAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Expected on graceful host shutdown.
        }

        _logger.LogInformation("NineLives ChamberReaperService stopped.");
    }

    private async Task SweepOnceAsync(CancellationToken stoppingToken)
    {
        try
        {
            var reaped = await _orchestrator.ReapExpiredChambersAsync(stoppingToken).ConfigureAwait(false);
            if (reaped > 0)
            {
                _logger.LogInformation(
                    "ChamberReaperService automatically burned {ReapedCount} expired detonation chamber(s).",
                    reaped);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled error during scheduled chamber reap sweep.");
        }
    }
}
