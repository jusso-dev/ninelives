using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace NineLives.Orchestrator.Connections;

/// <summary>
/// Tries a connection again that has failed. Otherwise one lost answer in the evening would keep the alert going until
/// somebody needs the service in the morning. As long as everything works, it asks nobody.
/// </summary>
public sealed class ConnectionWatchService(ConnectionMonitor monitor, ConnectionChecker checker, TimeProvider clock, ILogger<ConnectionWatchService> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);
    private static readonly string[] Watched = [ConnectionMonitor.Entra, ConnectionMonitor.Sentinel, ConnectionMonitor.Defender, ConnectionMonitor.Kasm, ConnectionMonitor.Cyberbro];

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (true)
            {
                await Task.Delay(Interval, clock, stoppingToken).ConfigureAwait(false);
                try
                {
                    await TryFailingAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "The connections that have failed could not be tried again.");
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // The service stops
        }
    }

    public async Task TryFailingAsync(CancellationToken ct)
    {
        var failing = Watched.Where(name => monitor.Get(name).Problem is not null).ToList();
        if (failing.Count > 0)
        {
            await checker.CheckAsync(ct, failing).ConfigureAwait(false);
        }
    }
}
