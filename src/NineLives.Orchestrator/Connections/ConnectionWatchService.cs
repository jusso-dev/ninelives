using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace NineLives.Orchestrator.Connections;

/// <summary>
/// Tries a connection again that has failed. Otherwise one lost answer in the evening would keep the alert going until
/// somebody needs the service in the morning. As long as everything works, it asks nobody.
/// </summary>
public sealed class ConnectionWatchService(ConnectionMonitor monitor, ConnectionChecker checker, TimeProvider clock, ILogger<ConnectionWatchService> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(2);
    private static readonly string[] Watched = [ConnectionMonitor.Entra, ConnectionMonitor.Sentinel, ConnectionMonitor.Defender, ConnectionMonitor.Kasm, ConnectionMonitor.Cyberbro, ConnectionMonitor.OutboundProxy];

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            // Probe a configured outbound proxy shortly after startup without blocking the console from serving requests,
            // so a broken or 407-requiring proxy is visible on System right away and clears automatically when it recovers.
            var (proxyUri, proxyWarning) = NineLives.Core.Services.OutboundProxy.InspectEnvironment();
            if (proxyUri is not null || proxyWarning is not null)
            {
                try
                {
                    await checker.CheckAsync(stoppingToken, [ConnectionMonitor.OutboundProxy]).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogWarning(ex, "Initial outbound proxy check failed.");
                }
            }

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
        var failing = Watched.Where(name => monitor.Get(name) is { Problem: not null } or { CheckProblem: not null }).ToList();
        if (failing.Count > 0)
        {
            await checker.CheckAsync(ct, failing).ConfigureAwait(false);
        }
    }
}
