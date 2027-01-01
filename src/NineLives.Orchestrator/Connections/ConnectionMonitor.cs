using System.Collections.Concurrent;
using NineLives.Core.Models;

namespace NineLives.Orchestrator.Connections;

/// <summary>
/// Remembers what each service outside answered last. Without it, an expired secret is noticed when somebody needs the
/// service, and then it is only in the log. A service can have several hosts, and one that works says nothing about another.
/// </summary>
public sealed class ConnectionMonitor(TimeProvider clock)
{
    public const string Entra = "Microsoft Entra ID";
    public const string Sentinel = "Microsoft Sentinel";
    public const string Defender = "Microsoft Defender";
    public const string Kasm = "Kasm";
    public const string Docker = "Docker";
    public const string Cyberbro = "Cyberbro";
    public const string Teams = "Microsoft Teams";
    public const string OutboundProxy = "Outbound proxy";

    // An outage that nobody has met again since. A refusal stays, because it does not go away by itself.
    private static readonly TimeSpan OutageCounts = TimeSpan.FromHours(1);

    private readonly ConcurrentDictionary<(string Name, string Host), HostState> _hosts = new();

    // A successful ordinary request cannot establish that the permissions tested by a probe are present.
    private readonly ConcurrentDictionary<string, (DateTimeOffset At, string? Problem)> _checks = new();

    public void RecordCheck(ConnectionCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);
        // Publish each result atomically. UTC is for display and may move backwards between checks.
        _checks[check.Name] = (clock.GetUtcNow(), check.Problem);
    }

    private sealed record HostState(DateTimeOffset? LastSuccessUtc, DateTimeOffset? LastFailureUtc, string? Problem, bool IsOutage);

    public ConnectionState Get(string name)
    {
        var now = clock.GetUtcNow();
        var hosts = _hosts.Where(h => h.Key.Name == name).Select(h => h.Value).ToList();
        var failing = hosts.Where(h => h.Problem is not null && !(h.IsOutage && now - h.LastFailureUtc > OutageCounts)).MaxBy(h => h.LastFailureUtc);
        var hasCheck = _checks.TryGetValue(name, out var check);
        return new ConnectionState(name, hosts.Max(h => h.LastSuccessUtc), hosts.Max(h => h.LastFailureUtc), failing?.Problem)
        {
            LastCheckUtc = hasCheck ? check.At : null,
            CheckProblem = check.Problem,
            HasUnresolvedOutage = hosts.Any(h => h.IsOutage && h.Problem is not null)
        };
    }

    public void Succeeded(string name, string host)
    {
        var now = clock.GetUtcNow();
        _hosts.AddOrUpdate((name, host), _ => new HostState(now, null, null, false), (_, before) => before with { LastSuccessUtc = now, Problem = null });
    }

    /// <param name="isOutage">True when the service did not answer or was broken, and false when it refused.</param>
    public void Failed(string name, string host, string problem, bool isOutage)
    {
        const int maxLength = 300;
        var now = clock.GetUtcNow();
        var text = problem.Length > maxLength ? $"{problem[..maxLength]}…" : problem;
        _hosts.AddOrUpdate((name, host), _ => new HostState(null, now, text, isOutage), (_, before) => before with { LastFailureUtc = now, Problem = text, IsOutage = isOutage });
    }
}
