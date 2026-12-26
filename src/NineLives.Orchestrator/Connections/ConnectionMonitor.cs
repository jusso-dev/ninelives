using System.Collections.Concurrent;
using NineLives.Core.Models;

namespace NineLives.Orchestrator.Connections;

/// <summary>
/// Remembers what each service outside answered last. Without it, an expired secret is noticed when somebody needs the
/// service, and then it is only in the log.
/// </summary>
public sealed class ConnectionMonitor(TimeProvider clock)
{
    public const string Entra = "Microsoft Entra ID";
    public const string Sentinel = "Microsoft Sentinel";
    public const string Defender = "Microsoft Defender";
    public const string Kasm = "Kasm";
    public const string Docker = "Docker";
    public const string Cyberbro = "Cyberbro";

    private readonly ConcurrentDictionary<string, ConnectionState> _states = new(StringComparer.Ordinal);

    public ConnectionState Get(string name) => _states.GetValueOrDefault(name) ?? new ConnectionState(name, null, null, null);

    public void Succeeded(string name)
    {
        var now = clock.GetUtcNow();
        _states.AddOrUpdate(name, _ => new ConnectionState(name, now, null, null), (_, before) => before with { LastSuccessUtc = now, Problem = null });
    }

    public void Failed(string name, string problem)
    {
        const int maxLength = 300;
        var now = clock.GetUtcNow();
        var text = problem.Length > maxLength ? $"{problem[..maxLength]}…" : problem;
        _states.AddOrUpdate(name, _ => new ConnectionState(name, null, now, text), (_, before) => before with { LastFailureUtc = now, Problem = text });
    }
}
