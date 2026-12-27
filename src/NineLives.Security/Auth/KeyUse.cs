using System.Collections.Concurrent;

namespace NineLives.Security.Auth;

/// <summary>When each key was used last. It is kept in memory only, because a script can send many requests in a second.</summary>
public sealed class KeyUse(TimeProvider? clock = null)
{
    public const string Metrics = "Metrics token";
    public const string BlockList = "Block list token";
    public const string Webhook = "Signed webhook";

    private readonly ConcurrentDictionary<string, DateTimeOffset> _last = new(StringComparer.Ordinal);

    public void Note(string name) => _last[name] = (clock ?? TimeProvider.System).GetUtcNow();

    public DateTimeOffset? LastOf(string name) => _last.TryGetValue(name, out var time) ? time : null;
}
