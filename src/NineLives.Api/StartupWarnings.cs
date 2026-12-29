using System.Collections.Concurrent;

namespace NineLives.Api;

/// <summary>What NineLives said about its settings when it started. Few people look at the log of a service that works.</summary>
public sealed class StartupWarnings
{
    public const string NekoFirewallKey = "neko-firewall";

    private IReadOnlyList<string> _staticWarnings = [];
    private readonly ConcurrentDictionary<string, (string? Warning, DateTimeOffset CheckedAtUtc, long Sequence)> _runtimeChecks = new(StringComparer.Ordinal);

    public IReadOnlyList<string> All
    {
        get => [.. _staticWarnings, .. _runtimeChecks.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Value.Warning).Where(w => w is not null)!];
        set => _staticWarnings = value ?? [];
    }

    public void SetCheckWarning(string key, string? warning, long sequence = 0)
    {
        var normalized = string.IsNullOrWhiteSpace(warning) ? null : warning;
        var now = DateTimeOffset.UtcNow;
        _runtimeChecks.AddOrUpdate(
            key,
            _ => (normalized, now, sequence),
            (_, existing) => sequence > 0 && existing.Sequence > sequence ? existing : (normalized, now, Math.Max(existing.Sequence, sequence)));
    }

    public (bool Checked, string? Warning, DateTimeOffset? CheckedAtUtc) GetCheckState(string key) =>
        _runtimeChecks.TryGetValue(key, out var state) ? (true, state.Warning, state.CheckedAtUtc) : (false, null, null);
}
