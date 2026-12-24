using System.Collections.Concurrent;
using System.Globalization;
using NineLives.Security.Middleware;

namespace NineLives.Security.Auth;

/// <summary>
/// The ledger is permanent and copied to Sentinel, so whoever can write to it without signing in could fill the disk and
/// run up the ingestion bill. From one network, the first 20 refusals of a kind in an hour are recorded, and after that
/// the 100th, the 1,000th and so on, which shows how large the flood was. The access log of the reverse proxy still has every one.
/// </summary>
public sealed class AuditFloodGuard(TimeProvider? timeProvider = null)
{
    private const int RecordedInFull = 20;
    private const int MaxTracked = 10_000;
    private static readonly TimeSpan Window = TimeSpan.FromHours(1);

    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;
    private readonly ConcurrentDictionary<(string Action, string Source), Counter> _counters = new();

    /// <param name="source">The address of the caller, or who they are when they have signed in.</param>
    /// <param name="attempt">How often this has happened in the current hour, counting this time.</param>
    public bool ShouldRecord(string action, string source, out long attempt)
    {
        var now = _timeProvider.GetUtcNow();
        var key = (action, SlidingWindowRateLimiterMiddleware.NetworkOf(source));
        if (!_counters.ContainsKey(key) && _counters.Count >= MaxTracked)
        {
            foreach (var (tracked, counter) in _counters)
            {
                if (counter.Ends <= now)
                {
                    _counters.TryRemove(tracked, out _);
                }
            }

            // An attack from more networks than can be tracked counts as one
            key = _counters.Count >= MaxTracked ? (action, "*") : key;
        }

        attempt = _counters.AddOrUpdate(
            key,
            _ => new Counter(1, now + Window),
            (_, counter) => counter.Ends <= now ? new Counter(1, now + Window) : counter with { Count = counter.Count + 1 }).Count;
        return attempt <= RecordedInFull || IsPowerOfTen(attempt);
    }

    /// <summary>Says how many entries a recorded one stands for.</summary>
    public static string Describe(string reason, long attempt) => attempt <= RecordedInFull
        ? reason
        : string.Create(CultureInfo.InvariantCulture, $"{reason} This is number {attempt:N0} from this source within an hour; most of them are not recorded.");

    private static bool IsPowerOfTen(long value)
    {
        while (value >= 10 && value % 10 == 0)
        {
            value /= 10;
        }

        return value == 1;
    }

    private readonly record struct Counter(long Count, DateTimeOffset Ends);
}
