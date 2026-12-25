using System.Diagnostics;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Limits how long something may take, to find code whose time grows faster than its input. A machine that is busy with other
/// things gets more time, as much as it is slower at that moment.
/// </summary>
internal static class TimeLimit
{
    private const int Steps = 40_000_000;

    // What a current processor needs for these steps when it has nothing else to do
    private static readonly TimeSpan Usual = TimeSpan.FromMilliseconds(40);

    public static void Check(Stopwatch clock, double seconds)
    {
        var elapsed = clock.Elapsed;
        if (elapsed.TotalSeconds <= seconds)
        {
            return;
        }

        var slowdown = Math.Max(1, Enumerable.Range(0, 5).Max(_ => Measure() / Usual));
        Assert.True(elapsed.TotalSeconds <= seconds * slowdown, $"took {elapsed}, and this machine is {slowdown:0.0} times slower than usual");
    }

    private static TimeSpan Measure()
    {
        var clock = Stopwatch.StartNew();
        var value = 1u;
        for (var i = 0; i < Steps; i++)
        {
            // Each step needs the one before it
            value = (value * 1664525) + 1013904223;
        }

        GC.KeepAlive(value);
        return clock.Elapsed;
    }
}
