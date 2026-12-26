using System.Diagnostics;
using System.Runtime.InteropServices;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Limits how long something may take, to find code whose time grows faster than its input. Counts only the time in which the
/// processor worked for the test, because a machine that is busy with other things takes many times as long. A shared one
/// also works several times slower at one moment than at another, so whoever exceeds a limit is measured against that.
/// </summary>
internal static class TimeLimit
{
    public static Clock Start() => new(Environment.CurrentManagedThreadId, Stopwatch.GetTimestamp(), ReadProcessorTime());

    public static void Check(Clock clock, double seconds)
    {
        var elapsed = clock.Elapsed;
        if (elapsed.TotalSeconds > seconds)
        {
            var slowness = MeasureSlowness();
            Assert.True(elapsed.TotalSeconds <= seconds * slowness, $"took {elapsed}, on a processor that is {slowness:F1} times slower than usual");
        }
    }

    /// <summary>How many times longer than on an ordinary developer machine the same work takes now. Never below 1.</summary>
    internal static double MeasureSlowness()
    {
        const double usualSeconds = 0.1;
        const double most = 6;
        var clock = Start();
        var memory = new byte[8 << 20];
        var sum = 1u;
        for (var round = 0; round < 6; round++)
        {
            for (var i = 0; i < memory.Length; i++)
            {
                sum = (sum * 31) + memory[(int)(sum % (uint)memory.Length)];
                memory[i] = (byte)sum;
            }
        }

        GC.KeepAlive(memory);
        return sum == 0 ? 1 : Math.Clamp(clock.Elapsed.TotalSeconds / usualSeconds, 1, most);
    }

    /// <summary>Returns null where the system cannot tell, and for this it is Windows.</summary>
    private static TimeSpan? ReadProcessorTime()
    {
        const int onMac = 16;
        const int onLinux = 3;
        return OperatingSystem.IsWindows() || clock_gettime(OperatingSystem.IsMacOS() ? onMac : onLinux, out var time) != 0
            ? null : TimeSpan.FromSeconds((double)time.Seconds) + TimeSpan.FromMicroseconds(time.Nanoseconds / 1000.0);
    }

    [DllImport("libc")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
#pragma warning disable IDE1006, CA1707 // The name is that of the system
    private static extern int clock_gettime(int clock, out Time time);
#pragma warning restore IDE1006, CA1707

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct Time
    {
        public readonly nint Seconds;
        public readonly nint Nanoseconds;
    }

    internal sealed record Clock(int Thread, long Started, TimeSpan? ProcessorTime)
    {
        /// <summary>Something that waits can go on in another thread, whose time says nothing about it.</summary>
        public TimeSpan Elapsed => ProcessorTime is { } start && Thread == Environment.CurrentManagedThreadId && ReadProcessorTime() is { } now ? now - start : Stopwatch.GetElapsedTime(Started);
    }
}
