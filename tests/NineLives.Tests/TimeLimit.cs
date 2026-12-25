using System.Diagnostics;
using System.Runtime.InteropServices;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Limits how long something may take, to find code whose time grows faster than its input. Counts only the time in which the
/// processor worked for the test, because a machine that is busy with other things takes many times as long.
/// </summary>
internal static class TimeLimit
{
    public static Clock Start() => new(Environment.CurrentManagedThreadId, Stopwatch.GetTimestamp(), ReadProcessorTime());

    public static void Check(Clock clock, double seconds)
    {
        var elapsed = clock.Elapsed;
        Assert.True(elapsed.TotalSeconds <= seconds, $"took {elapsed}");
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
