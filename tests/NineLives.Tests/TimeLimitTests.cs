using System.Diagnostics;
using Xunit;

namespace NineLives.Tests;

public sealed class TimeLimitTests
{
    /// <summary>Waiting is not work, and work is noticed.</summary>
    [Fact]
    public void OnlyWork_Counts()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var clock = TimeLimit.Start();
        Thread.Sleep(300);
        Assert.InRange(clock.Elapsed.TotalSeconds, 0, 0.2);

        var wall = Stopwatch.StartNew();
        while (clock.Elapsed.TotalSeconds < 0.3)
        {
            Assert.True(wall.Elapsed < TimeSpan.FromSeconds(60));
        }

        Assert.ThrowsAny<Exception>(() => TimeLimit.Check(clock, seconds: 0.01));
    }
}
