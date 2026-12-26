namespace NineLives.Api;

/// <summary>What NineLives said about its settings when it started. Few people look at the log of a service that works.</summary>
public sealed class StartupWarnings
{
    public IReadOnlyList<string> All { get; set; } = [];
}
