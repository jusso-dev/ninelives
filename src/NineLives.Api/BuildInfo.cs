using System.Reflection;

namespace NineLives.Api;

internal static class BuildInfo
{
    /// <summary>The release version, without the commit suffix the SDK appends to local builds.</summary>
    public static string Version { get; } =
        typeof(BuildInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? "unknown";
}
