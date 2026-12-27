using System.Reflection;

namespace NineLives.Api;

internal static class BuildInfo
{
    private static readonly string[] Parts =
        (typeof(BuildInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown").Split('+', 2);

    /// <summary>The release version, without the commit that the SDK appends.</summary>
    public static string Version => Parts[0];

    /// <summary>The commit that it was built from, or empty when nobody knows. Every build between two releases has the same version.</summary>
    public static string Commit { get; } = Parts.Length > 1 ? Parts[1][..Math.Min(12, Parts[1].Length)] : string.Empty;
}
