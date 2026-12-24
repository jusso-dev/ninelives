using System.Runtime.CompilerServices;

namespace NineLives.Tests;

internal static class TestHostSettings
{
    /// <summary>
    /// Every test that starts the application would otherwise also start file watchers for its configuration, which
    /// takes longer than the test itself.
    /// </summary>
    [ModuleInitializer]
    internal static void DisableConfigurationReload() =>
        Environment.SetEnvironmentVariable("DOTNET_hostBuilder__reloadConfigOnChange", "false");
}
