using System.Globalization;
using System.Net;

namespace NineLives.Core.Services;

/// <summary>The proxy that the environment names (HTTPS_PROXY and the like), as all requests of the service use it.</summary>
public sealed class OutboundProxy(IWebProxy proxy) : IWebProxy
{
    /// <summary>Tells the cloud who a machine is, to that machine only.</summary>
    private const string MetadataService = "169.254.169.254";

    // Match .NET HttpClient.DefaultProxy precedence on Linux: lowercase env vars win over uppercase.
    private static readonly string[] EnvVarNames = ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY"];

    public ICredentials? Credentials
    {
        get => proxy.Credentials;
        set => proxy.Credentials = value;
    }

    /// <summary>
    /// The address without a user name and password in it. .NET repeats it in its errors, which end up in logs and cases, and
    /// gets both from <see cref="Credentials"/>.
    /// </summary>
    public Uri? GetProxy(Uri destination) =>
        IsBypassed(destination) || proxy.GetProxy(destination) is not { } address ? null
        : StripCredentials(address);

    /// <summary>What only this computer can answer never goes through a proxy, whether somebody has thought of it or not.</summary>
    public bool IsBypassed(Uri host) => host.IsLoopback || host.Host == MetadataService || proxy.IsBypassed(host);

    /// <summary>Returns the URI without any embedded username or password so it is safe for logs, settings, and errors.</summary>
    public static Uri StripCredentials(Uri address) =>
        address.UserInfo.Length == 0
            ? address
            : new UriBuilder(address) { UserName = string.Empty, Password = string.Empty }.Uri;

    /// <summary>Formats a proxy URI safely without credentials.</summary>
    public static string DisplayUrl(Uri address)
    {
        var clean = StripCredentials(address);
        var host = clean.HostNameType == UriHostNameType.IPv6 ? clean.Host : clean.IdnHost;
        return clean.IsDefaultPort
            ? $"{clean.Scheme}://{host}"
            : string.Create(CultureInfo.InvariantCulture, $"{clean.Scheme}://{host}:{clean.Port}");
    }

    /// <summary>
    /// Reads and validates the configured outbound proxy from environment variables (<c>HTTPS_PROXY</c> / <c>HTTP_PROXY</c>).
    /// Returns the parsed sanitized URI (when valid) and any configuration warning for operators.
    /// </summary>
    public static (Uri? ProxyUri, string? Warning) InspectEnvironment(Func<string, string?>? getEnv = null)
    {
        getEnv ??= Environment.GetEnvironmentVariable;
        var raw = EnvVarNames
            .Select(getEnv)
            .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))
            ?.Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return (null, null);
        }

        if (!Uri.TryCreate(raw, UriKind.Absolute, out var parsed)
            || (!parsed.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
                && !parsed.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            || string.IsNullOrWhiteSpace(parsed.Host)
            || parsed.Port <= 0)
        {
            // Never echo any part of a malformed proxy value (which may contain literal or %40-encoded credentials).
            return (null, "OUTBOUND_PROXY_URL is not a valid http:// or https:// address. Write it as http://proxy.example.com:3128.");
        }

        var clean = StripCredentials(parsed);
        var inContainer = string.Equals(getEnv("DOTNET_RUNNING_IN_CONTAINER"), "true", StringComparison.OrdinalIgnoreCase);
        if (inContainer && (clean.IsLoopback || clean.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase)))
        {
            return (clean, $"OUTBOUND_PROXY_URL points to loopback ({DisplayUrl(clean)}), which inside a container reaches NineLives itself instead of your host or network proxy.");
        }

        return (clean, null);
    }

    /// <summary>
    /// Returns the sanitized proxy URI, an optional Basic <c>Proxy-Authorization</c> header value derived from embedded
    /// credentials (never logged or returned to callers), and any configuration warning.
    /// </summary>
    public static (Uri? ProxyUri, string? BasicAuthHeader, string? Warning) InspectEnvironmentForCheck(Func<string, string?>? getEnv = null)
    {
        getEnv ??= Environment.GetEnvironmentVariable;
        var (clean, warning) = InspectEnvironment(getEnv);
        if (clean is null)
        {
            return (null, null, warning);
        }

        var raw = EnvVarNames
            .Select(getEnv)
            .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))
            ?.Trim();
        string? basicAuth = null;
        if (!string.IsNullOrWhiteSpace(raw) && Uri.TryCreate(raw, UriKind.Absolute, out var parsed) && parsed.UserInfo.Length > 0)
        {
            var sep = parsed.UserInfo.IndexOf(':');
            var user = Uri.UnescapeDataString(sep >= 0 ? parsed.UserInfo[..sep] : parsed.UserInfo);
            var pass = sep >= 0 ? Uri.UnescapeDataString(parsed.UserInfo[(sep + 1)..]) : string.Empty;
            basicAuth = "Basic " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"{user}:{pass}"));
        }

        return (clean, basicAuth, warning);
    }
}
