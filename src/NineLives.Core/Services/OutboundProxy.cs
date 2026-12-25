using System.Net;

namespace NineLives.Core.Services;

/// <summary>The proxy that the environment names (HTTPS_PROXY and the like), as all requests of the service use it.</summary>
public sealed class OutboundProxy(IWebProxy proxy) : IWebProxy
{
    /// <summary>Tells the cloud who a machine is, to that machine only.</summary>
    private const string MetadataService = "169.254.169.254";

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
        : address.UserInfo.Length == 0 ? address
        : new UriBuilder(address) { UserName = string.Empty, Password = string.Empty }.Uri;

    /// <summary>What only this computer can answer never goes through a proxy, whether somebody has thought of it or not.</summary>
    public bool IsBypassed(Uri host) => host.IsLoopback || host.Host == MetadataService || proxy.IsBypassed(host);
}
