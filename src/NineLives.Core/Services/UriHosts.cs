namespace NineLives.Core.Services;

public static class UriHosts
{
    /// <summary>
    /// The host in the form that DNS uses. <see cref="Uri.IdnHost"/> throws for some addresses that
    /// <see cref="Uri.TryCreate(string, UriKind, out Uri)"/> accepts, and one such link in an email must not stop triage.
    /// </summary>
    public static string SafeHost(this Uri uri)
    {
        try
        {
            return uri.IdnHost;
        }
        catch (UriFormatException)
        {
            return uri.Host;
        }
    }
}
