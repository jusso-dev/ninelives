namespace NineLives.Core.Services;

/// <summary>
/// Capitals mean nothing in a domain, a hash or the host of a URL. In what follows the host they do: two short links that
/// differ only in them lead to different pages.
/// </summary>
public sealed class IndicatorComparer : IEqualityComparer<string>
{
    public static readonly IndicatorComparer Instance = new();

    public bool Equals(string? x, string? y)
    {
        if (!string.Equals(x, y, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var path = x is null ? 0 : PathOf(x);
        return x is null || (path == PathOf(y!) && x.AsSpan(path).SequenceEqual(y.AsSpan(path)));
    }

    public int GetHashCode(string value) => StringComparer.OrdinalIgnoreCase.GetHashCode(value);

    /// <summary>A link without what is different for each reader, such as "?for=ana". Null for anything else and for the front page of a site.</summary>
    public static string? PageOf(string link)
    {
        var path = PathOf(link);
        var end = link.IndexOfAny(['?', '#'], path);
        var page = end < 0 ? link : link[..end];
        return page.Length > path + 1 ? page : null;
    }

    private static int PathOf(string value)
    {
        const string scheme = "://";
        if (value.IndexOf(scheme, StringComparison.Ordinal) is var at && at < 0)
        {
            return value.Length;
        }

        var host = at + scheme.Length;
        return value.AsSpan(host).IndexOfAny('/', '?', '#') is var length and >= 0 ? host + length : value.Length;
    }
}
