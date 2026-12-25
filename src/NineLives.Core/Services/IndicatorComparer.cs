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
