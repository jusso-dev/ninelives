using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// A link as a browser sends it. What follows a "#" stays in the browser, so no log has it and no block with it takes
/// effect. In a phishing link it often is the address of the victim, which is nobody else's business. The same goes for a
/// user name in front of the host.
/// </summary>
public static class SentLink
{
    public static string Of(string link)
    {
        ArgumentNullException.ThrowIfNull(link);
        var scheme = link.IndexOf("://", StringComparison.Ordinal);
        if (scheme <= 0)
        {
            return link;
        }

        var start = scheme + 3;
        link = link.IndexOf('#') is >= 0 and var fragment ? link[..fragment] : link;
        if (link.Length <= start)
        {
            return link;
        }

        var end = link.AsSpan(start).IndexOfAny('/', '?', '\\') is >= 0 and var length ? start + length : link.Length;
        var user = link.AsSpan(start, end - start).LastIndexOf('@');
        return user >= 0 ? string.Concat(link.AsSpan(0, start), link.AsSpan(start + user + 1)) : link;
    }

    /// <summary>The indicators as other systems can find them. Two links to the same page are one of them.</summary>
    public static IReadOnlyList<ExtractedIoc> AsSent(IEnumerable<ExtractedIoc> indicators) =>
        [.. indicators.Select(ioc => ioc.Type == IocType.Url && Of(ioc.Value) is var sent && sent != ioc.Value ? ioc with { Value = sent, DefangedValue = CaseExplainer.Defang(sent) } : ioc)
            .DistinctBy(ioc => (ioc.Type, ioc.Value))];
}
