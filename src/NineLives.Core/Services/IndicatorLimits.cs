using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// Whoever writes a file decides how many indicators it contains, and every one is stored, shown and sent to others. An
/// archive of 8 MB with half a million of them made a case of 137 MB, which every later look at the case had to load.
/// </summary>
public static class IndicatorLimits
{
    /// <summary>For each type, so that thousands of invented hashes cannot push out an address.</summary>
    public const int MaxPerType = 2000;

    /// <summary>For all files in one upload together, because each of them keeps its own.</summary>
    public const int MaxPerUpload = 10_000;

    /// <summary>Joins lists without repeating an indicator. When a type is full, the first ones stay.</summary>
    public static List<ExtractedIoc> Merge(params IEnumerable<IEnumerable<ExtractedIoc>> lists)
    {
        var merged = new List<ExtractedIoc>();
        var seen = new HashSet<(IocType Type, string Value)>(IndicatorComparer.Instance);
        var counts = new Dictionary<IocType, int>();
        foreach (var ioc in lists.SelectMany(list => list))
        {
            var count = counts.GetValueOrDefault(ioc.Type);
            if (count < MaxPerType && seen.Add((ioc.Type, ioc.Value)))
            {
                counts[ioc.Type] = count + 1;
                merged.Add(ioc);
            }
        }

        return merged;
    }

    public static bool IsReached(IEnumerable<ExtractedIoc> iocs) => iocs.CountBy(ioc => ioc.Type).Any(type => type.Value >= MaxPerType);

    private sealed class IndicatorComparer : IEqualityComparer<(IocType Type, string Value)>
    {
        public static readonly IndicatorComparer Instance = new();

        public bool Equals((IocType Type, string Value) x, (IocType Type, string Value) y) =>
            x.Type == y.Type && string.Equals(x.Value, y.Value, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((IocType Type, string Value) value) =>
            HashCode.Combine(value.Type, StringComparer.OrdinalIgnoreCase.GetHashCode(value.Value));
    }
}
