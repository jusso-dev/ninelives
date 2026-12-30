using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

internal static partial class HtmlReader
{
    /// <summary>
    /// What the styles of a page say about being seen, for the names of elements, classes and ids. Where in the page an element
    /// has to be, and on which screen, is left out, so this can be wrong in both directions.
    /// </summary>
    private sealed partial class PageStyles
    {
        private const int MaxRules = 2_000;
        private const int MaxKnown = 20_000;

        private static readonly string[] Properties = ["display", "visibility", "opacity", "color", "font-size", "min-height", "max-height", "height", "min-width", "max-width", "width", "overflow", "overflow-x", "overflow-y", "position", "direction", "left", "top", "right", "bottom", "margin-left", "text-indent", "clip", "clip-path", "transform", "white-space"];

        // By the last of its names, each with selector specificity and place in the page
        private readonly Dictionary<string, List<(int Order, int Ids, int Classes, int Tags, string[] Names, string Declarations)>> _rules = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<(string Name, string Class, string Id), string> _known = [];

        // Every element can have names of its own, and each of them is compared with the rules
        private int _workLeft = 5_000_000;

        public PageStyles(string html, bool allowCombinators = true)
        {
            var order = 0;
            foreach (var (selector, declarations) in RulesOf(FrameStylesOf(html), withOtherScreens: false))
            {
                if (Shortened(declarations) is not { Length: > 0 } shortened)
                {
                    continue;
                }

                foreach (var part in selector.Split(',').Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    // In single-pass preview extraction (allowCombinators = false), skip combinator selectors such as
                    // ".mobile-only p" because we do not track ancestor context and matching "p" alone would hide every <p>.
                    var segments = part.Split([' ', '>', '+', '~', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
                    if (segments.Length == 0 || (!allowCombinators && segments.Length != 1))
                    {
                        continue;
                    }

                    var last = segments[^1];
                    // With ":hover" and the like, it is not always so
                    if (last.AsSpan().IndexOfAny(':', '[', '*') >= 0 || ++order > MaxRules)
                    {
                        continue;
                    }

                    var names = NameInSelector().Matches(last).Select(m => m.Value).ToArray();
                    if (names.Length > 0)
                    {
                        var allTokens = segments.SelectMany(s => NameInSelector().Matches(s).Select(m => m.Value)).ToArray();
                        var ids = allTokens.Count(n => n.StartsWith('#'));
                        var classes = allTokens.Count(n => n.StartsWith('.'));
                        var tags = allTokens.Length - ids - classes;
                        (_rules.TryGetValue(names[^1], out var rules) ? rules : _rules[names[^1]] = []).Add((order, ids, classes, tags, names, shortened));
                    }
                }
            }
        }

        /// <summary>The style of an element, with its own behind the one of the page.</summary>
        public string Of(Tag tag)
        {
            var own = tag["style"] ?? string.Empty;
            if (_rules.Count == 0 || tag.Name.StartsWith('/'))
            {
                return own;
            }

            const int maxLength = 500;
            var key = (tag.Name, Class: tag["class"] ?? string.Empty, Id: tag["id"] ?? string.Empty);
            if (key.Class.Length > maxLength || key.Id.Length > maxLength)
            {
                return own;
            }

            if (!_known.TryGetValue(key, out var style))
            {
                style = _known.Count < MaxKnown && _workLeft > 0 ? Find(key.Name, key.Class, key.Id) : string.Empty;
                _known[key] = style;
            }

            return style.Length == 0 ? own : $"{style};{own}";
        }

        private string Find(string name, string classes, string id)
        {
            const int maxNames = 20;
            string[] names = [name, .. classes.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Take(maxNames).Select(c => $".{c}"), $"#{id}"];
            var best = new Dictionary<string, (bool Important, int Ids, int Classes, int Tags, int Order, string Value)>(StringComparer.OrdinalIgnoreCase);
            foreach (var rule in names.Distinct(StringComparer.OrdinalIgnoreCase).SelectMany(n => _rules.GetValueOrDefault(n) ?? []))
            {
                _workLeft -= rule.Names.Length;
                if (!rule.Names.All(n => names.Contains(n, StringComparer.OrdinalIgnoreCase)))
                {
                    continue;
                }

                _workLeft -= rule.Declarations.Length;
                foreach (var declaration in rule.Declarations.Split(';', StringSplitOptions.RemoveEmptyEntries))
                {
                    var colon = declaration.IndexOf(':');
                    if (colon <= 0)
                    {
                        continue;
                    }

                    var property = declaration[..colon];
                    var rawValue = declaration[(colon + 1)..];
                    var important = rawValue.EndsWith("!important", StringComparison.Ordinal);
                    var value = important ? rawValue[..^"!important".Length] : rawValue;
                    var candidate = (important, rule.Ids, rule.Classes, rule.Tags, rule.Order, value);
                    if (!best.TryGetValue(property, out var existing) ||
                        (candidate.important, candidate.Ids, candidate.Classes, candidate.Tags, candidate.Order)
                            .CompareTo((existing.Important, existing.Ids, existing.Classes, existing.Tags, existing.Order)) >= 0)
                    {
                        best[property] = candidate;
                    }
                }
            }

            if (best.Count == 0)
            {
                return string.Empty;
            }

            var result = new StringBuilder();
            foreach (var (property, entry) in best)
            {
                result.Append(property).Append(':').Append(entry.Value).Append(entry.Important ? "!important;" : ";");
            }

            return result.ToString();
        }

        /// <summary>Only what is looked at here, and each only as it counts in the end.</summary>
        private static string Shortened(string declarations)
        {
            const int maxValue = 64;
            var result = new StringBuilder();
            foreach (var property in Properties)
            {
                if (LastValueOf(declarations, property, out var isImportant) is { Length: > 0 } raw)
                {
                    var value = string.Join(' ', raw.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
                    if (value.Length > 0)
                    {
                        // Preserve overriding declarations even when the value exceeds the analysis cap
                        // so a long benign reset (e.g. multiple translateX(0px)) still clears an earlier scale(0).
                        var stored = value.Length <= maxValue ? value : "__other__";
                        result.Append(property).Append(':').Append(stored).Append(isImportant ? "!important;" : ";");
                    }
                }
            }

            return result.ToString();
        }

        [GeneratedRegex(@"[.#]?[\w\-]{1,100}", RegexOptions.CultureInvariant)]
        private static partial Regex NameInSelector();
    }
}
