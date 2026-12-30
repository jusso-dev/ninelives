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

        private static readonly string[] Properties = ["display", "visibility", "opacity", "color", "font-size", "max-height", "height", "max-width", "width", "overflow", "overflow-x", "overflow-y", "position", "left", "top", "right", "margin-left", "text-indent", "clip", "clip-path", "transform", "white-space"];

        // By the last of its names, each with the place in the page
        private readonly Dictionary<string, List<(int Order, string[] Names, string Declarations)>> _rules = new(StringComparer.OrdinalIgnoreCase);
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
                        (_rules.TryGetValue(names[^1], out var rules) ? rules : _rules[names[^1]] = []).Add((order, names, shortened));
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
            var found = new List<(int Order, string Declarations)>();
            foreach (var rule in names.Distinct(StringComparer.OrdinalIgnoreCase).SelectMany(n => _rules.GetValueOrDefault(n) ?? []))
            {
                _workLeft -= rule.Names.Length;
                if (rule.Names.All(n => names.Contains(n, StringComparer.OrdinalIgnoreCase)))
                {
                    found.Add((rule.Order, rule.Declarations));
                }
            }

            _workLeft -= found.Sum(rule => rule.Declarations.Length);
            return found.Count == 0 ? string.Empty : Shortened(string.Join(';', found.OrderBy(rule => rule.Order).Select(rule => rule.Declarations)));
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
                    if (value.Length is > 0 and <= maxValue)
                    {
                        result.Append(property).Append(':').Append(value).Append(isImportant ? "!important;" : ";");
                    }
                }
            }

            return result.ToString();
        }

        [GeneratedRegex(@"[.#]?[\w\-]{1,100}", RegexOptions.CultureInvariant)]
        private static partial Regex NameInSelector();
    }
}
