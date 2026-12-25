using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Files and pages of attackers go through some 200 regular expressions. One that tries too many ways to match can stop the
/// analysis with a few hundred bytes. So this makes texts that nearly match each of them, repeats a part of these, and
/// measures the time.
/// </summary>
[Collection(WithTheWholeProcessor.Name)]
public sealed class RegularExpressionTests
{
    private const int Length = 150_000;
    private const int TextsPerExpression = 25;
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(1.5);

#pragma warning disable IL2026, IL2070 // The tests are not trimmed
    private static readonly (string Name, string Pattern, RegexOptions Options)[] Expressions =
        [.. new[] { typeof(StaticArtifactAnalyzer).Assembly, typeof(NineLives.Security.Middleware.CsrfOriginValidationMiddleware).Assembly, typeof(NineLives.Orchestrator.Defender.DefenderClient).Assembly }
            .SelectMany(assembly => assembly.GetTypes())
            .SelectMany(type => type.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
            .Where(method => method.ReturnType == typeof(Regex) && method.GetParameters().Length == 0)
            .Select(method => (method, regex: (Regex)method.Invoke(null, null)!))
            .Select(m => ($"{m.method.DeclaringType!.Name}.{m.method.Name}", m.regex.ToString(), m.regex.Options))];
#pragma warning restore IL2026, IL2070

    [Fact]
    public void NoTextMakesAnExpressionSlow()
    {
        Assert.InRange(Expressions.Length, 150, 1000);
        var slow = Expressions.AsParallel().WithDegreeOfParallelism(4).SelectMany(e => FindSlowTexts(e.Name, e.Pattern, e.Options)).ToList();

        Assert.True(slow.Count == 0, string.Join('\n', slow));
    }

    internal static IEnumerable<string> FindSlowTexts(string name, string pattern, RegexOptions options)
    {
        var regex = new Regex(pattern, options | RegexOptions.Compiled, Limit);
        var random = new Random(name.Length);
        foreach (var (front, repeated, end) in Enumerable.Range(0, TextsPerExpression).SelectMany(_ => NearMatch.Of(pattern, random)))
        {
            var text = new StringBuilder(front).Insert(front.Length, repeated, Length / repeated.Length).Append(end).ToString();
            var (isSlow, time) = Measure(regex, text);
            if (isSlow && time < Limit)
            {
                // The machine was busy with something else, so this says nothing
                (isSlow, time) = Measure(new Regex(pattern, options | RegexOptions.Compiled, Limit * 10), text);
            }

            if (isSlow || time >= Limit)
            {
                yield return $"{name} needs {time.TotalMilliseconds:F0} ms for \"{front}\", \"{repeated}\" many times, and \"{end}\": {pattern}";
                yield break;
            }
        }
    }

    private static (bool IsSlow, TimeSpan Time) Measure(Regex regex, string text)
    {
        var clock = TimeLimit.Start();
        try
        {
            for (var match = regex.Match(text); match.Success && clock.Elapsed < Limit; match = match.NextMatch())
            {
            }

            return (false, clock.Elapsed);
        }
        catch (RegexMatchTimeoutException)
        {
            return (true, clock.Elapsed);
        }
    }

    /// <summary>Reads a pattern roughly, and writes a random text that it matches, with the places of the parts that can repeat.</summary>
    private sealed class NearMatch(string pattern, Random random)
    {
        private const int MaxText = 400;
        private readonly StringBuilder _text = new();
        private readonly List<(int Start, int End)> _repeated = [];
        private int _at;

        public static IEnumerable<(string Front, string Repeated, string End)> Of(string pattern, Random random)
        {
            var match = new NearMatch(pattern, random);
            match.ReadAlternatives(isWanted: true);
            var text = match._text.ToString();
            var parts = match._repeated.Where(r => r.End > r.Start && r.End <= text.Length).OrderBy(_ => random.Next()).Take(2).ToList();
            foreach (var (start, end) in parts)
            {
                yield return (text[..start], text[start..end], random.Next(2) == 0 ? "\u0001" : text[end..]);
            }

            if (text.Length > 1)
            {
                yield return (string.Empty, text[..^1], string.Empty);
                yield return (string.Empty, text[..random.Next(1, text.Length)], "\u0001");
            }
        }

        private void ReadAlternatives(bool isWanted)
        {
            // Writes one of them, which is only known when all are read
            var start = _text.Length;
            var seen = 1;
            ReadSequence(isWanted);
            while (_at < pattern.Length && pattern[_at] == '|')
            {
                _at++;
                var before = _text.ToString(start, _text.Length - start);
                _text.Length = start;
                ReadSequence(isWanted);
                if (random.Next(++seen) != 0)
                {
                    _text.Length = start;
                    _text.Append(before);
                }
            }
        }

        private void ReadSequence(bool isWanted)
        {
            while (_at < pattern.Length && pattern[_at] is not ('|' or ')'))
            {
                var from = _at;
                var start = _text.Length;
                ReadItem(isWanted);
                var to = _at;
                var (min, max) = ReadCount();
                if (max == 0 || !isWanted || (min == 0 && random.Next(3) == 0))
                {
                    _text.Length = start;
                    continue;
                }

                if (max > 3)
                {
                    _repeated.Add((start, _text.Length));
                }

                for (var count = 1; count < Math.Min(max, Math.Clamp(min + random.Next(3), 1, 40)) && _text.Length < MaxText; count++)
                {
                    var end = _at;
                    var next = _text.Length;
                    _at = from;
                    ReadItem(isWanted);
                    Assert.Equal(to, _at);
                    _at = end;
                    if (max > 3)
                    {
                        _repeated.Add((next, _text.Length));
                    }
                }
            }
        }

        private void ReadItem(bool isWanted)
        {
            var sign = pattern[_at++];
            switch (sign)
            {
                case '(':
                    var isLook = pattern.AsSpan(_at).StartsWith("?=") || pattern.AsSpan(_at).StartsWith("?!") || pattern.AsSpan(_at).StartsWith("?<=") || pattern.AsSpan(_at).StartsWith("?<!");
                    if (pattern[_at] == '?')
                    {
                        _at = isLook ? _at + (pattern[_at + 1] == '<' ? 3 : 2) : pattern[_at + 1] == '<' ? pattern.IndexOf('>', _at) + 1 : _at + 2;
                    }

                    var start = _text.Length;
                    ReadAlternatives(isWanted && !isLook);
                    _text.Length = isLook ? start : _text.Length;
                    _at++;
                    break;
                case '[':
                    _text.Append(ReadClass());
                    break;
                case '\\':
                    _text.Append(ReadEscape());
                    break;
                case '^' or '$':
                    break;
                case '.':
                    _text.Append("a '\"-<"[random.Next(6)]);
                    break;
                default:
                    _text.Append(sign);
                    break;
            }
        }

        private string ReadEscape()
        {
            var sign = pattern[_at++];
            switch (sign)
            {
                case 'b' or 'B' or 'A' or 'z' or 'Z' or 'G':
                    return string.Empty;
                case 'd':
                    return "7";
                case 's':
                    return " ";
                case 'w' or 'D' or 'S':
                    return "a";
                case 'W':
                    return "-";
                case 'r':
                    return "\r";
                case 'n':
                    return "\n";
                case 't':
                    return "\t";
                case 'x' or 'u':
                    var length = sign == 'x' ? 2 : 4;
                    _at += length;
                    return ((char)Convert.ToInt32(pattern.Substring(_at - length, length), 16)).ToString();
                case 'p' or 'P':
                    _at = pattern.IndexOf('}', _at) + 1;
                    return "a";
                case >= '1' and <= '9':
                    return "'";
                default:
                    return sign.ToString();
            }
        }

        private string ReadClass()
        {
            var isOther = pattern[_at] == '^';
            var begin = isOther ? ++_at : _at;
            var signs = new List<string>();
            while (pattern[_at] != ']' || _at == begin)
            {
                var sign = pattern[_at++];
                signs.Add(sign == '\\' ? pattern[_at] == 'b' ? "\b" : ReadEscape() : sign.ToString());
            }

            var text = pattern[(isOther ? begin - 2 : begin - 1)..++_at];
            var candidates = isOther ? "a1 -'\"/.<(,=\\%x\n".Select(ch => ch.ToString()).ToList() : signs;
            var fitting = candidates.Where(ch => ch.Length > 0 && Regex.IsMatch(ch, $"^{text}$", RegexOptions.CultureInvariant)).ToList();
            return fitting.Count > 0 ? fitting[random.Next(fitting.Count)] : string.Empty;
        }

        private (int Min, int Max) ReadCount()
        {
            var (min, max) = (1, 1);
            if (_at < pattern.Length)
            {
                switch (pattern[_at])
                {
                    case '*':
                        (min, max) = (0, int.MaxValue);
                        _at++;
                        break;
                    case '+':
                        (min, max) = (1, int.MaxValue);
                        _at++;
                        break;
                    case '?':
                        (min, max) = (0, 1);
                        _at++;
                        break;
                    case '{' when Regex.Match(pattern[_at..Math.Min(pattern.Length, _at + 24)], @"^\{(\d+)(,?)(\d*)\}") is { Success: true } count:
                        min = int.Parse(count.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
                        max = count.Groups[3].Length > 0 ? int.Parse(count.Groups[3].Value, System.Globalization.CultureInfo.InvariantCulture) : count.Groups[2].Length > 0 ? int.MaxValue : min;
                        _at += count.Length;
                        break;
                    default:
                        return (min, max);
                }

                _at += _at < pattern.Length && pattern[_at] is '?' or '+' ? 1 : 0;
            }

            return (min, max);
        }
    }
}

/// <summary>For tests that keep every core busy. They run when the others are done, some of which measure how long something takes.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class WithTheWholeProcessor
{
    public const string Name = "With the whole processor";
}

[Collection(WithTheWholeProcessor.Name)]
public sealed class SlowExpressionTests
{
    /// <summary>What was found in this way before, so that the search itself is tested, too.</summary>
    [Fact]
    public void SlowExpression_IsFound()
    {
        string[] known =
        [
            @"\[((?:\s{0,20}'[^']{0,40}'\s{0,20},?){2,1000})\]\.join", @"url\(\s*[""']?\s*([^""')\s]{3,500})",
            @"(?:://|@)(?:[\w\-.]{1,63}| DOT ){1,20}\.\]", @"/Launch\b.{0,100000}?\.exe", @"^(?:[^:""]|""[^""]*"")*:\s*(.*?)\s*$"
        ];

        Assert.Empty(known.AsParallel().WithDegreeOfParallelism(known.Length).Where(pattern => !RegularExpressionTests.FindSlowTexts("known", pattern, RegexOptions.CultureInvariant).Any()));
    }
}
