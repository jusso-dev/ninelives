using System.Text;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>Names that a person reads as "Microsoft", and a filter does not.</summary>
public sealed class ReadableTextTests
{
    private static string Shift(string text, int capitals, int small) => string.Concat(text.Select(ch =>
        char.IsAsciiLetterUpper(ch) ? char.ConvertFromUtf32(capitals + ch - 'A') : char.IsAsciiLetterLower(ch) ? char.ConvertFromUtf32(small + ch - 'a') : ch.ToString()));

    public static TheoryData<string> Disguises =>
    [
        "Micro\u200Bsoft Support", "Micro\u00ADsoft Support", "Micro\u200Fsoft Support", "Micro\u034Fsoft Support", "Micro\uFE0Fsoft Support", "Micro\u3164soft Support", "Micro\U000E0061soft Support", "Micro\u0323soft Support",
        Shift("Microsoft Support", 0xFF21, 0xFF41), Shift("Microsoft Support", 0x1D400, 0x1D41A), Shift("Microsoft Support", 0x1D5D4, 0x1D5EE), Shift("Microsoft Support", 0x1D670, 0x1D68A), Shift("Microsoft Support", 0x24B6, 0x24D0),
        "\U0001F13C\U0001F138\U0001F132\U0001F141\U0001F13E\U0001F142\U0001F13E\U0001F135\U0001F143", "M\u026Ac\u0280\u1D0F\uA731\u1D0Fft", "\u2133icrosoft", "M i c r o s o f t", "M.i.c.r.o.s.o.f.t", "Micro-soft Support", "Micros0ft Support", "\u202Etroppus tfosorciM\u202C", "\u202Etroppus tfosorciM"
    ];

    [Theory]
    [MemberData(nameof(Disguises))]
    public void DisguisedSender_IsNoticed(string name)
    {
        foreach (var from in new[] { $"\"{name}\" <a@garden.example>", $"=?utf-8?B?{Convert.ToBase64String(Encoding.UTF8.GetBytes(name))}?= <a@garden.example>" })
        {
            var email = $"From: {from}\r\nTo: bo@contoso.com\r\nSubject: Garden\r\nMIME-Version: 1.0\r\n\r\nHello Bo";

            Assert.Contains(new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", Encoding.UTF8.GetBytes(email)).MatchedRules, r => r is { RuleId: "NL-MAIL-002", Severity: "High" });
        }
    }

    [Fact]
    public void DisguisedTitle_IsNoticed()
    {
        static int Score(string title) => PageInspector.Inspect($"<title>{title}</title>Microsoft <input type=password>", new Uri("https://garden.example/")).Score;

        Assert.Equal(60, Score(Shift("Sign in to your account", 0x1D5D4, 0x1D5EE)));
        Assert.Equal(60, Score("Sign in to your acc\u043Eunt"));
        Assert.Equal(50, Score("Micro&shy;soft Log&zwnj;in"));
        Assert.Equal(0, Score("Garden club login"));
    }

    [Theory]
    [InlineData("J. R. R. Tolkien")]
    [InlineData("Ann-Marie O'Neill (Garden & Co.)")]
    [InlineData("M\u00FCller \u674E\u660E \u0410\u043D\u043D\u0430")]
    [InlineData("a b c d")]
    public void OrdinaryText_StaysTheSame(string text) => Assert.Equal(text, ReadableText.Of(text));

    /// <summary>Browsers read these letters in the same way.</summary>
    [Fact]
    public void AddressInOtherLetters_IsRead() =>
        Assert.Contains(
            new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.html", Encoding.UTF8.GetBytes($"<html><a href='https://{Shift("collect", 0, 0x1D41A)}.{Shift("sign-in", 0, 0x24D0)}.\u1D9C\u1DA0\u1D48/a'>a</a></html>")).CarvedIocs,
            i => i.Value == "collect.sign-in.cfd");
}
