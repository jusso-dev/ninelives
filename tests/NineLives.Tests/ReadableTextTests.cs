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

        // Phishing pages speak the language of their visitors
        Assert.Equal(60, Score("Bei Ihrem Konto anmelden"));
        Assert.Equal(60, Score("Connectez-vous &#224; votre compte"));
        Assert.Equal(60, Score("Iniciar sesi\u00F3n en la cuenta"));
        Assert.Equal(60, Score("\u0412\u0445\u043E\u0434 \u0432 \u0443\u0447\u0435\u0442\u043D\u0443\u044E \u0437\u0430\u043F\u0438\u0441\u044C"));
        Assert.Equal(60, Score("\u30A2\u30AB\u30A6\u30F3\u30C8\u306B\u30B5\u30A4\u30F3\u30A4\u30F3"));
        Assert.Equal(60, Score("\u0110\u0103ng nh\u00E2\u0323p t\u00E0i kho\u1EA3n c\u1EE7a b\u1EA1n"));
        Assert.Equal(50, Score("PayPal: Einloggen"));
        Assert.Equal(50, Score("PayPal - \u0412\u043E\u0439\u0442\u0438"));
        Assert.Equal(0, Score("Garden club login"));
    }

    [Theory]
    [InlineData("Library Drop-Box")]
    [InlineData("Zone-Driver")]
    [InlineData("D.H.L. Smith")]
    [InlineData("Ann \U0001F1FA\U0001F1F8\U0001F1F5\U0001F1F8")]
    [InlineData("\u0639\u0644\u06CC\u200C\u0631\u0636\u0627")]
    public void OrdinarySender_IsNoImitation(string name)
    {
        var email = $"From: \"{name}\" <a@garden.example>\r\nTo: bo@contoso.com\r\nSubject: Garden\r\nMIME-Version: 1.0\r\n\r\nHello Bo";

        Assert.DoesNotContain(new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", Encoding.UTF8.GetBytes(email)).MatchedRules, r => r.RuleId == "NL-MAIL-002");
    }

    /// <summary>Exchange has this name when it says that an email was not delivered.</summary>
    [Theory]
    [InlineData("postmaster@contoso.com", false)]
    [InlineData("postmaster@contoso.onmicrosoft.com", false)]
    [InlineData("MicrosoftExchange329e71ec88ae4615bbc36ab6ce41109e@contoso.com", false)]
    [InlineData("postmaster@garden.onmicrosoft.com", true)]
    [InlineData("support@contoso.onmicrosoft.com", true)]
    public void Bounce_IsNoImitation(string address, bool isImitation)
    {
        const string fromExchange = "Received: from a.eurprd04.prod.outlook.com (2001:db8::1)\r\n by b.eurprd04.prod.outlook.com with HTTPS; Mon, 21 Dec 2026 15:20:15 +0000\r\nX-MS-Exchange-Organization-AuthAs: Internal\r\n";
        var email = $"From: Microsoft Outlook <{address}>\r\nTo: bo@contoso.com\r\nSubject: Undeliverable\r\nMIME-Version: 1.0\r\n\r\nHello Bo";
        bool IsImitation(string text) => new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(text)).MatchedRules.Any(r => r.RuleId == "NL-MAIL-002");

        // Anyone can write this name, so it only counts in what comes from the own Exchange
        Assert.True(IsImitation(email));
        Assert.Equal(isImitation, IsImitation(fromExchange + email));
    }

    /// <summary>One that is put together from many of these words must not take the process down.</summary>
    [Fact]
    public void LongName_IsReadInTime()
    {
        var name = $"dhl{string.Concat(Enumerable.Repeat("my", 200_000))}q";

        Assert.Null(BrandImpersonation.FindInDisplayName(name, "garden.example"));
        Assert.Equal(0, BrandImpersonation.Find($"{name}.example", $"{name}.example", $"/{name}").Points);
        Assert.Equal(30, BrandImpersonation.Find("mymysecuredhlhelpservice.com", "mymysecuredhlhelpservice.com", "/").Points);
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
            new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.html", Encoding.UTF8.GetBytes($"<html><a href='https://{Shift("collect", 0, 0x1D41A)}.{Shift("sign-in", 0, 0x24D0)}.example.\u207F\u1D49\u1D57/a'>a</a></html>")).CarvedIocs,
            i => i.Value == "collect.sign-in.example.net");
}
