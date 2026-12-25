using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>Links whose text is the address of another site than the one that they open.</summary>
public sealed class DeceptiveLinkTests
{
    private const string Target = "https://collect.sign-in.cfd/a";

    private static YaraRuleMatch? Check(string text, string target = Target, string from = "ann@garden.example", string headers = "") =>
        new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(
            $"From: Ann <{from}>\r\nTo: bo@fabrikam.com\r\nSubject: Garden\r\nMIME-Version: 1.0\r\n{headers}Content-Type: text/html; charset=utf-8\r\n\r\n<html><body>Hello Bo<br><a href='{target}'>{text}</a></body></html>"))
            .MatchedRules.SingleOrDefault(r => r.RuleId == "NL-MAIL-003");

    /// <summary>However it is written, the reader sees an address of the own organisation.</summary>
    [Theory]
    [InlineData("https://portal.contoso.com/login")]
    [InlineData("portal.contoso.com")]
    [InlineData("contoso.com/login")]
    [InlineData("Sign in: https://portal.contoso.com/login")]
    [InlineData("https://portal.contoso.com/login &raquo;")]
    [InlineData("https://portal.contoso.com/@me")]
    [InlineData("https://portal.&#8203;contoso.com/login")]
    [InlineData("https://portal.con&shy;toso.com/login")]
    [InlineData("https://portal.<wbr>contoso.com/login")]
    [InlineData("https://portal.<span style='display:none'>x</span>contoso.com/login")]
    [InlineData("https://portal.<b style='font-size: 0px'>x <b>y</b> z</b>contoso.com/login")]
    [InlineData("https://portal.<i hidden>x </i>contoso.com/login")]
    [InlineData("https://portal.<!-- a b -->contoso.com/login")]
    [InlineData("https://portal.contoso.com<br>/login")]
    [InlineData("https://intranet.fabrikam.com/")]
    public void AddressOfTheOrganisation_IsNamed(string text) => Assert.Equal("High", Check(text)?.Severity);

    [Theory]
    [InlineData("https://contoso.sharepoint.com/sites/a", "https://garden.sharepoint.com/a", "High")]
    [InlineData("https://contoso.okta.com", "https://garden.okta.com/a", "High")]
    [InlineData("https://portal.contoso.com/a", "https://www.google.com/url?sa=t&q=https%3A%2F%2Fcollect.sign-in.cfd%2Fa", "High")]
    [InlineData("https://portal.contoso.com/a", "https://www.linkedin.com/feed", "Medium")]
    [InlineData("https://news.garden-club.org/a", Target, "Medium")]
    public void OtherSites_AreToldApart(string text, string target, string severity) => Assert.Equal(severity, Check(text, target)?.Severity);

    [Theory]
    [InlineData("https://portal.contoso.com/login", "https://www.contoso.com/a")]
    [InlineData("https://contoso.sharepoint.com/sites/a", "https://contoso-my.sharepoint.com/a")]
    [InlineData("https://www.okta.com", "https://contoso.okta.com/a")]
    [InlineData("https://portal.contoso.com/a", "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fportal.contoso.com%2Fa&amp;data=1")]
    [InlineData("https://portal.contoso.com/a", "https://www.google.com/url?q=https://portal.contoso.com/a")]
    [InlineData("https://login.microsoftonline.com/common", "https://login.microsoftonline.com/common?redirect_uri=https://portal.contoso.com/")]
    [InlineData("Read more at contoso.com", Target)]
    [InlineData("bo@contoso.com", Target)]
    public void OrdinaryLink_IsNotDeceptive(string text, string target) => Assert.Null(Check(text, target));

    /// <summary>Others quote signatures, and count clicks. So do newsletters of the organisation itself.</summary>
    [Fact]
    public void ClickCounters_AreNoAlarm()
    {
        Assert.Equal("Medium", Check("www.contoso.com")?.Severity);
        Assert.Equal("Medium", Check("https://contoso.com/")?.Severity);
        Assert.Equal("Medium", Check("https://news.contoso.com/a", from: "news@contoso.com", headers: "Authentication-Results: mx.contoso.com; dmarc=pass\r\n")?.Severity);
        Assert.Equal("High", Check("https://news.contoso.com/a", from: "news@contoso.com", headers: "Authentication-Results: mx.contoso.com; dmarc=fail\r\n")?.Severity);
    }
}
