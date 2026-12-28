using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>Links whose text is the address of another site than the one that they open.</summary>
public sealed class DeceptiveLinkTests
{
    private const string Target = "https://collect.sign-in.example.net/a";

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
    [InlineData("<img style='display:none' src='cid:a'>https://portal.contoso.com/login")]
    [InlineData("<br hidden>https://portal.contoso.com/login")]
    [InlineData("<span style='mso-hide:all'>https://portal.contoso.com/login</span>")]
    [InlineData("<b style='font-size:0'><i style='font-size:14px'>https://portal.contoso.com/login</i></b>")]
    public void AddressOfTheOrganisation_IsNamed(string text) => Assert.Equal("High", Check(text)?.Severity);

    [Theory]
    [InlineData("https://contoso.sharepoint.com/sites/a", "https://garden.sharepoint.com/a", "High")]
    [InlineData("https://contoso.okta.com", "https://garden.okta.com/a", "High")]
    [InlineData("https://portal.contoso.com/a", "https://www.google.com/url?sa=t&q=https%3A%2F%2Fcollect.sign-in.example.net%2Fa", "High")]
    [InlineData("https://portal.contoso.com/a", "https://storage.googleapis.com/garden/index.html?u=https://portal.contoso.com/a", "High")]
    [InlineData("https://portal.contoso.com/a", "https://www.google.com/url?x=https://portal.contoso.com/a&amp;q=https://collect.sign-in.example.net/a", "High")]
    [InlineData("https://login.microsoftonline.com/a", "https://www.google.com/amp/s/collect.sign-in.example.net/a", "High")]
    [InlineData("https://login.microsoftonline.com/a", "https://forms.office.com/r/abcd", "High")]
    [InlineData("https://portal.contoso.com/a", "https://contoso.sharepoint.com/a", "Medium")]
    [InlineData("https://portal.contoso.com/a", "https://contoso.pages.dev/a", "High")]
    [InlineData("https://portal.contoso.com/a", "https://www.bing.com/ck/a?!&amp;p=1&amp;u=a1aHR0cHM6Ly9jb2xsZWN0LnNpZ24taW4uY2ZkL2E", "High")]
    [InlineData("https://news.garden-club.org/a", Target, "Medium")]
    public void OtherSites_AreToldApart(string text, string target, string severity) => Assert.Equal(severity, Check(text, target)?.Severity);

    [Theory]
    [InlineData("https://portal.contoso.com/login", "https://www.contoso.com/a")]
    [InlineData("https://contoso.sharepoint.com/sites/a", "https://contoso-my.sharepoint.com/a")]
    [InlineData("https://www.okta.com", "https://contoso.okta.com/a")]
    [InlineData("https://portal.contoso.com/a", "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fportal.contoso.com%2Fa&amp;data=1")]
    [InlineData("https://portal.contoso.com/a", "https://www.google.com/url?q=https://portal.contoso.com/a")]
    [InlineData("https://portal.contoso.com/a", "https://secure-web.cisco.com/1abc-def/https%3A%2F%2Fportal.contoso.com%2Fa")]
    [InlineData("https://portal.contoso.com/a", "https://ca-1234.trendmicro.com/wis/clicktime/v1/query?url=https%3a%2f%2fportal.contoso.com%2fa&amp;umid=1")]
    [InlineData("https://portal.contoso.com/a", "https://eu-west-1.protection.sophos.com?d=contoso.com&amp;u=aHR0cHM6Ly9wb3J0YWwuY29udG9zby5jb20vYQ==&amp;p=m")]
    [InlineData("https://portal.contoso.com/a", "https://clicktime.symantec.com/3abc?u=https%3A%2F%2Fportal.contoso.com%2Fa")]
    [InlineData("https://contoso.slack.com/a", "https://contoso.enterprise.slack.com/a")]
    [InlineData("https://login.microsoftonline.com/common", "https://login.microsoftonline.com/common?redirect_uri=https://portal.contoso.com/")]
    [InlineData("Read more at contoso.com", Target)]
    [InlineData("bo@contoso.com", Target)]
    public void OrdinaryLink_IsNotDeceptive(string text, string target) => Assert.Null(Check(text, target));

    /// <summary>What a style hides can be long, and it can have the same element in it.</summary>
    [Fact]
    public void LongHiddenText_HidesNothing()
    {
        foreach (var hidden in new[] { new string('x', 5000), $"{new string('x', 600)}<span>y</span>{new string('x', 600)}" })
        {
            Assert.Equal("High", Check($"<span style='display:none'>{hidden}</span>https://login.microsoftonline.com/common")?.Severity);
        }
    }

    /// <summary>Mimecast tells the domain behind a link, but anyone can write another one there.</summary>
    [Theory]
    [InlineData("protect-eu.mimecast.com")]
    [InlineData("url.uk.m.mimecastprotect.com")]
    public void LinkOfMimecast_IsUnclear(string host)
    {
        var email = "From: Ann <ann@garden.example>\r\nTo: bo@contoso.com\r\nSubject: Garden\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\nHello Bo <a href='https://" + host + "/s/abcd?domain=contoso.com'>https://www.contoso.com/privacy</a>";
        var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.ASCII.GetBytes(email));

        Assert.Equal(("Medium", ThreatVerdict.Unknown), (Assert.Single(result.MatchedRules).Severity, result.Verdict));
        Assert.Contains(result.Findings, f => f.Contains("Mimecast") && AnalysisGap.IsIn(f));
    }

    /// <summary>What counts is what a person reads, and not which letters it is made of.</summary>
    [Theory]
    [InlineData("\uFF57\uFF57\uFF57.\uFF50\uFF41\uFF59\uFF50\uFF41\uFF4C.\uFF43\uFF4F\uFF4D", "High")]
    [InlineData("https://\U0001D5C9\U0001D5BA\U0001D5D2\U0001D5C9\U0001D5BA\U0001D5C5.com/", "High")]
    [InlineData("\u202Emoc.lapyap.www//:sptth\u202C", "High")]
    [InlineData("https://www.p\u0430ypal.com/", "High")]
    [InlineData("https://portal.c\u043Entoso.com/", "High")]
    // The name of this site has such a letter, and the link leads there
    [InlineData("https://m\u00FCnchen.example/", null)]
    public void AddressThatLooksLikeAnother_IsReadAsAPersonDoes(string text, string? severity)
    {
        var target = severity is null ? "https://xn--mnchen-3ya.example/a" : "https://login.evil-shop.example/a";
        var email = $"From: Ann <ann@garden.example>\r\nTo: bo@contoso.com\r\nSubject: Garden\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\nHello Bo <a href=\"{target}\">{text}</a>";

        var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email));

        Assert.Equal(severity, result.MatchedRules.SingleOrDefault(r => r.RuleId == "NL-MAIL-003")?.Severity);
    }

    /// <summary>A code in an email is judged by the site that it opens, and behind these can be any.</summary>
    [Theory]
    [InlineData("protect-eu.mimecast.com", true)]
    [InlineData("url.uk.m.mimecastprotect.com", true)]
    [InlineData("bit.ly", true)]
    [InlineData("www.crowdstrike.com", false)]
    public void SiteThatSendsItsVisitorsOn_SaysNothingAboutWhatIsBehindIt(string host, bool sendsOn) =>
        Assert.Equal((sendsOn, !sendsOn), (WellKnownDomains.SendsOn(host), WellKnownDomains.IsKnownService(host)));

    /// <summary>Others quote signatures, and count clicks. So do newsletters of the organisation itself.</summary>
    [Fact]
    public void ClickCounters_AreNoAlarm()
    {
        Assert.Equal("Medium", Check("www.contoso.com")?.Severity);
        Assert.Equal("Medium", Check("https://contoso.com/")?.Severity);
        Assert.Equal("Medium", Check("https://news.contoso.com/a", from: "news@contoso.com", headers: "Authentication-Results: mx.contoso.com; dmarc=pass\r\n")?.Severity);
        Assert.Equal("High", Check("https://news.contoso.com/a", from: "news@contoso.com", headers: "Authentication-Results: mx.contoso.com; dmarc=fail\r\n")?.Severity);

        // Only confirms its own domain
        Assert.Equal("High", Check("https://news.contoso.com/a", from: "news@fabrikam.com", headers: "Authentication-Results: mx.contoso.com; dmarc=pass\r\n")?.Severity);
    }
}
