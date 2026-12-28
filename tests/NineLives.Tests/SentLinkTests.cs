using System.Text;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Export;
using Xunit;

namespace NineLives.Tests;

/// <summary>Phishing pages learn from what follows a "#" whom they are asking. No log has it, and it is nobody else's business.</summary>
public sealed class SentLinkTests
{
    private static readonly IndicatorPolicy Policy = new(new SsrfGuard(), Options.Create(new DefenderOptions()), Options.Create(new SentinelOptions()));

    [Theory]
    [InlineData("https://evil.sbs/a?b=1#tom@contoso.com", "https://evil.sbs/a?b=1")]
    [InlineData("https://evil.sbs#dG9tQGNvbnRvc28uY29t", "https://evil.sbs")]
    [InlineData("https://login.contoso.com:x@evil.sbs/a@b", "https://evil.sbs/a@b")]
    [InlineData("https://evil.sbs/?to=tom@contoso.com", "https://evil.sbs/?to=tom@contoso.com")]
    [InlineData("https://#a", "https://")]
    [InlineData("https://@/", "https:///")]
    [InlineData("evil.sbs", "evil.sbs")]
    [InlineData("", "")]
    public void Link_IsWhatTheBrowserSends(string link, string expected) => Assert.Equal(expected, SentLink.Of(link));

    /// <summary>A bundle must not have an ID twice, and each person who got the email has a link of their own.</summary>
    [Fact]
    public void StixBundle_HasTheSentLinkOnce()
    {
        string[] links = ["https://evil.sbs/a#tom@contoso.com", "https://evil.sbs/a#ana@contoso.com", "https://evil.sbs/b"];
        var confirmed = new InvestigationCase(
            "CASE-1", "Phish", "Manual", null, null, null, null, null, "High", CaseStatus.Closed, "a", DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, 90, ThreatVerdict.Malicious, "raw",
            [.. links.Select(l => new ExtractedIoc(IocType.Url, l, CaseExplainer.Defang(l)))], [], [], null, [])
        {
            Resolution = new CaseResolution(CaseClassification.TruePositive, "Phishing", "a", DateTimeOffset.UnixEpoch) { MaliciousIndicators = links }
        };

        var bundle = Encoding.UTF8.GetString(StixBundleBuilder.Build(confirmed, Policy));

        Assert.DoesNotContain("contoso", bundle, StringComparison.Ordinal);
        Assert.Equal(2, bundle.Split("\"type\": \"indicator\"").Length - 1);
    }

    /// <summary>Without what follows the "#", the first three would be the whole site, which everybody uses.</summary>
    [Theory]
    [InlineData("https://web.telegram.org/k/#@name", false)]
    [InlineData("https://mail.google.com/mail/u/0/#inbox/abc", false)]
    [InlineData("https://www.google.com/maps#a", false)]
    [InlineData("https://www.google.com/maps/d/a", true)]
    [InlineData("https://storage.googleapis.com/a/b.html#tom@contoso.com", true)]
    [InlineData("https://mega.nz/file/abc#key", true)]
    [InlineData("https://evil.sbs/a#tom@contoso.com", true)]
    public void PageThatOnlyTheBrowserKnows_IsNotBlockedOnASiteThatEverybodyUses(string link, bool canBeBlocked) =>
        Assert.Equal(canBeBlocked, Policy.GetRefusal(new ExtractedIoc(IocType.Url, link, link)) is null);
}
