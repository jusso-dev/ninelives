using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>Names of brands and of the organisation in addresses that do not belong to them.</summary>
public sealed class BrandImpersonationTests
{
    private static readonly string[] OwnDomains = ["contoso.com", "fabrikam-group.de"];

    private static BrandFinding Find(string host) =>
        BrandImpersonation.Find(host, PhishingInspector.GetRegistrableDomain(host), "/", BrandImpersonation.WithNamesOf(OwnDomains));

    /// <summary>One letter left out, twice, or in the place of its neighbour, and two that have changed places.</summary>
    [Theory]
    [InlineData("microsoft")]
    [InlineData("paypal")]
    [InlineData("google")]
    [InlineData("linkedin")]
    [InlineData("contoso")]
    [InlineData("fabrikam-group")]
    public void TypingErrors_AreNoticed(string name)
    {
        var errors = Enumerable.Range(1, name.Length - 1).SelectMany(i => new[] { name.Remove(i, 1), name.Insert(i, name[i].ToString()), $"{name[..i]}x{name[(i + 1)..]}" })
            .Concat(Enumerable.Range(1, name.Length - 2).Where(i => name[i] != name[i + 1]).Select(i => $"{name[..i]}{name[i + 1]}{name[i]}{name[(i + 2)..]}"));

        // Leaves an ordinary word
        errors = errors.Where(error => error != "papal");
        Assert.All(errors, error => Assert.InRange(Find($"{error}.com").Points, 20, 45));
    }

    /// <summary>A digit anywhere else in the address says nothing about the name of the customer.</summary>
    [Theory]
    [InlineData("contoso.com", "contoso.wd3.myworkdayjobs.com", 10)]
    [InlineData("contoso.com", "contoso.internal-tools.com", 10)]
    [InlineData("corp.contoso.com", "corp.contoso.com", 0)]
    [InlineData("corp.contoso.com", "www.contoso.com", 0)]
    [InlineData("mall.cz", "mail.garden.example", 0)]
    [InlineData("dell.com", "deli.example.com", 0)]
    [InlineData("orange.com", "oranges.garden.example", 0)]
    [InlineData("health.gov.au", "healthy.com", 20)]
    public void OrdinaryNamesOfOrganisations_AreNotFoundEverywhere(string own, string host, int points) =>
        Assert.Equal(points, BrandImpersonation.Find(host, PhishingInspector.GetRegistrableDomain(host), "/", BrandImpersonation.WithNamesOf([own])).Points);

    /// <summary>Anyone can have a tenant at Microsoft, and send from it in the name of Microsoft.</summary>
    [Fact]
    public void MicrosoftFromATenant_IsNoticed()
    {
        var email = "From: \"Microsoft Account Team\" <security@fabrikam.onmicrosoft.com>\r\nTo: bo@contoso.com\r\nSubject: Garden\r\nMIME-Version: 1.0\r\n\r\nHello Bo";

        Assert.Contains(new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", Encoding.ASCII.GetBytes(email)).MatchedRules, r => r is { RuleId: "NL-MAIL-002", Severity: "High" });
    }

    [Theory]
    [InlineData("contoso-login.com", nameof(BrandMatch.Host), true)]
    [InlineData("contoso-login.pages.dev", nameof(BrandMatch.Host), true)]
    [InlineData("microsoft-support.onmicrosoft.com", nameof(BrandMatch.Host), false)]
    [InlineData("microsoft-login.blob.core.windows.net", nameof(BrandMatch.Host), false)]
    [InlineData("office365-update.azurefd.net", nameof(BrandMatch.Host), false)]
    [InlineData("amazon-prime.s3.eu-west-1.amazonaws.com", nameof(BrandMatch.Host), false)]
    [InlineData("securegoogle.com", nameof(BrandMatch.Host), false)]
    [InlineData("amazonloginhelp.com", nameof(BrandMatch.Host), false)]
    [InlineData("g00glesupport.com", nameof(BrandMatch.Lookalike), false)]
    [InlineData("login.dropbox.co.nz", nameof(BrandMatch.Host), false)]
    [InlineData("docusign.co.kr", nameof(BrandMatch.Host), false)]
    [InlineData("my-contoso.support.sbs", nameof(BrandMatch.Path), true)]
    [InlineData("contoso.de", nameof(BrandMatch.Host), true)]
    [InlineData("c0ntoso.com", nameof(BrandMatch.Lookalike), true)]
    [InlineData("contoso.vendor.com", nameof(BrandMatch.Path), true)]
    [InlineData("fabrikam-group.co", nameof(BrandMatch.Host), true)]
    [InlineData("microsoft-login.pages.dev", nameof(BrandMatch.Host), false)]
    [InlineData("paypai.garden.example", nameof(BrandMatch.Lookalike), false)]
    [InlineData("micosoft.garden.example", nameof(BrandMatch.Typo), false)]
    [InlineData("pay-pal.com", nameof(BrandMatch.Typo), false)]
    [InlineData("contoso-help.onmicrosoft.com", nameof(BrandMatch.Host), true)]
    [InlineData("micros\u1EE3ft.com", nameof(BrandMatch.Lookalike), false)]
    [InlineData("p\u1EA5yp\u1EADl.com", nameof(BrandMatch.Lookalike), false)]
    [InlineData("paypai.com", nameof(BrandMatch.Lookalike), false)]
    [InlineData("linkedln.com", nameof(BrandMatch.Lookalike), false)]
    [InlineData("amazon.cm", nameof(BrandMatch.Host), false)]
    public void Imitation_IsNamed(string host, string match, bool isOwn) => Assert.Equal((match, isOwn), (Find(host).Match.ToString(), Find(host).IsOwn));

    /// <summary>The brands themselves, their services, customers of a provider, and words that only look similar.</summary>
    [Theory]
    [InlineData("www.contoso.com")]
    [InlineData("contoso.sharepoint.com")]
    [InlineData("contoso.onmicrosoft.com")]
    [InlineData("contoso.okta.com")]
    [InlineData("mail.googlemail.com")]
    [InlineData("auth.adobelogin.com")]
    [InlineData("purchase.garden.example")]
    [InlineData("amazonas.garden.example")]
    [InlineData("pineapples.garden.example")]
    [InlineData("contoso.zendesk.com")]
    [InlineData("contoso.blob.core.windows.net")]
    [InlineData("login.windows.net")]
    [InlineData("s3.amazonaws.com")]
    [InlineData("login.microsoftonline.com")]
    [InlineData("www.amazon.fr")]
    [InlineData("www.google.co.uk")]
    [InlineData("www.amazon.com.tr")]
    [InlineData("www.microsoft.de")]
    [InlineData("office365.pl")]
    [InlineData("www.paypal.fr")]
    [InlineData("updates.cdn-apple.com")]
    [InlineData("www.google-analytics.com")]
    [InlineData("citric-acid.com")]
    [InlineData("www.dhi.ac.uk")]
    [InlineData("gmall.com")]
    [InlineData("googie-architecture.com")]
    [InlineData("i-cloud.de")]
    [InlineData("www.goole.gov.uk")]
    [InlineData("papal-visit.com")]
    [InlineData("contoso.com.au.corp.contoso.com")]
    [InlineData("cloud.garden.example")]
    [InlineData("paypay.ne.jp")]
    [InlineData("fabrikam.de")]
    public void RealSite_IsNoImitation(string host) => Assert.Equal(0, Find(host).Points);

    /// <summary>What someone enters as an address can have no host at all.</summary>
    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("1")]
    [InlineData("-")]
    [InlineData(".onmicrosoft.com")]
    [InlineData("onmicrosoft.com")]
    public void HostWithoutAName_IsNoImitation(string host) => Assert.Equal(0, Find(host).Points);

    /// <summary>Two companies are not one because their addresses end in the same way.</summary>
    [Theory]
    [InlineData("shop.contoso.com.tr", "contoso.com.tr")]
    [InlineData("www.contoso.co.uk", "contoso.co.uk")]
    [InlineData("a.contoso.pages.dev", "contoso.pages.dev")]
    [InlineData("a.contoso.anything.ck", "contoso.anything.ck")]
    [InlineData("mail.contoso.com", "contoso.com")]
    [InlineData("com.tr", "com.tr")]
    [InlineData("203.0.113.9", "203.0.113.9")]
    public void RegisteredName_IsFoundUnderEveryEnding(string host, string name) => Assert.Equal(name, PhishingInspector.GetRegistrableDomain(host));

    [Theory]
    [InlineData("ceo@contosso.com", "High")]
    [InlineData("ceo@c0ntoso.com", "High")]
    [InlineData("hr@contoso-portal.com", "Medium")]
    [InlineData("info@micosoft.com", "Medium")]
    [InlineData("hr@contoso.com", null)]
    [InlineData("survey@contoso.vendor.com", null)]
    [InlineData("someone@fabrikam.onmicrosoft.com", null)]
    public void SenderThatResemblesTheOrganisation_IsNoticed(string sender, string? severity)
    {
        var email = $"From: Ana <{sender}>\r\nTo: bo@contoso.com\r\nSubject: Garden\r\nMIME-Version: 1.0\r\n\r\nHello Bo";
        var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: OwnDomains).Analyze("a.eml", Encoding.ASCII.GetBytes(email));

        Assert.Equal(severity, result.MatchedRules.SingleOrDefault(r => r.RuleId == "NL-MAIL-002")?.Severity);
    }
}
