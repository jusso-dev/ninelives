using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Web;
using System.Xml;
using System.Xml.Linq;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Security.Saml;
using Xunit;

namespace NineLives.Tests;

/// <summary>The whole sign-in over HTTPS: the redirect, a signed response from the identity provider, and the session.</summary>
public sealed class SamlSignInTests : IClassFixture<SamlSignInTests.SsoFactory>
{
    private const string Portal = "https://soar.contoso.example";
    private const string IdentityProvider = "https://idp.contoso.example/";

    private readonly SsoFactory _factory;

    public SamlSignInTests(SsoFactory factory) => _factory = factory;

    [Fact]
    public async Task SignIn_StartedInThisBrowser_OpensTheRequestedPageWithASession()
    {
        using var browser = Browser();
        var requestId = await StartAsync(browser, "/cases/CASE-1");

        using var response = await PostResponseAsync(browser, requestId, relayState: "/cases/CASE-1");
        var session = await browser.GetStringAsync("/api/v1/auth/status");

        Assert.Equal((HttpStatusCode.Redirect, "/cases/CASE-1"), (response.StatusCode, response.Headers.Location!.ToString()));
        Assert.Contains("\"authenticated\":true", session);
        Assert.Contains("ana@contoso.example", session);
        Assert.All(response.Headers.GetValues("Set-Cookie"), c => Assert.Contains("secure; ", c + " ", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task SignIn_StartedByAnAttacker_DoesNotSignTheVictimIn()
    {
        using var attacker = Browser();
        using var victim = Browser();
        var requestId = await StartAsync(attacker);

        using var response = await PostResponseAsync(victim, requestId);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("\"authenticated\":false", await victim.GetStringAsync("/api/v1/auth/status"));
        var audited = (await _factory.Services.GetRequiredService<IAuditAndCaseStore>().GetAuditEntriesAsync(1))[0];
        Assert.Equal(("saml.acs.rejected", "Denied"), (audited.Action, audited.Outcome));
        Assert.Contains("another browser", audited.DetailsJson);
    }

    [Fact]
    public async Task AssertionThatNamesItsNamespaceTwice_IsVerified()
    {
        using var browser = Browser();
        var requestId = await StartAsync(browser);

        using var response = await PostResponseAsync(browser, requestId, likeKeycloak: true);

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, await response.Content.ReadAsStringAsync());
    }

    /// <summary>The expected text is the output of <c>xmllint --exc-c14n</c>.</summary>
    [Theory]
    [InlineData(
        """<saml:Assertion xmlns="urn:a" xmlns:saml="urn:a" ID="1"><saml:Issuer>i</saml:Issuer><Subject saml:x="1" b="2"/></saml:Assertion>""",
        """<saml:Assertion xmlns:saml="urn:a" ID="1"><saml:Issuer>i</saml:Issuer><Subject xmlns="urn:a" b="2" saml:x="1"></Subject></saml:Assertion>""")]
    [InlineData(
        """<r xmlns:p="urn:a" xmlns:q="urn:a" b="&lt;&amp;&quot;&#9;&#10;&#13;>'" a="1">x&#13;&gt;&amp;"<![CDATA[<y>]]><q:c p:z="1" q:a="2" xml:lang="en"/></r>""",
        """<r a="1" b="&lt;&amp;&quot;&#x9;&#xA;&#xD;>'">x&#xD;&gt;&amp;"&lt;y&gt;<q:c xmlns:p="urn:a" xmlns:q="urn:a" xml:lang="en" q:a="2" p:z="1"></q:c></r>""")]
    [InlineData(
        """<a xmlns="urn:a"><b xmlns=""><c xmlns="urn:a"/></b><p:d xmlns:p="urn:b" xmlns:unused="urn:c"><p:e/></p:d></a>""",
        """<a xmlns="urn:a"><b xmlns=""><c xmlns="urn:a"></c></b><p:d xmlns:p="urn:b"><p:e></p:e></p:d></a>""")]
    public void CanonicalText_IsTheSameAsThatOfLibxml2(string xml, string expected) =>
        Assert.Equal(expected, ExclusiveXmlCanonicalizer.CanonicalizeToString(SignedXmlDocument.Load(Encoding.UTF8.GetBytes(xml), new XmlReaderSettings()).Root!));

    [Fact]
    public async Task SeveralTabs_CanSignInAtOnce_AndAResponseWorksOnlyOnce()
    {
        using var browser = Browser();
        var first = await StartAsync(browser);
        var second = await StartAsync(browser);

        using var firstResponse = await PostResponseAsync(browser, first);
        using var secondResponse = await PostResponseAsync(browser, second);
        using var repeated = await PostResponseAsync(browser, second);

        Assert.Equal(
            [HttpStatusCode.Redirect, HttpStatusCode.Redirect, HttpStatusCode.Unauthorized],
            new[] { firstResponse, secondResponse, repeated }.Select(r => r.StatusCode));
    }

    [Theory]
    [InlineData("urn:oasis:names:tc:SAML:2.0:cm:holder-of-key", true)]
    [InlineData("urn:oasis:names:tc:SAML:2.0:cm:bearer", false)]
    public async Task ConfirmationThatDoesNotBindToThisService_IsRefused(string method, bool withRecipient)
    {
        using var browser = Browser();
        var requestId = await StartAsync(browser);

        using var response = await PostResponseAsync(browser, requestId, method: method, withRecipient: withRecipient);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task RefusedSignIn_ExplainsItselfToAPersonAndEscapesTheReason()
    {
        using var browser = Browser();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/saml/acs")
        {
            Content = new FormUrlEncodedContent([new("SAMLResponse", Encode(new XElement(
                Saml2ServiceProvider.SamlpNamespace + "Response",
                new XElement(Saml2ServiceProvider.SamlpNamespace + "Status",
                    new XElement(Saml2ServiceProvider.SamlpNamespace + "StatusCode", new XAttribute("Value", "<script>alert(1)</script>"))))))])
        };
        request.Headers.Accept.ParseAdd("text/html,application/xhtml+xml");

        using var response = await browser.SendAsync(request);
        var page = await response.Content.ReadAsStringAsync();

        Assert.Equal((HttpStatusCode.Unauthorized, "text/html"), (response.StatusCode, response.Content.Headers.ContentType!.MediaType));
        Assert.Contains("Sign In Again", page);
        Assert.DoesNotContain("<script>", page);
    }

    public static TheoryData<string> OversizedXml() =>
    [
        string.Concat(Enumerable.Repeat("<a>", 60_000)) + string.Concat(Enumerable.Repeat("</a>", 60_000)),
        string.Concat(Enumerable.Repeat("<a/>", 60_000)),
        $"<a {string.Join(' ', Enumerable.Range(0, 10_000).Select(i => $"xmlns:p{i}='u'"))}/>",
        $"<a b='{new string('x', 100_000)}'/>"
    ];

    /// <summary>Anyone can post here, and the document is processed before its signature can be trusted.</summary>
    [Theory]
    [MemberData(nameof(OversizedXml), DisableDiscoveryEnumeration = true)]
    public async Task ResponseOfAnExtraordinaryShape_IsRefusedWithoutStoppingTheService(string content)
    {
        using var browser = Browser();
        var xml = $"""
            <p:Response xmlns:p="{Saml2ServiceProvider.SamlpNamespace}" ID="_r"><Signature xmlns="{XmlDsigVerifier.DsNamespace}"><SignedInfo><Reference URI="#_r"><Transforms><Transform Algorithm="{XmlDsigVerifier.EnvelopedSignatureTransform}"/></Transforms><DigestMethod Algorithm="{XmlDsigVerifier.DigestSha256}"/></Reference></SignedInfo></Signature><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status><s:Assertion xmlns:s="{Saml2ServiceProvider.SamlNamespace}"/>{content}</p:Response>
            """;

        using var response = await browser.PostAsync("/saml/acs", new FormUrlEncodedContent([new("SAMLResponse", Convert.ToBase64String(Encoding.UTF8.GetBytes(xml)))]));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("nested too deeply", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task AssertionNotIssuedForARequest_CannotBeWrappedToLookAsIfItWas()
    {
        using var browser = Browser();
        var requestId = await StartAsync(browser);

        using var response = await PostResponseAsync(browser, requestId, assertionNamesRequest: false);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("the signed assertion does not", await response.Content.ReadAsStringAsync());
    }

    private HttpClient Browser() => _factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri(Portal),
        AllowAutoRedirect = false,
        HandleCookies = true
    });

    /// <summary>Follows the sign-in link and returns the request ID the identity provider would read from it.</summary>
    private static async Task<string> StartAsync(HttpClient browser, string relayState = "/")
    {
        using var redirect = await browser.GetAsync($"/saml/login?relayState={Uri.EscapeDataString(relayState)}");
        Assert.StartsWith(IdentityProvider, redirect.Headers.Location!.ToString());
        var query = HttpUtility.ParseQueryString(redirect.Headers.Location.Query);
        Assert.Equal(relayState, query["RelayState"]);
        using var inflated = new DeflateStream(new MemoryStream(Convert.FromBase64String(query["SAMLRequest"]!)), CompressionMode.Decompress);
        return XElement.Load(inflated).Attribute("ID")!.Value;
    }

    private Task<HttpResponseMessage> PostResponseAsync(
        HttpClient browser,
        string requestId,
        string relayState = "/",
        string method = "urn:oasis:names:tc:SAML:2.0:cm:bearer",
        bool withRecipient = true,
        bool assertionNamesRequest = true,
        bool likeKeycloak = false)
    {
        var saml = Saml2ServiceProvider.SamlNamespace;
        var samlp = Saml2ServiceProvider.SamlpNamespace;
        string At(int minutes) => DateTime.UtcNow.AddMinutes(minutes).ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

        var confirmation = new XElement(saml + "SubjectConfirmationData", new XAttribute("NotOnOrAfter", At(5)));
        if (assertionNamesRequest)
        {
            confirmation.Add(new XAttribute("InResponseTo", requestId));
        }

        if (withRecipient)
        {
            confirmation.Add(new XAttribute("Recipient", $"{Portal}/saml/acs"));
        }

        var assertion = new XElement(
            saml + "Assertion",
            new XAttribute(XNamespace.Xmlns + "saml", saml.NamespaceName),
            new XAttribute("ID", $"_a{Guid.NewGuid():N}"),
            new XAttribute("Version", "2.0"),
            new XAttribute("IssueInstant", At(0)),
            new XElement(saml + "Issuer", IdentityProvider),
            new XElement(
                saml + "Subject",
                new XElement(saml + "NameID", "ana@contoso.example"),
                new XElement(saml + "SubjectConfirmation", new XAttribute("Method", method), confirmation)),
            new XElement(
                saml + "Conditions",
                new XAttribute("NotBefore", At(-1)),
                new XAttribute("NotOnOrAfter", At(5)),
                new XElement(saml + "AudienceRestriction", new XElement(saml + "Audience", $"{Portal}/saml/metadata"))),
            new XElement(
                saml + "AttributeStatement",
                new XElement(
                    saml + "Attribute",
                    new XAttribute("Name", "roles"),
                    new XElement(saml + "AttributeValue", $"NineLives.{NineLivesRoles.SocAnalyst}"))));
        XmlDsigVerifier.SignElement(assertion, _factory.Certificate);

        var response = new XElement(
            samlp + "Response",
            new XAttribute("ID", $"_r{Guid.NewGuid():N}"),
            new XAttribute("InResponseTo", requestId),
            new XAttribute("Destination", $"{Portal}/saml/acs"),
            new XElement(samlp + "Status", new XElement(samlp + "StatusCode", new XAttribute("Value", "urn:oasis:names:tc:SAML:2.0:status:Success"))),
            assertion);
        return browser.PostAsync("/saml/acs", new FormUrlEncodedContent(
            [new("SAMLResponse", likeKeycloak ? EncodeLikeKeycloak(response) : Encode(response)), new("RelayState", relayState)]));
    }

    /// <summary>Keycloak names the assertion namespace twice and uses the prefix, which LINQ to XML cannot write.</summary>
    private string EncodeLikeKeycloak(XElement response)
    {
        const string declaration = "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"";
        response.Descendants(XmlDsigVerifier.DsNamespace + "Signature").Remove();
        var xml = response.ToString(SaveOptions.DisableFormatting)
            .Replace($"<saml:Assertion {declaration}", "<saml:Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\"")
            .Replace("<Response ", $"<Response {declaration} ");
        var assertion = SignedXmlDocument.Load(Encoding.UTF8.GetBytes(xml), new XmlReaderSettings()).Root!.Element(Saml2ServiceProvider.SamlNamespace + "Assertion")!;
        // This side signs with the same code that verifies, so what gets signed is checked against the standard here
        Assert.StartsWith($"<saml:Assertion {declaration} ID=", ExclusiveXmlCanonicalizer.CanonicalizeToString(assertion));
        XmlDsigVerifier.SignElement(assertion, _factory.Certificate);
        var signature = assertion.Element(XmlDsigVerifier.DsNamespace + "Signature")!.ToString(SaveOptions.DisableFormatting);
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(xml.Insert(xml.IndexOf('>', xml.IndexOf("<saml:Assertion", StringComparison.Ordinal)) + 1, signature)));
    }

    private static string Encode(XElement response) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(response.ToString(SaveOptions.DisableFormatting)));

    public sealed class SsoFactory : WebApplicationFactory<Program>
    {
        public X509Certificate2 Certificate { get; } = new CertificateRequest(
                "CN=idp", RSA.Create(2048), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = "Data Source=:memory:",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Kasm:DryRunMode"] = "true",
                ["Cyberbro:Enabled"] = "false",
                ["Saml2:EntityId"] = $"{Portal}/saml/metadata",
                ["Saml2:AssertionConsumerServiceUrl"] = $"{Portal}/saml/acs",
                ["Saml2:IdpEntityId"] = IdentityProvider,
                ["Saml2:IdpSsoUrl"] = $"{IdentityProvider}sso",
                ["Saml2:IdpSigningCertificatesPem:0"] = Certificate.ExportCertificatePem(),
                ["Saml2:RequireMappedRole"] = "true"
            }));
        }
    }
}
