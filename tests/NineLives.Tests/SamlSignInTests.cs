using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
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
using NineLives.Core.Serialization;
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

    [Theory]
    [InlineData("ana@contoso.example", null)]
    [InlineData("ana@contoso.example", "alias@contoso.example")]
    [InlineData("alternate", "alias@contoso.example")]
    public async Task DisabledEmergencySessionIsRefusedEvenWithValidAssertion(string name, string? mail)
    {
        await using var disabled = _factory.WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, config) =>
            config.AddInMemoryCollection(new Dictionary<string, string?> { ["Security:EmergencyAccount"] = "ANA@contoso.example" })));
        using var browser = disabled.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri(Portal), AllowAutoRedirect = false });
        using var response = await PostResponseAsync(browser, await StartAsync(browser), name: name, mail: mail,
            upns: name == "alternate" ? ["first@contoso.example", "ana@contoso.example"] : null);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("\"authenticated\":false", await browser.GetStringAsync("/api/v1/auth/status"));
        Assert.Equal("session.emergency.denied", (await disabled.Services.GetRequiredService<IAuditAndCaseStore>().GetAuditEntriesAsync(1))[0].Action);
    }

    [Fact]
    public async Task SignedPostHeldUntilAfterCutoffCannotStartANewSession()
    {
        using var browser = Browser();
        const string name = "delayed@contoso.example";
        var request = await StartAsync(browser);
        var sessions = _factory.Services.GetRequiredService<ISessionRevocationStore>();
        using var response = await PostResponseAsync(browser, request, name: name,
            beforePost: () => sessions.RecordSessionsEndedAsync(name, DateTimeOffset.UtcNow));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("Access changed during sign-in", await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ChangedRolesEndOldAccessAndOnlyQueueOwnedChambersAfterPermissionLoss(bool elevated)
    {
        var name = $"Äsa-{elevated}@contoso.example";
        using var owner = Browser();
        using var colleague = Browser();
        using var next = Browser();
        async Task<string> Launch(HttpClient client, string person)
        {
            client.DefaultRequestHeaders.Add("X-Requested-With", "NineLives");
            using var login = await PostResponseAsync(client, await StartAsync(client), name: person, roles: [NineLivesRoles.DetonationOperator]);
            Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
            using var launch = await client.PostAsJsonAsync("/api/v1/chambers/launch",
                new LaunchChamberRequest(DetonationChamber.WithoutCase, null, null), NineLivesJsonContext.Default.LaunchChamberRequest);
            launch.EnsureSuccessStatusCode();
            return (await launch.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber))!.ChamberId;
        }
        var owned = await Launch(owner, name);
        var shared = await Launch(colleague, $"other-{elevated}@contoso.example");
        using var issued = await owner.PostAsync($"/api/v1/chambers/{shared}/token", null);
        issued.EnsureSuccessStatusCode();
        var link = (await issued.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ChamberAccessTokenResponse))!;
        using var isolated = Browser();
        isolated.DefaultRequestHeaders.Add("X-NineLives-Chamber-Token", link.EphemeralToken);
        var access = $"/api/v1/chambers/{shared}/authorize";
        Assert.Equal(HttpStatusCode.OK, (await isolated.GetAsync(access)).StatusCode);

        using var changed = await PostResponseAsync(next, await StartAsync(next), name: name.ToLowerInvariant(),
            roles: elevated ? [NineLivesRoles.DetonationOperator, NineLivesRoles.PlatformAdmin] : [NineLivesRoles.SocViewer]);
        Assert.Equal(HttpStatusCode.Redirect, changed.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await owner.GetAsync("/api/v1/cases/queue")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await isolated.GetAsync(access)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await next.GetAsync("/api/v1/cases/queue")).StatusCode);
        var store = _factory.Services.GetRequiredService<IAuditAndCaseStore>();
        Assert.Equal(ChamberStatus.Running, (await store.GetChamberAsync(owned))!.Status);
        Assert.Equal(!elevated, (await store.WorkspacesToEndAsync(default)).Contains(owned));
        await _factory.Services.GetRequiredService<INekoChamberOrchestrator>().ReapExpiredChambersAsync();
        Assert.Equal(elevated ? ChamberStatus.Running : ChamberStatus.Burned, (await store.GetChamberAsync(owned))!.Status);
        Assert.Equal(ChamberStatus.Running, (await store.GetChamberAsync(shared))!.Status);
        Assert.Empty(await store.WorkspacesToEndAsync(default));
    }

    [Fact]
    public async Task DisablingEmergencyAccessAtRestartEndsExistingAliasSessionPermanently()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            WebApplicationFactory<Program> Open(bool enabled) => _factory.WithWebHostBuilder(builder =>
                builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Security:EmergencyAccount"] = "rescue@contoso.example",
                    ["Security:EmergencyAccessEnabled"] = enabled.ToString(),
                    ["Security:SessionEncryptionKeyBase64"] = key,
                    ["Storage:SqliteConnectionString"] = $"Data Source={directory.FullName}/auth.db;Pooling=False"
                })));
            var options = new WebApplicationFactoryClientOptions { BaseAddress = new Uri(Portal), AllowAutoRedirect = false };
            string cookie;
            await using (var first = Open(true))
            {
                using var browser = first.CreateClient(options);
                using var response = await PostResponseAsync(browser, await StartAsync(browser), name: "alternate",
                    mail: "alias@contoso.example", upns: ["rescue@contoso.example"]);
                Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
                Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/api/v1/cases/queue")).StatusCode);
                cookie = response.Headers.GetValues("Set-Cookie").Single(h => h.StartsWith("__Host-ninelives_session=", StringComparison.Ordinal)).Split(';')[0];
            }
            foreach (var enabled in new[] { false, true })
            {
                await using var restarted = Open(enabled);
                using var browser = restarted.CreateClient(options);
                browser.DefaultRequestHeaders.Add("Cookie", cookie);
                Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("/api/v1/cases/queue")).StatusCode);
                Assert.Equal(1, (await restarted.Services.GetRequiredService<IAuditAndCaseStore>().PendingEmergencyUseAsync(default))!.Pending);
            }
        }
        finally { directory.Delete(true); }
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

    [Fact]
    public async Task SignOut_OffersToSignOutAtTheIdentityProvider()
    {
        using var browser = Browser();
        var index = $"_{Guid.NewGuid():N}";
        using var signedIn = await PostResponseAsync(browser, await StartAsync(browser), sessionIndex: index);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/logout") { Headers = { { "X-Requested-With", "NineLives" } } };

        Assert.DoesNotContain(index, await browser.GetStringAsync("/api/v1/auth/status"));

        using var signedOut = await browser.SendAsync(request);
        var address = new Uri(System.Text.Json.JsonDocument.Parse(await signedOut.Content.ReadAsStringAsync()).RootElement.GetProperty("identityProviderLogoutUrl").GetString()!);
        var message = Decode(address, "SAMLRequest");

        Assert.StartsWith($"{IdentityProvider}slo?tenant=1&", address.ToString());
        Assert.Equal(Saml2ServiceProvider.SamlpNamespace + "LogoutRequest", message.Name);
        Assert.Equal([$"{Portal}/saml/metadata", "ana@contoso.example", index], message.Elements().Select(e => e.Value));

        // The identity provider answers with a message of its own, and there is nothing left to do
        using var back = await browser.GetAsync("/saml/slo?SAMLResponse=PGEvPg%3D%3D");
        Assert.Equal((HttpStatusCode.Redirect, "/"), (back.StatusCode, back.Headers.Location!.ToString()));
    }

    /// <summary>It asks from a frame in its own page, and the browser does not send the cookie of the session there.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SignOutAtTheIdentityProvider_EndsTheSessionWithoutItsCookie(bool isForm)
    {
        using var browser = Browser();
        using var other = Browser();
        using var frame = Browser();
        var index = $"_{Guid.NewGuid():N}";
        using var signedIn = await PostResponseAsync(browser, await StartAsync(browser), sessionIndex: index);
        using var otherSignedIn = await PostResponseAsync(other, await StartAsync(other), sessionIndex: $"_{Guid.NewGuid():N}");

        using var response = await SendLogoutRequestAsync(frame, IdentityProvider, index, isForm);
        var answer = Decode(response.Headers.Location!, "SAMLResponse");

        Assert.Equal((HttpStatusCode.Redirect, "state 1"), (response.StatusCode, HttpUtility.ParseQueryString(response.Headers.Location!.Query)["RelayState"]));
        Assert.Equal((Saml2ServiceProvider.SamlpNamespace + "LogoutResponse", "_request"), (answer.Name, answer.Attribute("InResponseTo")!.Value));
        Assert.Contains("\"authenticated\":false", await browser.GetStringAsync("/api/v1/auth/status"));
        Assert.Contains("\"authenticated\":true", await other.GetStringAsync("/api/v1/auth/status"));
        var audited = (await _factory.Services.GetRequiredService<IAuditAndCaseStore>().GetAuditEntriesAsync(5)).First(a => a.Actor == "identity-provider");
        Assert.Equal("saml.slo.completed", audited.Action);
    }

    [Theory]
    [InlineData("https://other.example/", null)]
    [InlineData(IdentityProvider, "_00000000000000000000000000000000")]
    [InlineData(IdentityProvider, "ana@contoso.example")]
    [InlineData(IdentityProvider, "")]
    public async Task RequestToSignOut_OfSomeoneWhoDoesNotKnowTheSession_DoesNothing(string issuer, string? index)
    {
        using var browser = Browser();
        using var attacker = Browser();
        var known = $"_{Guid.NewGuid():N}";
        using var signedIn = await PostResponseAsync(browser, await StartAsync(browser), sessionIndex: known);

        using var response = await SendLogoutRequestAsync(attacker, issuer, index ?? known, isForm: false);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("\"authenticated\":true", await browser.GetStringAsync("/api/v1/auth/status"));
        if (index is "")
        {
            // The user must not read there that everything has ended
            Assert.EndsWith("status:Requester", Decode(response.Headers.Location!, "SAMLResponse").Descendants(Saml2ServiceProvider.SamlpNamespace + "StatusCode").Single().Attribute("Value")!.Value);
        }
    }

    [Fact]
    public async Task IndexThatIsTheNameOfTheUser_IsNotUsed()
    {
        using var browser = Browser();
        using var attacker = Browser();
        using var signedIn = await PostResponseAsync(browser, await StartAsync(browser), sessionIndex: "ana@contoso.example");

        using var response = await SendLogoutRequestAsync(attacker, IdentityProvider, "ana@contoso.example", isForm: false);

        Assert.Contains("\"authenticated\":true", await browser.GetStringAsync("/api/v1/auth/status"));
        Assert.EndsWith("status:Requester", Decode(response.Headers.Location!, "SAMLResponse").Descendants(Saml2ServiceProvider.SamlpNamespace + "StatusCode").Single().Attribute("Value")!.Value);
    }

    /// <summary>Entra ID uses the number of the assertion for the session, and everybody who signs in can read the ledger.</summary>
    [Fact]
    public async Task Ledger_DoesNotTellHowToEndASession()
    {
        using var browser = Browser();
        var index = $"_{Guid.NewGuid():N}";
        using var signedIn = await PostResponseAsync(browser, await StartAsync(browser), sessionIndex: index, assertionId: index);
        var store = _factory.Services.GetRequiredService<IAuditAndCaseStore>();

        Assert.DoesNotContain(await store.GetAuditEntriesAsync(50), e => $"{e.ResourceId} {e.DetailsJson}".Contains(index, StringComparison.Ordinal));

        // However often the identity provider asks, the session ends once
        await Task.WhenAll(Enumerable.Range(0, 8).Select(async _ => (await SendLogoutRequestAsync(Browser(), IdentityProvider, index, isForm: false)).Dispose()));
        var ended = (await store.GetAuditEntriesAsync(100)).Where(e => e.Actor == "identity-provider").GroupBy(e => e.ResourceId).ToList();
        Assert.All(ended, session => Assert.Single(session));
        Assert.Contains("\"authenticated\":false", await browser.GetStringAsync("/api/v1/auth/status"));
    }

    [Theory]
    [InlineData("/saml/slo")]
    [InlineData("/saml/acs")]
    public async Task DamagedForm_IsRefused(string path)
    {
        using var browser = Browser();
        using var fields = await browser.PostAsync(path, new FormUrlEncodedContent(Enumerable.Range(0, 3000).Select(i => KeyValuePair.Create($"a{i}", "b"))));
        using var broken = new ByteArrayContent("--x\r\nbroken"u8.ToArray());
        broken.Headers.TryAddWithoutValidation("Content-Type", "multipart/form-data; boundary=x");
        using var body = await browser.PostAsync(path, broken);

        Assert.Equal([HttpStatusCode.BadRequest, HttpStatusCode.BadRequest], new[] { fields.StatusCode, body.StatusCode });
    }

    /// <summary>Anyone can send these. The last one stands for 100 MB of text.</summary>
    [Fact]
    public async Task DamagedRequestToSignOut_IsIgnored()
    {
        using var browser = Browser();
        foreach (var message in new[] { "x", Compress("<a"), Compress("<!DOCTYPE a [<!ENTITY b 'c'>]><a>&b;</a>"), Compress($"<p:LogoutRequest xmlns:p='{Saml2ServiceProvider.SamlpNamespace}' ID='a'>{new string(' ', 60_000_000)}") })
        {
            using var response = await browser.GetAsync($"/saml/slo?SAMLRequest={Uri.EscapeDataString(message)}");
            Assert.Equal((HttpStatusCode.Redirect, "/"), (response.StatusCode, response.Headers.Location!.ToString()));
        }
    }

    private static Task<HttpResponseMessage> SendLogoutRequestAsync(HttpClient browser, string issuer, string index, bool isForm)
    {
        var xml = $"<p:LogoutRequest xmlns:p=\"{Saml2ServiceProvider.SamlpNamespace}\" ID=\"_request\" Version=\"2.0\"><Issuer xmlns=\"{Saml2ServiceProvider.SamlNamespace}\">{issuer}</Issuer><NameID xmlns=\"{Saml2ServiceProvider.SamlNamespace}\">ana@contoso.example</NameID><p:SessionIndex>{index}</p:SessionIndex></p:LogoutRequest>";
        return isForm
            ? browser.PostAsync("/saml/slo", new FormUrlEncodedContent([new("SAMLRequest", Convert.ToBase64String(Encoding.UTF8.GetBytes(xml))), new("RelayState", "state 1")]))
            : browser.GetAsync($"/saml/slo?SAMLRequest={Uri.EscapeDataString(Compress(xml))}&RelayState=state%201");
    }

    private static string Compress(string xml)
    {
        using var output = new MemoryStream();
        using (var deflate = new DeflateStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            deflate.Write(Encoding.UTF8.GetBytes(xml));
        }

        return Convert.ToBase64String(output.ToArray());
    }

    private static XElement Decode(Uri address, string parameter)
    {
        using var inflated = new DeflateStream(new MemoryStream(Convert.FromBase64String(HttpUtility.ParseQueryString(address.Query)[parameter]!)), CompressionMode.Decompress);
        return XElement.Load(inflated);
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

    private async Task<HttpResponseMessage> PostResponseAsync(
        HttpClient browser,
        string requestId,
        string relayState = "/",
        string method = "urn:oasis:names:tc:SAML:2.0:cm:bearer",
        bool withRecipient = true,
        bool assertionNamesRequest = true,
        bool likeKeycloak = false,
        string? sessionIndex = null,
        string? assertionId = null,
        string name = "ana@contoso.example",
        string[]? roles = null,
        string? mail = null,
        string[]? upns = null,
        Func<Task>? beforePost = null)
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
            new XAttribute("ID", assertionId ?? $"_a{Guid.NewGuid():N}"),
            new XAttribute("Version", "2.0"),
            new XAttribute("IssueInstant", At(0)),
            new XElement(saml + "Issuer", IdentityProvider),
            new XElement(
                saml + "Subject",
                new XElement(saml + "NameID", name),
                new XElement(saml + "SubjectConfirmation", new XAttribute("Method", method), confirmation)),
            new XElement(
                saml + "Conditions",
                new XAttribute("NotBefore", At(-1)),
                new XAttribute("NotOnOrAfter", At(5)),
                new XElement(saml + "AudienceRestriction", new XElement(saml + "Audience", $"{Portal}/saml/metadata"))),
            new XElement(saml + "AuthnStatement", new XAttribute("AuthnInstant", At(0)), sessionIndex is null ? null : new XAttribute("SessionIndex", sessionIndex)),
            new XElement(
                saml + "AttributeStatement",
                new XElement(
                    saml + "Attribute",
                    new XAttribute("Name", "roles"),
                    (roles ?? [NineLivesRoles.SocAnalyst]).Select(role => new XElement(saml + "AttributeValue", $"NineLives.{role}"))),
                mail is null ? null : new XElement(saml + "Attribute", new XAttribute("Name", "mail"), new XElement(saml + "AttributeValue", mail)),
                upns is null ? null : new XElement(saml + "Attribute", new XAttribute("Name", "upn"),
                    upns.Select(value => new XElement(saml + "AttributeValue", value)))));
        XmlDsigVerifier.SignElement(assertion, _factory.Certificate);

        var response = new XElement(
            samlp + "Response",
            new XAttribute("ID", $"_r{Guid.NewGuid():N}"),
            new XAttribute("InResponseTo", requestId),
            new XAttribute("Destination", $"{Portal}/saml/acs"),
            new XElement(samlp + "Status", new XElement(samlp + "StatusCode", new XAttribute("Value", "urn:oasis:names:tc:SAML:2.0:status:Success"))),
            assertion);
        if (beforePost is not null) await beforePost();
        return await browser.PostAsync("/saml/acs", new FormUrlEncodedContent(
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
                ["Saml2:IdpSloUrl"] = $"{IdentityProvider}slo?tenant=1",
                ["Saml2:IdpSigningCertificatesPem:0"] = Certificate.ExportCertificatePem(),
                ["Saml2:RequireMappedRole"] = "true"
            }));
        }
    }
}
