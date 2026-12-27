using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Security.Saml;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Each check of a sign-in by itself, with the reason for which it refuses. A test that only asks whether a wrong response is
/// refused still passes when another check happens to refuse it.
/// </summary>
public sealed class SamlResponseCheckTests
{
    private const string Here = "https://ninelives.example/saml/acs";
    private const string Service = "https://ninelives.example/saml/metadata";
    private const string Provider = "https://idp.example/";
    private const string Analysts = "cccccccc-4444-5555-6666-dddddddddddd";
    private static readonly XNamespace Samlp = Saml2ServiceProvider.SamlpNamespace;
    private static readonly XNamespace Saml = Saml2ServiceProvider.SamlNamespace;
    private static readonly DateTimeOffset Now = new(2026, 12, 27, 10, 0, 0, TimeSpan.Zero);
    private static readonly X509Certificate2 Trusted = CreateCertificate();
    private static readonly X509Certificate2 Other = CreateCertificate();

    /// <summary>What the provider writes and signs, for example for another service or another day.</summary>
    private static readonly Dictionary<string, (string Reason, Action<Response> Change)> Issued = new()
    {
        ["for another service"] = ("AudienceRestriction does not match", r => r.Conditions.Descendants(Saml + "Audience").Single().Value = "https://another.example"),
        ["for a service with a similar name"] = ("AudienceRestriction does not match", r => r.Conditions.Descendants(Saml + "Audience").Single().Value = Service.ToUpperInvariant()),
        ["for no service in particular"] = ("AudienceRestriction does not match", r => r.Conditions.Elements().Remove()),
        ["for another address"] = ("Recipient does not match", r => r.Confirmation.SetAttributeValue("Recipient", "https://another.example/saml/acs")),
        ["for no address in particular"] = ("has no Recipient", r => r.Confirmation.SetAttributeValue("Recipient", null)),
        ["without a confirmation"] = ("no bearer SubjectConfirmation", r => r.Confirmation.Parent!.Remove()),
        ["without data of the confirmation"] = ("has no Recipient", r => r.Confirmation.Remove()),
        ["for whoever has a key"] = ("no bearer SubjectConfirmation", r => r.Confirmation.Parent!.SetAttributeValue("Method", "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key")),
        ["by another provider"] = ("Assertion Issuer 'https://other.example/' does not match", r => r.Assertion.Element(Saml + "Issuer")!.Value = "https://other.example/"),
        ["by nobody"] = ("Assertion Issuer '<missing>' does not match", r => r.Assertion.Element(Saml + "Issuer")!.Remove()),
        ["until three minutes ago"] = ("has expired (Conditions NotOnOrAfter)", r => r.Conditions.SetAttributeValue("NotOnOrAfter", Time(-3))),
        ["confirmed until three minutes ago"] = ("SubjectConfirmationData has expired", r => r.Confirmation.SetAttributeValue("NotOnOrAfter", Time(-3))),
        ["from three minutes on"] = ("is not yet valid", r => r.Conditions.SetAttributeValue("NotBefore", Time(3))),
        ["until no date"] = ("Invalid Conditions NotOnOrAfter", r => r.Conditions.SetAttributeValue("NotOnOrAfter", "tomorrow")),
        ["from no date"] = ("Invalid Conditions NotBefore", r => r.Conditions.SetAttributeValue("NotBefore", "yesterday")),
        ["confirmed until no date"] = ("Invalid SubjectConfirmationData NotOnOrAfter", r => r.Confirmation.SetAttributeValue("NotOnOrAfter", "tomorrow")),
        ["for ever"] = ("has no NotOnOrAfter expiry", r =>
        {
            r.Conditions.SetAttributeValue("NotOnOrAfter", null);
            r.Confirmation.SetAttributeValue("NotOnOrAfter", null);
        }
        ),
        ["without conditions"] = ("missing required Conditions", r => r.Conditions.Remove()),
        ["for an unknown request"] = ("does not match any pending AuthnRequest", r => r.Answers("_nl_somebody-elses")),
        ["for no request"] = ("IdP-initiated SAML assertions are disallowed", r => r.Answers(null)),
        ["for another request than the envelope says"] = ("Mismatched InResponseTo", r => r.Confirmation.SetAttributeValue("InResponseTo", "_nl_somebody-elses")),
        ["for a request that only the envelope names"] = ("the signed assertion does not", r => r.Confirmation.SetAttributeValue("InResponseTo", null)),
        ["for nobody"] = ("is missing a NameID", r => r.Assertion.Descendants(Saml + "NameID").Remove()),
        ["for an empty name"] = ("is missing a NameID", r => r.Assertion.Descendants(Saml + "NameID").Single().Value = "  "),
        ["for somebody without a role"] = ("has no NineLives role", r => r.Assertion.Descendants(Saml + "AttributeValue").Single().Value = "99999999-0000-0000-0000-000000000000")
    };

    /// <summary>What somebody does to it on the way.</summary>
    private static readonly Dictionary<string, (string Reason, Action<Response> Change)> OnTheWay = new()
    {
        ["the provider said no"] = ("StatusCode is not Success (received 'urn:oasis:names:tc:SAML:2.0:status:Responder')", r => r.Root.Descendants(Samlp + "StatusCode").Single().SetAttributeValue("Value", "urn:oasis:names:tc:SAML:2.0:status:Responder")),
        ["no status"] = ("StatusCode is not Success (received '<missing>')", r => r.Root.Element(Samlp + "Status")!.Remove()),
        ["another kind of message"] = ("root element must be samlp:Response", r => r.Root.Name = Samlp + "LogoutResponse"),
        ["a response of another namespace"] = ("root element must be samlp:Response", r => r.Root.Name = Saml + "Response"),
        ["no assertion"] = ("does not contain a saml:Assertion", r => r.Assertion.Remove()),
        ["a second assertion"] = ("contains multiple Assertion elements", r => r.Root.AddFirst(new XElement(Saml + "Assertion", new XAttribute("ID", "_mine")))),
        ["a second assertion inside of the signature"] = ("contains multiple Assertion elements", r => r.Assertion.Element(XmlDsigVerifier.DsNamespace + "Signature")!.Add(new XElement(XmlDsigVerifier.DsNamespace + "Object", new XElement(Saml + "Assertion", new XAttribute("ID", "_mine"))))),
        ["the assertion in another place"] = ("must be a direct child", r =>
        {
            r.Assertion.Remove();
            r.Root.Add(new XElement(Samlp + "Extensions", r.Assertion));
        }
        ),
        ["no signature"] = ("are both unsigned", r => r.Assertion.Element(XmlDsigVerifier.DsNamespace + "Signature")!.Remove()),
        ["another name"] = ("digest verification failed", r => r.Assertion.Descendants(Saml + "NameID").Single().Value = "admin@contoso.example"),
        ["an element in the name"] = ("digest verification failed", r => r.Assertion.Descendants(Saml + "NameID").Single().ReplaceNodes("ana@contoso.example", new XElement("b"), ".evil.example")),
        ["signed by somebody else"] = ("failed against all pinned trusted IdP certificates", r => XmlDsigVerifier.SignElement(r.Assertion, Other)),
        ["an envelope for another address"] = ("Destination does not match", r => r.Root.SetAttributeValue("Destination", "https://another.example/saml/acs")),
        ["an envelope of another provider"] = ("Response Issuer 'https://other.example/' does not match", r => r.Root.Element(Saml + "Issuer")!.Value = "https://other.example/"),
        ["an envelope for another request"] = ("Mismatched InResponseTo", r => r.Root.SetAttributeValue("InResponseTo", "_nl_somebody-elses")),
        ["an envelope signed by somebody else"] = ("failed against all pinned trusted IdP certificates", r => XmlDsigVerifier.SignElement(r.Root, Other)),
        ["a signed envelope that was changed"] = ("digest verification failed", r =>
        {
            XmlDsigVerifier.SignElement(r.Root, Trusted);
            r.Root.SetAttributeValue("Consent", "yes");
        }
        ),
        ["a changed assertion in an envelope with a good signature"] = ("digest verification failed", r =>
        {
            r.Assertion.Descendants(Saml + "NameID").Single().Value = "admin@contoso.example";
            XmlDsigVerifier.SignElement(r.Root, Trusted);
        }
        ),
        ["an assertion without a number in an envelope with a good signature"] = ("Assertion is missing an ID", r =>
        {
            r.Assertion.Element(XmlDsigVerifier.DsNamespace + "Signature")!.Remove();
            r.Assertion.SetAttributeValue("ID", null);
            XmlDsigVerifier.SignElement(r.Root, Trusted);
        }
        )
    };

    public static TheoryData<string> WhatWasIssued => [.. Issued.Keys];

    public static TheoryData<string> WhatHappenedOnTheWay => [.. OnTheWay.Keys];

    [Theory]
    [MemberData(nameof(WhatWasIssued))]
    public void AssertionThatIsNotMeantForThisSignIn_IsRefusedForItsReason(string which)
    {
        var provider = Create();
        var response = new Response(provider.CreateAuthnRequest().RequestId);
        Issued[which].Change(response);
        XmlDsigVerifier.SignElement(response.Assertion, Trusted);

        AssertRefused(provider.ValidateSamlResponse(response.Encode()), Issued[which].Reason);
    }

    [Theory]
    [MemberData(nameof(WhatHappenedOnTheWay))]
    public void ResponseThatWasChangedOnTheWay_IsRefusedForItsReason(string how)
    {
        var provider = Create();
        var response = new Response(provider.CreateAuthnRequest().RequestId);
        XmlDsigVerifier.SignElement(response.Assertion, Trusted);
        OnTheWay[how].Change(response);

        AssertRefused(provider.ValidateSamlResponse(response.Encode()), OnTheWay[how].Reason);
    }

    [Theory]
    [InlineData("", "payload is empty")]
    [InlineData("  ", "payload is empty")]
    [InlineData("not*base64", "is not valid Base64")]
    [InlineData("bm90IHhtbA==", "Invalid or disallowed XML")]
    public void WhatIsNoResponse_IsRefused(string sent, string reason) => AssertRefused(Create().ValidateSamlResponse(sent), reason);

    [Fact]
    public void ResponseThatIsTooLarge_IsRefusedBeforeItIsRead() => AssertRefused(Create().ValidateSamlResponse(new string('A', 700_004)), "exceeds maximum permitted size");

    /// <summary>The clocks of two servers are never the same. The limits of the exact time are tested on both sides.</summary>
    [Theory]
    [InlineData("NotOnOrAfter", -119, true)]
    [InlineData("NotOnOrAfter", -120, false)]
    [InlineData("NotBefore", 120, true)]
    [InlineData("NotBefore", 121, false)]
    public void ClockThatIsTwoMinutesOff_IsAccepted(string limit, int seconds, bool isAccepted)
    {
        var provider = Create();
        var response = new Response(provider.CreateAuthnRequest().RequestId);
        response.Conditions.SetAttributeValue(limit, At(Now.AddSeconds(seconds)));
        XmlDsigVerifier.SignElement(response.Assertion, Trusted);

        Assert.Equal(isAccepted, provider.ValidateSamlResponse(response.Encode()).IsValid);
    }

    [Fact]
    public void Response_IsGoodOnceAndForAWhile()
    {
        var clock = new Clock();
        var provider = Create(clock: clock);
        var late = new Response(provider.CreateAuthnRequest().RequestId);
        var intime = new Response(provider.CreateAuthnRequest().RequestId);
        XmlDsigVerifier.SignElement(intime.Assertion, Trusted);

        var first = provider.ValidateSamlResponse(intime.Encode());
        Assert.Equal((true, null, "ana@contoso.example"), (first.IsValid, first.Error, first.NameId));
        Assert.Equal([NineLivesRoles.SocAnalyst], first.MappedRoles);
        AssertRefused(provider.ValidateSamlResponse(intime.Encode()), "unknown or already consumed");

        // Somebody left the page of the provider open. A request is good for ten minutes, and two more for the clocks.
        clock.Time = Now.AddMinutes(12).AddSeconds(1);
        late.Conditions.SetAttributeValue("NotOnOrAfter", Time(20));
        late.Confirmation.SetAttributeValue("NotOnOrAfter", Time(20));
        XmlDsigVerifier.SignElement(late.Assertion, Trusted);
        AssertRefused(provider.ValidateSamlResponse(late.Encode()), "referenced by InResponseTo has expired");
    }

    /// <summary>
    /// A comment is not covered by the signature. Other programs read a name only up to there, so that somebody who has the
    /// account of the whole name could sign in as the person in front of the comment.
    /// </summary>
    [Fact]
    public void CommentInTheName_DoesNotMakeItShorter()
    {
        var provider = Create();
        var response = new Response(provider.CreateAuthnRequest().RequestId);
        var name = response.Assertion.Descendants(Saml + "NameID").Single();
        name.Value = "admin@contoso.example.guest.example";
        XmlDsigVerifier.SignElement(response.Assertion, Trusted);
        name.ReplaceNodes("admin@contoso.example", new XComment("x"), ".guest.example");

        var result = provider.ValidateSamlResponse(response.Encode());

        Assert.Equal((true, "admin@contoso.example.guest.example", "admin@contoso.example.guest.example"), (result.IsValid, result.NameId, result.Email));
    }

    [Fact]
    public void ResponseWithoutARequest_IsGoodOnceWhereThatIsAllowed()
    {
        var provider = Create(options => options.AllowIdpInitiated = true);
        var response = new Response(null);
        XmlDsigVerifier.SignElement(response.Assertion, Trusted);

        Assert.True(provider.ValidateSamlResponse(response.Encode()).IsValid);
        AssertRefused(provider.ValidateSamlResponse(response.Encode()), "replay detected");
    }

    /// <summary>A certificate that cannot be read must not turn the check off.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not a certificate")]
    public void WithoutAUsableCertificate_NobodyGetsIn(string? certificate)
    {
        var provider = Create(options => options.IdpSigningCertificatesPem = certificate is null ? [] : [certificate]);
        var response = new Response(provider.CreateAuthnRequest().RequestId);
        XmlDsigVerifier.SignElement(response.Assertion, Trusted);

        AssertRefused(provider.ValidateSamlResponse(response.Encode()), "No trusted IdP signing certificates");
    }

    private static void AssertRefused(SamlAssertionValidationResult result, string reason)
    {
        Assert.False(result.IsValid);
        Assert.Contains(reason, result.Error, StringComparison.Ordinal);
        Assert.Null(result.NameId);
        Assert.Empty(result.MappedRoles);
    }

    private static Saml2ServiceProvider Create(Action<Saml2Options>? change = null, TimeProvider? clock = null)
    {
        var options = new Saml2Options
        {
            EntityId = Service,
            AssertionConsumerServiceUrl = Here,
            IdpEntityId = Provider,
            IdpSsoUrl = "https://idp.example/sso",
            IdpSigningCertificatesPem = [Trusted.ExportCertificatePem()],
            RequireMappedRole = true,
            GroupToRoleMap = new(StringComparer.OrdinalIgnoreCase) { [Analysts] = NineLivesRoles.SocAnalyst }
        };
        change?.Invoke(options);
        return new(Options.Create(options), NullLogger<Saml2ServiceProvider>.Instance, clock ?? new Clock());
    }

    private static string Time(double minutes) => At(Now.AddMinutes(minutes));

    private static string At(DateTimeOffset time) => time.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);

    private static X509Certificate2 CreateCertificate()
    {
        using var key = RSA.Create(2048);
        return new CertificateRequest("CN=idp", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(Now.AddYears(-1), Now.AddYears(10));
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Time { get; set; } = Now;

        public override DateTimeOffset GetUtcNow() => Time;
    }

    private sealed class Response
    {
        public Response(string? request)
        {
            Root = XElement.Parse($"""
                <samlp:Response xmlns:samlp="{Samlp}" xmlns:saml="{Saml}" ID="_response" Version="2.0" Destination="{Here}"><saml:Issuer>{Provider}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_assertion" Version="2.0"><saml:Issuer>{Provider}</saml:Issuer><saml:Subject><saml:NameID>ana@contoso.example</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{Here}" NotOnOrAfter="{Time(5)}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{Time(-1)}" NotOnOrAfter="{Time(5)}"><saml:AudienceRestriction><saml:Audience>{Service}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"><saml:AttributeValue>{Analysts}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>
                """, LoadOptions.PreserveWhitespace);
            Assertion = Root.Element(Saml + "Assertion")!;
            Confirmation = Root.Descendants(Saml + "SubjectConfirmationData").Single();
            Conditions = Root.Descendants(Saml + "Conditions").Single();
            Answers(request);
        }

        public XElement Root { get; }

        public XElement Assertion { get; }

        public XElement Confirmation { get; }

        public XElement Conditions { get; }

        public void Answers(string? request)
        {
            Root.SetAttributeValue("InResponseTo", request);
            Confirmation.SetAttributeValue("InResponseTo", request);
        }

        public string Encode() => Convert.ToBase64String(Encoding.UTF8.GetBytes(Root.ToString(SaveOptions.DisableFormatting)));
    }
}
