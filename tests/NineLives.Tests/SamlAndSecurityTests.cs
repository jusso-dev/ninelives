using System.Buffers.Text;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Security.Auth;
using NineLives.Security.Logging;
using NineLives.Security.Saml;
using Xunit;

namespace NineLives.Tests;

public sealed class SamlAndSecurityTests
{
    private const string SpEntityId = "https://ninelives.example.com/saml/metadata";
    private const string SpAcsUrl = "https://ninelives.example.com/saml/acs";
    private const string SpSloUrl = "https://ninelives.example.com/saml/slo";
    private const string IdpEntityId = "https://sts.windows.net/11111111-2222-3333-4444-555555555555/";
    private const string IdpSsoUrl = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/saml2";

    private const string DetonationOperatorGroupGuid = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb";
    private const string SocAnalystGroupGuid = "cccccccc-4444-5555-6666-dddddddddddd";

    // =========================================================================
    // SAML 2.0 Service Provider & Adversarial XMLDSig Tests
    // =========================================================================

    [Fact]
    public void Saml2ServiceProvider_BuildMetadataXml_ProducesValidSpMetadata()
    {
        using var idpCert = CreateSelfSignedIdpCertificate();
        var sp = CreateServiceProvider(idpCert);

        var metadataXml = sp.BuildServiceProviderMetadataXml();
        var doc = XDocument.Parse(metadataXml);

        Assert.NotNull(doc.Root);
        Assert.Equal(Saml2ServiceProvider.MetadataNamespace + "EntityDescriptor", doc.Root!.Name);
        Assert.Equal(SpEntityId, doc.Root.Attribute("entityID")?.Value);

        var spDescriptor = doc.Root.Element(Saml2ServiceProvider.MetadataNamespace + "SPSSODescriptor");
        Assert.NotNull(spDescriptor);
        Assert.Equal("true", spDescriptor!.Attribute("WantAssertionsSigned")?.Value);

        var acs = spDescriptor.Element(Saml2ServiceProvider.MetadataNamespace + "AssertionConsumerService");
        Assert.NotNull(acs);
        Assert.Equal(SpAcsUrl, acs!.Attribute("Location")?.Value);
        Assert.Equal("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", acs.Attribute("Binding")?.Value);
    }

    [Fact]
    public void Saml2ServiceProvider_CreateAuthnRequest_GeneratesValidDeflatedRedirectUrl()
    {
        using var idpCert = CreateSelfSignedIdpCertificate();
        var sp = CreateServiceProvider(idpCert);

        var result = sp.CreateAuthnRequest(relayState: "/cases");

        Assert.StartsWith("_nl_", result.RequestId);
        Assert.StartsWith(IdpSsoUrl + "?SAMLRequest=", result.RedirectUrl);
        Assert.Contains("&RelayState=%2Fcases", result.RedirectUrl);

        // Extract, URL-decode, Base64-decode, and raw-inflate SAMLRequest
        var uri = new Uri(result.RedirectUrl);
        var queryParts = uri.Query.TrimStart('?').Split('&')
            .Select(p => p.Split('=', 2))
            .ToDictionary(k => k[0], v => Uri.UnescapeDataString(v[1]));

        var compressedBytes = Convert.FromBase64String(queryParts["SAMLRequest"]);
        using var input = new MemoryStream(compressedBytes);
        using var deflate = new DeflateStream(input, CompressionMode.Decompress);
        using var reader = new StreamReader(deflate, Encoding.UTF8);
        var inflatedXml = reader.ReadToEnd();

        Assert.Equal(result.RawXml, inflatedXml);
        var authnDoc = XDocument.Parse(inflatedXml);
        Assert.Equal(Saml2ServiceProvider.SamlpNamespace + "AuthnRequest", authnDoc.Root!.Name);
        Assert.Equal(result.RequestId, authnDoc.Root.Attribute("ID")?.Value);
        Assert.Equal(SpAcsUrl, authnDoc.Root.Attribute("AssertionConsumerServiceURL")?.Value);
    }

    [Fact]
    public void Saml2ServiceProvider_ValidSignedResponse_ValidatesAndMapsEntraGroupGuids()
    {
        using var idpCert = CreateSelfSignedIdpCertificate();
        var sp = CreateServiceProvider(idpCert);
        var authnReq = sp.CreateAuthnRequest();

        var responseEl = BuildSamlResponse(
            inResponseTo: authnReq.RequestId,
            groups: [DetonationOperatorGroupGuid, SocAnalystGroupGuid]);

        var assertionEl = responseEl.Element(Saml2ServiceProvider.SamlNamespace + "Assertion")!;
        XmlDsigVerifier.SignElement(assertionEl, idpCert);

        var samlResponseBase64 = EncodeElementBase64(responseEl);
        var validation = sp.ValidateSamlResponse(samlResponseBase64);

        Assert.True(validation.IsValid, $"Expected valid SAML assertion but got error: {validation.Error}");
        Assert.Null(validation.Error);
        Assert.Equal("analyst@contoso.com", validation.NameId);
        Assert.Equal("Jane Analyst", validation.DisplayName);
        Assert.Equal("analyst@contoso.com", validation.Email);
        Assert.Equal(authnReq.RequestId, validation.InResponseTo);
        Assert.Contains(NineLivesRoles.DetonationOperator, validation.MappedRoles);
        Assert.Contains(NineLivesRoles.SocAnalyst, validation.MappedRoles);
        Assert.Equal(2, validation.MappedRoles.Count);
    }

    [Fact]
    public void Saml2ServiceProvider_AdversarialXsw_RejectsWrappedUnsignedSecondAssertion()
    {
        using var idpCert = CreateSelfSignedIdpCertificate();
        var sp = CreateServiceProvider(idpCert);
        var authnReq = sp.CreateAuthnRequest();

        // Legitimate signed assertion
        var responseEl = BuildSamlResponse(
            inResponseTo: authnReq.RequestId,
            groups: [SocAnalystGroupGuid]);
        var legitimateAssertion = responseEl.Element(Saml2ServiceProvider.SamlNamespace + "Assertion")!;
        XmlDsigVerifier.SignElement(legitimateAssertion, idpCert);

        // XSW attack: inject an unsigned malicious second Assertion claiming PlatformAdmin / attacker identity
        var maliciousAssertion = BuildAssertionElement(
            assertionId: "_evil_" + Guid.NewGuid().ToString("N"),
            issuer: IdpEntityId,
            nameId: "attacker@evil.com",
            displayName: "Attacker Admin",
            email: "attacker@evil.com",
            recipient: SpAcsUrl,
            audience: SpEntityId,
            inResponseTo: authnReq.RequestId,
            notBefore: DateTimeOffset.UtcNow.AddMinutes(-1),
            notOnOrAfter: DateTimeOffset.UtcNow.AddMinutes(5),
            groups: [DetonationOperatorGroupGuid]);

        responseEl.AddFirst(maliciousAssertion);

        var result = sp.ValidateSamlResponse(EncodeElementBase64(responseEl));

        Assert.False(result.IsValid);
        Assert.Contains("XSW", result.Error ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Saml2ServiceProvider_AdversarialXsw_RejectsNestedAssertionNotDirectChildOfResponse()
    {
        using var idpCert = CreateSelfSignedIdpCertificate();
        var sp = CreateServiceProvider(idpCert);
        var authnReq = sp.CreateAuthnRequest();

        var responseEl = BuildSamlResponse(
            inResponseTo: authnReq.RequestId,
            groups: [SocAnalystGroupGuid]);
        var signedAssertion = responseEl.Element(Saml2ServiceProvider.SamlNamespace + "Assertion")!;
        XmlDsigVerifier.SignElement(signedAssertion, idpCert);

        // Move the signed assertion inside samlp:Extensions instead of direct child of samlp:Response
        signedAssertion.Remove();
        responseEl.Add(new XElement(Saml2ServiceProvider.SamlpNamespace + "Extensions", signedAssertion));

        var result = sp.ValidateSamlResponse(EncodeElementBase64(responseEl));

        Assert.False(result.IsValid);
        Assert.Contains("direct child", result.Error ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Saml2ServiceProvider_AdversarialXxe_RejectsDoctypeAndExternalEntity()
    {
        using var idpCert = CreateSelfSignedIdpCertificate();
        var sp = CreateServiceProvider(idpCert);

        const string xxeXml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                            xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                            ID="_resp_xxe" Version="2.0" IssueInstant="2026-12-16T10:00:00Z">
              <samlp:Status>
                <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success" />
              </samlp:Status>
              <saml:Assertion ID="_assert_xxe" Version="2.0" IssueInstant="2026-12-16T10:00:00Z">
                <saml:Issuer>&xxe;</saml:Issuer>
              </saml:Assertion>
            </samlp:Response>
            """;

        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(xxeXml));
        var result = sp.ValidateSamlResponse(encoded);

        Assert.False(result.IsValid);
        Assert.Contains("XML", result.Error ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Saml2ServiceProvider_ReplayAttack_RejectsExactSameSignedResponseSecondTime()
    {
        using var idpCert = CreateSelfSignedIdpCertificate();

        // 1. SP-initiated replay (blocked by one-time InResponseTo consumption)
        var sp = CreateServiceProvider(idpCert);
        var authnReq = sp.CreateAuthnRequest();
        var responseEl = BuildSamlResponse(inResponseTo: authnReq.RequestId, groups: [SocAnalystGroupGuid]);
        XmlDsigVerifier.SignElement(responseEl.Element(Saml2ServiceProvider.SamlNamespace + "Assertion")!, idpCert);
        var encoded = EncodeElementBase64(responseEl);

        var first = sp.ValidateSamlResponse(encoded);
        Assert.True(first.IsValid, first.Error);

        var second = sp.ValidateSamlResponse(encoded);
        Assert.False(second.IsValid);

        // 2. IdP-initiated replay (no InResponseTo) -> specifically caught by _seenAssertionIds replay cache
        var idpInitSp = CreateServiceProvider(idpCert, allowIdpInitiated: true);
        var idpResponseEl = BuildSamlResponse(inResponseTo: null, groups: [SocAnalystGroupGuid]);
        XmlDsigVerifier.SignElement(idpResponseEl.Element(Saml2ServiceProvider.SamlNamespace + "Assertion")!, idpCert);
        var idpEncoded = EncodeElementBase64(idpResponseEl);

        var idpFirst = idpInitSp.ValidateSamlResponse(idpEncoded);
        Assert.True(idpFirst.IsValid, idpFirst.Error);

        var idpReplay = idpInitSp.ValidateSamlResponse(idpEncoded);
        Assert.False(idpReplay.IsValid);
        Assert.Contains("replay", idpReplay.Error ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Saml2ServiceProvider_TamperedAttributeAfterSigning_RejectsResponse()
    {
        using var idpCert = CreateSelfSignedIdpCertificate();
        var sp = CreateServiceProvider(idpCert);
        var authnReq = sp.CreateAuthnRequest();

        var responseEl = BuildSamlResponse(inResponseTo: authnReq.RequestId, groups: [SocAnalystGroupGuid]);
        var assertionEl = responseEl.Element(Saml2ServiceProvider.SamlNamespace + "Assertion")!;
        XmlDsigVerifier.SignElement(assertionEl, idpCert);

        // Mutate a single character in the signed group GUID attribute value
        var groupValueEl = assertionEl
            .Descendants(Saml2ServiceProvider.SamlNamespace + "AttributeValue")
            .First(e => e.Value == SocAnalystGroupGuid);
        groupValueEl.Value = SocAnalystGroupGuid[..^1] + "e";

        var result = sp.ValidateSamlResponse(EncodeElementBase64(responseEl));

        Assert.False(result.IsValid);
        Assert.Contains("digest", result.Error ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Saml2ServiceProvider_ExpiredAssertionBeyondClockSkew_RejectsResponse()
    {
        using var idpCert = CreateSelfSignedIdpCertificate();
        var sp = CreateServiceProvider(idpCert);
        var authnReq = sp.CreateAuthnRequest();

        var now = DateTimeOffset.UtcNow;
        var responseEl = BuildSamlResponse(
            inResponseTo: authnReq.RequestId,
            groups: [SocAnalystGroupGuid],
            notBefore: now.AddMinutes(-30),
            notOnOrAfter: now.AddMinutes(-10)); // Beyond 120s clock skew

        XmlDsigVerifier.SignElement(responseEl.Element(Saml2ServiceProvider.SamlNamespace + "Assertion")!, idpCert);

        var result = sp.ValidateSamlResponse(EncodeElementBase64(responseEl));

        Assert.False(result.IsValid);
        Assert.Contains("expired", result.Error ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Saml2ServiceProvider_WrongAudienceRecipientOrIssuer_RejectsAll()
    {
        using var idpCert = CreateSelfSignedIdpCertificate();
        var sp = CreateServiceProvider(idpCert);

        // Wrong Audience
        var req1 = sp.CreateAuthnRequest();
        var wrongAudience = BuildSamlResponse(inResponseTo: req1.RequestId, audience: "https://other-app.example.com/saml");
        XmlDsigVerifier.SignElement(wrongAudience.Element(Saml2ServiceProvider.SamlNamespace + "Assertion")!, idpCert);
        var res1 = sp.ValidateSamlResponse(EncodeElementBase64(wrongAudience));
        Assert.False(res1.IsValid);
        Assert.Contains("Audience", res1.Error ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // Wrong Recipient
        var req2 = sp.CreateAuthnRequest();
        var wrongRecipient = BuildSamlResponse(inResponseTo: req2.RequestId, recipient: "https://evil.example.com/saml/acs");
        XmlDsigVerifier.SignElement(wrongRecipient.Element(Saml2ServiceProvider.SamlNamespace + "Assertion")!, idpCert);
        var res2 = sp.ValidateSamlResponse(EncodeElementBase64(wrongRecipient));
        Assert.False(res2.IsValid);
        Assert.Contains("Recipient", res2.Error ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // Wrong Issuer
        var req3 = sp.CreateAuthnRequest();
        var wrongIssuer = BuildSamlResponse(inResponseTo: req3.RequestId, issuer: "https://sts.windows.net/99999999-evil/");
        XmlDsigVerifier.SignElement(wrongIssuer.Element(Saml2ServiceProvider.SamlNamespace + "Assertion")!, idpCert);
        var res3 = sp.ValidateSamlResponse(EncodeElementBase64(wrongIssuer));
        Assert.False(res3.IsValid);
        Assert.Contains("Issuer", res3.Error ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    // =========================================================================
    // SessionTokenService (AES-256-GCM) Tests
    // =========================================================================

    [Fact]
    public void SessionTokenService_AesGcmRoundTrip_AndTamperRejection()
    {
        var keyBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        using var tokenService = new SessionTokenService(
            Options.Create(new NineLivesSecurityOptions { SessionEncryptionKeyBase64 = keyBase64 }),
            NullLogger<SessionTokenService>.Instance);

        var now = DateTimeOffset.UtcNow;
        var principal = new AuthenticatedPrincipal(
            Subject: "alice@contoso.com",
            DisplayName: "Alice Operator",
            Email: "alice@contoso.com",
            Roles: [NineLivesRoles.DetonationOperator, NineLivesRoles.SocAnalyst],
            AuthMethod: "SAML2",
            SessionId: "sess-1234567890",
            IssuedAtUtc: now,
            ExpiresAtUtc: now.AddMinutes(30));

        // 1. Session token round-trip
        var sessionToken = tokenService.IssueSessionToken(principal);
        var validated = tokenService.ValidateSessionToken(sessionToken);
        Assert.NotNull(validated);
        Assert.Equal(principal.Subject, validated!.Subject);
        Assert.Equal(principal.Email, validated.Email);
        Assert.Equal(principal.SessionId, validated.SessionId);
        Assert.Equal(principal.Roles, validated.Roles);

        // 2. Tampered session token ciphertext rejected
        var rawSessionBytes = Base64Url.DecodeFromChars(sessionToken);
        rawSessionBytes[^1] ^= 0xFF;
        var tamperedSessionToken = Base64Url.EncodeToString(rawSessionBytes);
        Assert.Null(tokenService.ValidateSessionToken(tamperedSessionToken));

        // 3. Chamber access token round-trip
        var chamberToken = tokenService.IssueChamberAccessToken("chm-abc123", "alice@contoso.com", now.AddMinutes(5));
        Assert.True(tokenService.ValidateChamberAccessToken(chamberToken, "chm-abc123", out var chamberSubject));
        Assert.Equal("alice@contoso.com", chamberSubject);

        // 4. Wrong chamber ID rejected
        Assert.False(tokenService.ValidateChamberAccessToken(chamberToken, "chm-wrong999", out var wrongSub));
        Assert.Null(wrongSub);

        // 5. Tampered chamber token ciphertext rejected
        var rawChamberBytes = Base64Url.DecodeFromChars(chamberToken);
        rawChamberBytes[15] ^= 0x01;
        var tamperedChamberToken = Base64Url.EncodeToString(rawChamberBytes);
        Assert.False(tokenService.ValidateChamberAccessToken(tamperedChamberToken, "chm-abc123", out _));

        // 6. Cross-AAD domain separation (session token cannot validate as chamber token and vice versa)
        Assert.False(tokenService.ValidateChamberAccessToken(sessionToken, "chm-abc123", out _));
        Assert.Null(tokenService.ValidateSessionToken(chamberToken));
    }

    // =========================================================================
    // SentinelHmacValidator Tests
    // =========================================================================

    [Fact]
    public void SentinelHmacValidator_ValidatesTimestampedHmacAndRejectsTamperingOrExpiry()
    {
        var validator = new SentinelHmacValidator(
            Options.Create(new SentinelOptions { WebhookHmacSecret = "super-secret-sentinel-hmac-key-2026" }),
            NullLogger<SentinelHmacValidator>.Instance);

        var body = Encoding.UTF8.GetBytes("{\"incidentId\":\"inc-42\",\"title\":\"Phishing Campaign\"}");
        var nowTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);

        var validSig = validator.ComputeSignature(body, nowTs);
        Assert.StartsWith("sha256=", validSig);
        Assert.True(validator.ValidateSignature(body, validSig, nowTs));

        // Modified body fails
        var modifiedBody = Encoding.UTF8.GetBytes("{\"incidentId\":\"inc-42\",\"title\":\"Tampered Title\"}");
        Assert.False(validator.ValidateSignature(modifiedBody, validSig, nowTs));

        // Expired timestamp (> 5 minutes old) fails even with matching HMAC over that timestamp
        var expiredTs = DateTimeOffset.UtcNow.AddMinutes(-10).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        var expiredSig = validator.ComputeSignature(body, expiredTs);
        Assert.False(validator.ValidateSignature(body, expiredSig, expiredTs));

        // Wrong secret fails
        var wrongSecretValidator = new SentinelHmacValidator(
            Options.Create(new SentinelOptions { WebhookHmacSecret = "wrong-secret-key" }),
            NullLogger<SentinelHmacValidator>.Instance);
        var wrongSecretSig = wrongSecretValidator.ComputeSignature(body, nowTs);
        Assert.False(validator.ValidateSignature(body, wrongSecretSig, nowTs));
    }

    // =========================================================================
    // Redactor.Sanitize Tests
    // =========================================================================

    /// <summary>Parts of a sign-in get into the log before anyone has checked who sent it.</summary>
    [Theory]
    [InlineData("-----BEGIN PRIVATE KEY-----MIIEvQ", "[REDACTED_PEM]")]
    [InlineData("<saml:Assertion ID='x'>secret", "[REDACTED_SAML_XML]")]
    public void Redactor_Sanitize_TakesLittleTimeAndHidesWhatHasNoEnd(string part, string expected)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();

        Assert.Equal($"a {expected}", Redactor.Sanitize($"a {string.Concat(Enumerable.Repeat(part, 200_000))}"));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(1), $"took {clock.Elapsed}");
    }

    [Fact]
    public void Redactor_Sanitize_StripsSecretsTokensPemKeysAndRawSamlXml()
    {
        var sensitiveInput =
            "Header token Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig " +
            "Authorization: Bearer another-secret-token-xyz " +
            "api_key=nl_live_987654321 secret=\"top-secret-value\" password=MyP@ssword123\r\n" +
            "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw\n-----END PRIVATE KEY-----\n" +
            "<samlp:Response ID=\"_r1\"><saml:Assertion ID=\"_a1\">sensitive-claim</saml:Assertion></samlp:Response>";

        var sanitized = Redactor.Sanitize(sensitiveInput, maxLength: 2048);

        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", sanitized);
        Assert.DoesNotContain("another-secret-token-xyz", sanitized);
        Assert.DoesNotContain("nl_live_987654321", sanitized);
        Assert.DoesNotContain("top-secret-value", sanitized);
        Assert.DoesNotContain("MyP@ssword123", sanitized);
        Assert.DoesNotContain("MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw", sanitized);
        Assert.DoesNotContain("sensitive-claim", sanitized);
        Assert.DoesNotContain("\r", sanitized);
        Assert.DoesNotContain("\n", sanitized);

        Assert.Contains("Bearer [REDACTED]", sanitized);
        Assert.Contains("Authorization: [REDACTED]", sanitized);
        Assert.Contains("api_key=[REDACTED]", sanitized);
        Assert.Contains("[REDACTED_PEM]", sanitized);
        Assert.Contains("[REDACTED_SAML_XML]", sanitized);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static X509Certificate2 CreateSelfSignedIdpCertificate()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest(
            "CN=NineLives Test Entra IdP",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        var now = DateTimeOffset.UtcNow;
        return req.CreateSelfSigned(now.AddHours(-1), now.AddHours(24));
    }

    private static Saml2ServiceProvider CreateServiceProvider(
        X509Certificate2 idpCert,
        bool allowIdpInitiated = false)
    {
        var opts = new Saml2Options
        {
            Enabled = true,
            EntityId = SpEntityId,
            AssertionConsumerServiceUrl = SpAcsUrl,
            SingleLogoutUrl = SpSloUrl,
            IdpEntityId = IdpEntityId,
            IdpSsoUrl = IdpSsoUrl,
            IdpSigningCertificatesPem = [idpCert.ExportCertificatePem()],
            ClockSkewSeconds = 120,
            AllowIdpInitiated = allowIdpInitiated,
            GroupToRoleMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [DetonationOperatorGroupGuid] = NineLivesRoles.DetonationOperator,
                [SocAnalystGroupGuid] = NineLivesRoles.SocAnalyst
            },
            DefaultRole = NineLivesRoles.SocViewer
        };

        return new Saml2ServiceProvider(
            Options.Create(opts),
            NullLogger<Saml2ServiceProvider>.Instance);
    }

    private static XElement BuildSamlResponse(
        string? inResponseTo,
        string? issuer = null,
        string? recipient = null,
        string? audience = null,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notOnOrAfter = null,
        IReadOnlyList<string>? groups = null)
    {
        var now = DateTimeOffset.UtcNow;
        var issueInstant = now.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        var effectiveIssuer = issuer ?? IdpEntityId;
        var effectiveRecipient = recipient ?? SpAcsUrl;
        var effectiveAudience = audience ?? SpEntityId;
        var effectiveNotBefore = notBefore ?? now.AddMinutes(-1);
        var effectiveNotOnOrAfter = notOnOrAfter ?? now.AddMinutes(5);

        var responseEl = new XElement(
            Saml2ServiceProvider.SamlpNamespace + "Response",
            new XAttribute(XNamespace.Xmlns + "samlp", Saml2ServiceProvider.SamlpNamespace.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "saml", Saml2ServiceProvider.SamlNamespace.NamespaceName),
            new XAttribute("ID", "_resp_" + Guid.NewGuid().ToString("N")),
            new XAttribute("Version", "2.0"),
            new XAttribute("IssueInstant", issueInstant),
            new XAttribute("Destination", SpAcsUrl));

        if (!string.IsNullOrWhiteSpace(inResponseTo))
        {
            responseEl.Add(new XAttribute("InResponseTo", inResponseTo));
        }

        responseEl.Add(
            new XElement(Saml2ServiceProvider.SamlNamespace + "Issuer", effectiveIssuer),
            new XElement(
                Saml2ServiceProvider.SamlpNamespace + "Status",
                new XElement(
                    Saml2ServiceProvider.SamlpNamespace + "StatusCode",
                    new XAttribute("Value", "urn:oasis:names:tc:SAML:2.0:status:Success"))),
            BuildAssertionElement(
                assertionId: "_assert_" + Guid.NewGuid().ToString("N"),
                issuer: effectiveIssuer,
                nameId: "analyst@contoso.com",
                displayName: "Jane Analyst",
                email: "analyst@contoso.com",
                recipient: effectiveRecipient,
                audience: effectiveAudience,
                inResponseTo: inResponseTo,
                notBefore: effectiveNotBefore,
                notOnOrAfter: effectiveNotOnOrAfter,
                groups: groups ?? [SocAnalystGroupGuid]));

        return responseEl;
    }

    private static XElement BuildAssertionElement(
        string assertionId,
        string issuer,
        string nameId,
        string displayName,
        string email,
        string recipient,
        string audience,
        string? inResponseTo,
        DateTimeOffset notBefore,
        DateTimeOffset notOnOrAfter,
        IReadOnlyList<string> groups)
    {
        var saml = Saml2ServiceProvider.SamlNamespace;
        var issueInstant = DateTimeOffset.UtcNow.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

        var scData = new XElement(
            saml + "SubjectConfirmationData",
            new XAttribute("Recipient", recipient),
            new XAttribute("NotOnOrAfter", notOnOrAfter.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)));

        if (!string.IsNullOrWhiteSpace(inResponseTo))
        {
            scData.Add(new XAttribute("InResponseTo", inResponseTo));
        }

        var groupAttr = new XElement(
            saml + "Attribute",
            new XAttribute("Name", "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"));
        foreach (var g in groups)
        {
            groupAttr.Add(new XElement(saml + "AttributeValue", g));
        }

        return new XElement(
            saml + "Assertion",
            new XAttribute("ID", assertionId),
            new XAttribute("Version", "2.0"),
            new XAttribute("IssueInstant", issueInstant),
            new XElement(saml + "Issuer", issuer),
            new XElement(
                saml + "Subject",
                new XElement(
                    saml + "NameID",
                    new XAttribute("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"),
                    nameId),
                new XElement(
                    saml + "SubjectConfirmation",
                    new XAttribute("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer"),
                    scData)),
            new XElement(
                saml + "Conditions",
                new XAttribute("NotBefore", notBefore.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)),
                new XAttribute("NotOnOrAfter", notOnOrAfter.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)),
                new XElement(
                    saml + "AudienceRestriction",
                    new XElement(saml + "Audience", audience))),
            new XElement(
                saml + "AttributeStatement",
                new XElement(
                    saml + "Attribute",
                    new XAttribute("Name", "http://schemas.microsoft.com/identity/claims/displayname"),
                    new XElement(saml + "AttributeValue", displayName)),
                new XElement(
                    saml + "Attribute",
                    new XAttribute("Name", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"),
                    new XElement(saml + "AttributeValue", email)),
                groupAttr));
    }

    private static string EncodeElementBase64(XElement element)
    {
        var xml = element.ToString(SaveOptions.DisableFormatting);
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(xml));
    }
}
