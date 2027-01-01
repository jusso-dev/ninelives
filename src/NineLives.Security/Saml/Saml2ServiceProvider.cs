using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Security.Logging;

namespace NineLives.Security.Saml;

/// <summary>
/// Pure .NET 11 Native AOT SAML 2.0 Service Provider implementation.
/// Enforces XXE prohibition, XML Signature Wrapping (XSW) defenses, InResponseTo anti-CSRF validation,
/// assertion replay protection, and strict audience/recipient/time-window checks.
/// </summary>
public sealed class Saml2ServiceProvider : ISaml2ServiceProvider
{
    public static readonly XNamespace SamlpNamespace = "urn:oasis:names:tc:SAML:2.0:protocol";
    public static readonly XNamespace SamlNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";
    public static readonly XNamespace MetadataNamespace = "urn:oasis:names:tc:SAML:2.0:metadata";

    private const string StatusSuccessUri = "urn:oasis:names:tc:SAML:2.0:status:Success";
    private const string HttpPostBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    private const string HttpRedirectBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    private const string NameIdEmailAddress = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    private const string NameIdPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
    private const string BearerConfirmationMethod = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

    private const int MaxXmlCharacters = 512_000;
    private const int MaxBase64InputLength = 700_000;
    private const int MaxCacheEntriesBeforePrune = 2048;

    private static readonly string[] DisplayNameAttributeCandidates =
    [
        "http://schemas.microsoft.com/identity/claims/displayname",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
        "displayName",
        "display_name",
        "cn",
        "name"
    ];

    private static readonly string[] EmailAttributeCandidates =
    [
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
        "mail",
        "email",
        "emailAddress"
    ];

    private static readonly string[] AdditionalSignInNames = ["upn", "userPrincipalName"];

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly IOptions<Saml2Options> _options;
    private readonly ILogger<Saml2ServiceProvider> _logger;
    private readonly TimeProvider _timeProvider;

    // Outstanding AuthnRequest IDs -> ExpiresAtUtc (one-time use for InResponseTo validation)
    private readonly ConcurrentDictionary<string, DateTimeOffset> _pendingRequests = new(StringComparer.Ordinal);

    // Consumed Assertion IDs -> ExpiresAtUtc (blocks assertion replay attacks)
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenAssertionIds = new(StringComparer.Ordinal);

    public Saml2ServiceProvider(
        IOptions<Saml2Options> options,
        ILogger<Saml2ServiceProvider> logger,
        TimeProvider? timeProvider = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public string BuildServiceProviderMetadataXml()
    {
        var opts = _options.Value;

        var entityDescriptor = new XElement(
            MetadataNamespace + "EntityDescriptor",
            new XAttribute(XNamespace.Xmlns + "md", MetadataNamespace.NamespaceName),
            new XAttribute("entityID", opts.EntityId),
            new XElement(
                MetadataNamespace + "SPSSODescriptor",
                new XAttribute("AuthnRequestsSigned", "false"),
                new XAttribute("WantAssertionsSigned", "true"),
                new XAttribute("protocolSupportEnumeration", SamlpNamespace.NamespaceName),
                new XElement(
                    MetadataNamespace + "SingleLogoutService",
                    new XAttribute("Binding", HttpRedirectBinding),
                    new XAttribute("Location", opts.SingleLogoutUrl)),
                new XElement(MetadataNamespace + "NameIDFormat", NameIdEmailAddress),
                new XElement(MetadataNamespace + "NameIDFormat", NameIdPersistent),
                new XElement(
                    MetadataNamespace + "AssertionConsumerService",
                    new XAttribute("Binding", HttpPostBinding),
                    new XAttribute("Location", opts.AssertionConsumerServiceUrl),
                    new XAttribute("index", "0"),
                    new XAttribute("isDefault", "true"))));

        var doc = new XDocument(new XDeclaration("1.0", "utf-8", null), entityDescriptor);
        using var sw = new Utf8StringWriter();
        using (var writer = XmlWriter.Create(sw, new XmlWriterSettings
        {
            Indent = true,
            OmitXmlDeclaration = false,
            Encoding = Utf8NoBom
        }))
        {
            doc.Save(writer);
        }

        return sw.ToString();
    }

    public SamlAuthnRequestResult CreateAuthnRequest(string? relayState = null)
    {
        var opts = _options.Value;
        var now = _timeProvider.GetUtcNow();

        var requestId = "_nl_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var issueInstant = now.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

        var authnRequest = new XElement(
            SamlpNamespace + "AuthnRequest",
            new XAttribute(XNamespace.Xmlns + "samlp", SamlpNamespace.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "saml", SamlNamespace.NamespaceName),
            new XAttribute("ID", requestId),
            new XAttribute("Version", "2.0"),
            new XAttribute("IssueInstant", issueInstant),
            new XAttribute("ProtocolBinding", HttpPostBinding),
            new XAttribute("AssertionConsumerServiceURL", opts.AssertionConsumerServiceUrl));

        if (!string.IsNullOrWhiteSpace(opts.IdpSsoUrl))
        {
            authnRequest.Add(new XAttribute("Destination", opts.IdpSsoUrl));
        }

        authnRequest.Add(
            new XElement(SamlNamespace + "Issuer", opts.EntityId),
            new XElement(
                SamlpNamespace + "NameIDPolicy",
                new XAttribute("Format", NameIdEmailAddress),
                new XAttribute("AllowCreate", "true")));

        var rawXml = authnRequest.ToString(SaveOptions.DisableFormatting);

        // Register request ID for one-time InResponseTo validation
        var ttlMinutes = Math.Max(1, opts.AuthnRequestTtlMinutes);
        PruneIfNeeded(_pendingRequests, now);
        _pendingRequests[requestId] = now.AddMinutes(ttlMinutes);

        var baseUrl = opts.IdpSsoUrl ?? string.Empty;
        SecurityLogMessages.SamlAuthnRequestCreated(_logger, requestId, Redactor.Sanitize(baseUrl));
        return new SamlAuthnRequestResult(requestId, AddressWith(baseUrl, "SAMLRequest", rawXml, relayState), rawXml);
    }

    /// <summary>Puts a message into an address: compressed (raw DEFLATE), in Base64, and escaped.</summary>
    private static string AddressWith(string baseUrl, string parameter, string xml, string? relayState)
    {
        var separator = baseUrl.Contains('?', StringComparison.Ordinal) ? "&" : "?";
        var state = string.IsNullOrWhiteSpace(relayState) ? string.Empty : $"&RelayState={Uri.EscapeDataString(relayState)}";
        return $"{baseUrl}{separator}{parameter}={Uri.EscapeDataString(DeflateAndBase64Encode(xml))}{state}";
    }

    public string? CreateLogoutRequest(AuthenticatedPrincipal principal)
    {
        var opts = _options.Value;
        if (string.IsNullOrWhiteSpace(opts.IdpSloUrl) || principal.AuthMethod != "SAML2")
        {
            return null;
        }

        var name = new XElement(SamlNamespace + "NameID", principal.Subject);
        if (!string.IsNullOrWhiteSpace(principal.NameIdFormat))
        {
            name.Add(new XAttribute("Format", principal.NameIdFormat));
        }

        var request = LogoutMessage("LogoutRequest", opts);
        request.Add(name);
        if (!string.IsNullOrWhiteSpace(principal.IdpSessionIndex))
        {
            request.Add(new XElement(SamlpNamespace + "SessionIndex", principal.IdpSessionIndex));
        }

        return AddressWith(opts.IdpSloUrl, "SAMLRequest", request.ToString(SaveOptions.DisableFormatting), relayState: null);
    }

    public string? CreateLogoutResponse(string requestId, string? relayState, bool isDone)
    {
        const int maxState = 1000;
        var opts = _options.Value;
        if (string.IsNullOrWhiteSpace(opts.IdpSloUrl))
        {
            return null;
        }

        var response = LogoutMessage("LogoutResponse", opts);
        response.SetAttributeValue("InResponseTo", requestId);
        response.Add(new XElement(SamlpNamespace + "Status", new XElement(SamlpNamespace + "StatusCode", new XAttribute("Value", isDone ? StatusSuccessUri : "urn:oasis:names:tc:SAML:2.0:status:Requester"))));
        return AddressWith(opts.IdpSloUrl, "SAMLResponse", response.ToString(SaveOptions.DisableFormatting), relayState?.Length <= maxState ? relayState : null);
    }

    private XElement LogoutMessage(string name, Saml2Options opts) => new(
        SamlpNamespace + name,
        new XAttribute(XNamespace.Xmlns + "samlp", SamlpNamespace.NamespaceName),
        new XAttribute(XNamespace.Xmlns + "saml", SamlNamespace.NamespaceName),
        new XAttribute("ID", "_nl_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16))),
        new XAttribute("Version", "2.0"),
        new XAttribute("IssueInstant", _timeProvider.GetUtcNow().UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)),
        new XAttribute("Destination", opts.IdpSloUrl),
        new XElement(SamlNamespace + "Issuer", opts.EntityId));

    public SamlLogoutRequest? ReadLogoutRequest(string samlRequestBase64, bool isCompressed)
    {
        const int maxInput = 64 * 1024;
        const int maxSessions = 100;
        var opts = _options.Value;
        if (string.IsNullOrWhiteSpace(samlRequestBase64) || samlRequestBase64.Length > maxInput)
        {
            return null;
        }

        try
        {
            using var message = new MemoryStream(Convert.FromBase64String(samlRequestBase64.Trim()), writable: false);
            using var content = isCompressed ? new DeflateStream(message, CompressionMode.Decompress) : (Stream)message;
            using var reader = XmlReader.Create(content, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = maxInput });
            var (id, issuer, name, sessions) = (string.Empty, string.Empty, string.Empty, new List<string>());
            while (reader.Read())
            {
                if (reader.NodeType != XmlNodeType.Element)
                {
                    continue;
                }

                if (reader.Depth == 0)
                {
                    if (reader.LocalName != "LogoutRequest" || reader.NamespaceURI != SamlpNamespace.NamespaceName)
                    {
                        return null;
                    }

                    id = reader.GetAttribute("ID") ?? string.Empty;
                }
                else if (reader.Depth == 1 && reader.LocalName == "Issuer" && reader.NamespaceURI == SamlNamespace.NamespaceName)
                {
                    issuer = ReadText(reader);
                }
                else if (reader.Depth == 1 && reader.LocalName == "NameID" && reader.NamespaceURI == SamlNamespace.NamespaceName)
                {
                    name = ReadText(reader);
                }
                else if (reader.Depth == 1 && reader.LocalName == "SessionIndex" && reader.NamespaceURI == SamlpNamespace.NamespaceName && sessions.Count < maxSessions)
                {
                    sessions.Add(ReadText(reader));
                }
            }

            var isFromProvider = string.IsNullOrWhiteSpace(opts.IdpEntityId) || issuer == opts.IdpEntityId.Trim();
            return id.Length is > 0 and <= 256 && isFromProvider ? new SamlLogoutRequest(id, [.. sessions.Where(index => IsUsableIndex(index) && index != name)]) : null;
        }
        catch (Exception ex) when (ex is FormatException or XmlException or InvalidDataException or IOException)
        {
            return null;
        }

        // Leaves the reader at the end of the element, so that the loop goes on with the next one
        static string ReadText(XmlReader reader)
        {
            var text = new StringBuilder();
            var (depth, isEmpty) = (reader.Depth, reader.IsEmptyElement);
            while (!isEmpty && reader.Read() && reader.Depth > depth)
            {
                text.Append(reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA ? reader.Value : string.Empty);
            }

            return text.ToString().Trim();
        }
    }

    /// <summary>Whoever knows the index of a session can end it, so one that can be guessed is not used.</summary>
    private static bool IsUsableIndex(string? index) => index?.Length is >= 16 and <= 256;

    public SamlAssertionValidationResult ValidateSamlResponse(string samlResponseBase64)
    {
        var opts = _options.Value;
        var now = _timeProvider.GetUtcNow();

        if (string.IsNullOrWhiteSpace(samlResponseBase64))
        {
            return Fail("SAMLResponse payload is empty.");
        }

        if (samlResponseBase64.Length > MaxBase64InputLength)
        {
            return Fail("SAMLResponse payload exceeds maximum permitted size.");
        }

        byte[] xmlBytes;
        try
        {
            xmlBytes = Convert.FromBase64String(samlResponseBase64.Trim());
        }
        catch (FormatException)
        {
            return Fail("SAMLResponse is not valid Base64.");
        }

        // Parse XML with strict XXE and entity-expansion (billion-laughs) protection.
        // PreserveWhitespace is required so canonicalization hashes the exact signed byte representation.
        XDocument doc;
        try
        {
            var readerSettings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaxXmlCharacters,
                MaxCharactersFromEntities = 1024,
                IgnoreComments = false,
                IgnoreProcessingInstructions = true,
                CloseInput = true
            };

            doc = SignedXmlDocument.Load(xmlBytes, readerSettings);
        }
        catch (XmlException ex)
        {
            return Fail($"Invalid or disallowed XML in SAMLResponse: {ex.Message}");
        }

        var responseEl = doc.Root;
        if (responseEl is null || responseEl.Name != SamlpNamespace + "Response")
        {
            return Fail("SAML XML root element must be samlp:Response.");
        }

        // 1. Validate StatusCode == Success
        var statusCode = responseEl
            .Element(SamlpNamespace + "Status")
            ?.Element(SamlpNamespace + "StatusCode")
            ?.Attribute("Value")
            ?.Value;

        if (!string.Equals(statusCode, StatusSuccessUri, StringComparison.Ordinal))
        {
            return Fail($"SAML StatusCode is not Success (received '{statusCode ?? "<missing>"}').");
        }

        // 2. XSW defense: strictly exactly ONE Assertion anywhere in the document, and it MUST be a direct child of Response
        var allAssertions = doc.Descendants(SamlNamespace + "Assertion").ToList();
        if (allAssertions.Count == 0)
        {
            return Fail("SAML Response does not contain a saml:Assertion element.");
        }

        if (allAssertions.Count > 1)
        {
            return Fail("SAML Response contains multiple Assertion elements (rejected as potential XSW attack).");
        }

        var assertionEl = allAssertions[0];
        if (!ReferenceEquals(assertionEl.Parent, responseEl))
        {
            return Fail("SAML Assertion must be a direct child of samlp:Response (rejected as potential XSW attack).");
        }

        // 3. Load pinned trusted IdP X.509 certificates and verify XMLDSig strictly
        var responseHasSignature = responseEl.Elements(XmlDsigVerifier.DsNamespace + "Signature").Any();
        var trustedCerts = LoadTrustedCertificates(opts.IdpSigningCertificatesPem);
        try
        {
            if (trustedCerts.Count == 0)
            {
                return Fail("No trusted IdP signing certificates are configured.");
            }

            var assertionHasSignature = assertionEl.Elements(XmlDsigVerifier.DsNamespace + "Signature").Any();

            if (!responseHasSignature && !assertionHasSignature)
            {
                return Fail("SAML Response and Assertion are both unsigned.");
            }

            if (responseHasSignature)
            {
                var responseSigResult = XmlDsigVerifier.VerifyElementSignature(responseEl, trustedCerts);
                if (!responseSigResult.IsValid)
                {
                    SecurityLogMessages.SamlSignatureVerificationFailed(
                        _logger,
                        "samlp:Response",
                        Redactor.Sanitize(responseSigResult.Error));
                    return Fail(responseSigResult.Error ?? "SAML Response signature verification failed.");
                }
            }

            if (assertionHasSignature)
            {
                var assertionSigResult = XmlDsigVerifier.VerifyElementSignature(assertionEl, trustedCerts);
                if (!assertionSigResult.IsValid)
                {
                    SecurityLogMessages.SamlSignatureVerificationFailed(
                        _logger,
                        "saml:Assertion",
                        Redactor.Sanitize(assertionSigResult.Error));
                    return Fail(assertionSigResult.Error ?? "SAML Assertion signature verification failed.");
                }
            }
        }
        finally
        {
            foreach (var cert in trustedCerts)
            {
                cert.Dispose();
            }
        }

        // 4. Validate Issuer against configured IdpEntityId
        if (!string.IsNullOrWhiteSpace(opts.IdpEntityId))
        {
            var assertionIssuer = assertionEl.Element(SamlNamespace + "Issuer")?.Value.Trim();
            if (!string.Equals(assertionIssuer, opts.IdpEntityId, StringComparison.Ordinal))
            {
                return Fail($"SAML Assertion Issuer '{assertionIssuer ?? "<missing>"}' does not match configured IdpEntityId.");
            }

            var responseIssuer = responseEl.Element(SamlNamespace + "Issuer")?.Value.Trim();
            if (!string.IsNullOrEmpty(responseIssuer) &&
                !string.Equals(responseIssuer, opts.IdpEntityId, StringComparison.Ordinal))
            {
                return Fail($"SAML Response Issuer '{responseIssuer}' does not match configured IdpEntityId.");
            }
        }

        // 5. Validate Response Destination if present
        var destination = responseEl.Attribute("Destination")?.Value;
        if (!string.IsNullOrWhiteSpace(destination) &&
            !string.IsNullOrWhiteSpace(opts.AssertionConsumerServiceUrl) &&
            !string.Equals(destination, opts.AssertionConsumerServiceUrl, StringComparison.OrdinalIgnoreCase))
        {
            return Fail("SAML Response Destination does not match AssertionConsumerServiceUrl.");
        }

        // 6. Validate SubjectConfirmationData (Recipient, NotOnOrAfter, InResponseTo)
        var subjectEl = assertionEl.Element(SamlNamespace + "Subject");
        var subjectConfirmation = subjectEl?
            .Elements(SamlNamespace + "SubjectConfirmation")
            .FirstOrDefault(sc => string.Equals(
                sc.Attribute("Method")?.Value,
                BearerConfirmationMethod,
                StringComparison.Ordinal));
        if (subjectConfirmation is null)
        {
            // Other methods require proof that this browser holds a key, which this service does not check.
            return Fail("SAML Assertion has no bearer SubjectConfirmation.");
        }

        var subjectConfirmationData = subjectConfirmation.Element(SamlNamespace + "SubjectConfirmationData");
        if (string.IsNullOrWhiteSpace(subjectConfirmationData?.Attribute("Recipient")?.Value))
        {
            // Required by the web browser SSO profile. Without it, an assertion issued for another endpoint would do.
            return Fail("SAML SubjectConfirmationData has no Recipient.");
        }

        var clockSkew = TimeSpan.FromSeconds(Math.Max(0, opts.ClockSkewSeconds));

        DateTimeOffset? scNotOnOrAfter = null;
        if (subjectConfirmationData is not null)
        {
            var recipient = subjectConfirmationData.Attribute("Recipient")?.Value;
            if (!string.IsNullOrWhiteSpace(recipient) &&
                !string.IsNullOrWhiteSpace(opts.AssertionConsumerServiceUrl) &&
                !string.Equals(recipient, opts.AssertionConsumerServiceUrl, StringComparison.OrdinalIgnoreCase))
            {
                return Fail("SAML SubjectConfirmationData Recipient does not match AssertionConsumerServiceUrl.");
            }

            var scNotOnOrAfterAttr = subjectConfirmationData.Attribute("NotOnOrAfter")?.Value;
            if (!string.IsNullOrWhiteSpace(scNotOnOrAfterAttr))
            {
                if (!TryParseSamlTimestamp(scNotOnOrAfterAttr, out var parsedScNotOnOrAfter))
                {
                    return Fail("Invalid SubjectConfirmationData NotOnOrAfter timestamp.");
                }

                scNotOnOrAfter = parsedScNotOnOrAfter;
                if (now - clockSkew >= parsedScNotOnOrAfter)
                {
                    return Fail("SAML SubjectConfirmationData has expired (NotOnOrAfter).");
                }
            }
        }

        // 7. Validate Conditions (NotBefore, NotOnOrAfter, AudienceRestriction)
        var conditionsEl = assertionEl.Element(SamlNamespace + "Conditions");
        if (conditionsEl is null)
        {
            return Fail("SAML Assertion is missing required Conditions element.");
        }

        var notBeforeAttr = conditionsEl.Attribute("NotBefore")?.Value;
        if (!string.IsNullOrWhiteSpace(notBeforeAttr))
        {
            if (!TryParseSamlTimestamp(notBeforeAttr, out var notBefore))
            {
                return Fail("Invalid Conditions NotBefore timestamp.");
            }

            if (now + clockSkew < notBefore)
            {
                return Fail("SAML Assertion is not yet valid (NotBefore).");
            }
        }

        DateTimeOffset? conditionsNotOnOrAfter = null;
        var notOnOrAfterAttr = conditionsEl.Attribute("NotOnOrAfter")?.Value;
        if (!string.IsNullOrWhiteSpace(notOnOrAfterAttr))
        {
            if (!TryParseSamlTimestamp(notOnOrAfterAttr, out var notOnOrAfter))
            {
                return Fail("Invalid Conditions NotOnOrAfter timestamp.");
            }

            conditionsNotOnOrAfter = notOnOrAfter;
            if (now - clockSkew >= notOnOrAfter)
            {
                return Fail("SAML Assertion has expired (Conditions NotOnOrAfter).");
            }
        }

        var audiences = conditionsEl
            .Elements(SamlNamespace + "AudienceRestriction")
            .SelectMany(ar => ar.Elements(SamlNamespace + "Audience"))
            .Select(a => a.Value.Trim())
            .Where(v => !string.IsNullOrEmpty(v))
            .ToList();

        if (!audiences.Contains(opts.EntityId, StringComparer.Ordinal))
        {
            return Fail("SAML Assertion AudienceRestriction does not match SP EntityId.");
        }

        // 8. Validate InResponseTo against outstanding AuthnRequest table (one-time use)
        var responseInResponseTo = responseEl.Attribute("InResponseTo")?.Value;
        var scInResponseTo = subjectConfirmationData?.Attribute("InResponseTo")?.Value;

        if (!string.IsNullOrWhiteSpace(responseInResponseTo) &&
            !string.IsNullOrWhiteSpace(scInResponseTo) &&
            !string.Equals(responseInResponseTo, scInResponseTo, StringComparison.Ordinal))
        {
            return Fail("Mismatched InResponseTo values between Response and SubjectConfirmationData.");
        }

        // Only the assertion is covered by its own signature, so anyone could have written the outer value around it.
        var inResponseTo = responseHasSignature && !string.IsNullOrWhiteSpace(responseInResponseTo)
            ? responseInResponseTo
            : scInResponseTo;

        if (string.IsNullOrWhiteSpace(inResponseTo))
        {
            if (!string.IsNullOrWhiteSpace(responseInResponseTo))
            {
                return Fail("SAML Response names a request, but the signed assertion does not.");
            }

            if (!opts.AllowIdpInitiated)
            {
                return Fail("IdP-initiated SAML assertions are disallowed; missing InResponseTo.");
            }
        }
        else
        {
            if (!_pendingRequests.TryRemove(inResponseTo, out var requestExpiry))
            {
                return Fail("SAML InResponseTo does not match any pending AuthnRequest (unknown or already consumed).");
            }

            if (now - clockSkew > requestExpiry)
            {
                return Fail("SAML AuthnRequest referenced by InResponseTo has expired.");
            }
        }

        // 9. Extract Assertion ID and enforce replay cache
        var assertionId = assertionEl.Attribute("ID")?.Value;
        if (string.IsNullOrWhiteSpace(assertionId))
        {
            return Fail("SAML Assertion is missing an ID attribute.");
        }

        // 10. Extract NameID and attributes
        var nameId = subjectEl?.Element(SamlNamespace + "NameID")?.Value.Trim();
        if (string.IsNullOrWhiteSpace(nameId))
        {
            return Fail("SAML Assertion Subject is missing a NameID.");
        }

        var format = subjectEl?.Element(SamlNamespace + "NameID")?.Attribute("Format")?.Value.Trim();
        var sessionIndex = assertionEl.Element(SamlNamespace + "AuthnStatement")?.Attribute("SessionIndex")?.Value.Trim();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { nameId };
        var (displayName, email, rawGroups) = ExtractAttributes(assertionEl, opts.RoleAttributeNames, names);
        var mappedRoles = MapGroupsToRoles(rawGroups, opts.GroupToRoleMap, opts.AppRolePrefix);
        if (mappedRoles.Count == 0)
        {
            if (opts.RequireMappedRole)
            {
                // The signature has been verified, so the name is true
                return Fail(
                    "This account has no NineLives role. Ask an administrator to add it to a NineLives group.",
                    $"{nameId} has no NineLives role. {DescribeMissingRole(rawGroups, assertionEl)}");
            }

            var fallback = CanonicalizeRoleName(opts.DefaultRole) ?? NineLivesRoles.SocViewer;
            mappedRoles.Add(fallback);
        }

        if (MinTimestamp(conditionsNotOnOrAfter, scNotOnOrAfter) is not { } effectiveNotOnOrAfter)
        {
            // Without an expiry the assertion would outlive any bounded replay cache.
            return Fail("SAML Assertion has no NotOnOrAfter expiry.");
        }

        var replayExpiry = effectiveNotOnOrAfter + clockSkew;

        PruneIfNeeded(_seenAssertionIds, now);
        if (!_seenAssertionIds.TryAdd(assertionId, replayExpiry))
        {
            SecurityLogMessages.SamlReplayBlocked(_logger, Redactor.Sanitize(assertionId));
            return Fail("SAML Assertion replay detected.");
        }

        SecurityLogMessages.SamlAssertionValidated(
            _logger,
            Redactor.Sanitize(assertionId),
            Redactor.Sanitize(nameId),
            mappedRoles.Count);

        return new SamlAssertionValidationResult(
            IsValid: true,
            Error: null,
            AssertionId: assertionId,
            InResponseTo: inResponseTo,
            NameId: nameId,
            DisplayName: string.IsNullOrWhiteSpace(displayName) ? nameId : displayName,
            Email: string.IsNullOrWhiteSpace(email) ? nameId : email,
            RawGroups: rawGroups,
            MappedRoles: mappedRoles,
            NotOnOrAfterUtc: effectiveNotOnOrAfter)
        {
            SignInNames = [.. names],
            IssuedAtUtc = TryParseSamlTimestamp(assertionEl.Attribute("IssueInstant")?.Value ?? "", out var issued) ? issued : null,
            NameIdFormat = format?.Length is > 0 and <= 256 ? format : null,
            SessionIndex = IsUsableIndex(sessionIndex) && sessionIndex != nameId && sessionIndex != email ? sessionIndex : null
        };
    }

    /// <summary>With more than 150 groups, Entra ID leaves out all of them and says where to ask instead.</summary>
    private static string DescribeMissingRole(List<string> groups, XElement assertionEl) =>
        assertionEl.Descendants(SamlNamespace + "Attribute").Any(a => a.Attribute("Name")?.Value.Trim().EndsWith("/claims/groups.link", StringComparison.OrdinalIgnoreCase) == true)
            ? "Entra ID has left out its groups, because there are more than 150. Choose \"Groups assigned to the application\" for the group claim, or use app roles."
            : groups.Count == 0
                ? "The identity provider sent no groups or roles for it."
                : $"None of its groups and roles is mapped: {string.Join(", ", groups.Take(10))}{(groups.Count > 10 ? $" and {groups.Count - 10} others" : string.Empty)}";

    private SamlAssertionValidationResult Fail(string reason, string? detail = null)
    {
        SecurityLogMessages.SamlValidationFailed(_logger, Redactor.Sanitize(detail ?? reason, maxLength: 1000));
        return new SamlAssertionValidationResult(
            IsValid: false,
            Error: reason,
            AssertionId: null,
            InResponseTo: null,
            NameId: null,
            DisplayName: null,
            Email: null,
            RawGroups: [],
            MappedRoles: [],
            NotOnOrAfterUtc: null)
        {
            Detail = detail
        };
    }

    private List<X509Certificate2> LoadTrustedCertificates(IReadOnlyList<string> pemCertificates)
    {
        var certs = new List<X509Certificate2>();
        if (pemCertificates is null || pemCertificates.Count == 0)
        {
            return certs;
        }

        foreach (var rawCert in pemCertificates)
        {
            if (string.IsNullOrWhiteSpace(rawCert))
            {
                continue;
            }

            try
            {
                certs.Add(IdpCertificates.Read(rawCert));
            }
            catch (Exception ex) when (IdpCertificates.IsUnreadable(ex))
            {
                SecurityLogMessages.IdpCertificateLoadFailed(_logger, Redactor.Sanitize(ex.Message));
            }
        }

        return certs;
    }

    private static (string? DisplayName, string? Email, List<string> RawGroups) ExtractAttributes(
        XElement assertionEl,
        IReadOnlyList<string> roleAttributeNames, HashSet<string> names)
    {
        string? displayName = null;
        string? email = null;
        var rawGroups = new List<string>();
        var seenGroups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var roleAttrSet = new HashSet<string>(roleAttributeNames ?? [], StringComparer.OrdinalIgnoreCase);

        foreach (var attrStatement in assertionEl.Elements(SamlNamespace + "AttributeStatement"))
        {
            foreach (var attr in attrStatement.Elements(SamlNamespace + "Attribute"))
            {
                var attrName = attr.Attribute("Name")?.Value?.Trim() ?? string.Empty;
                var friendlyName = attr.Attribute("FriendlyName")?.Value?.Trim() ?? string.Empty;

                var values = attr.Elements(SamlNamespace + "AttributeValue")
                    .Select(v => v.Value.Trim())
                    .Where(v => !string.IsNullOrEmpty(v))
                    .ToList();

                if (values.Count == 0)
                {
                    continue;
                }

                if (displayName is null && MatchesAnyCandidate(attrName, friendlyName, DisplayNameAttributeCandidates))
                {
                    displayName = values[0];
                }

                if (MatchesAnyCandidate(attrName, friendlyName, EmailAttributeCandidates))
                {
                    names.UnionWith(values);
                    email ??= values[0];
                }
                else if (MatchesAnyCandidate(attrName, friendlyName, AdditionalSignInNames))
                {
                    // Check aliases without changing the primary account used for existing sessions.
                    names.UnionWith(values);
                }

                if (roleAttrSet.Contains(attrName) || (!string.IsNullOrEmpty(friendlyName) && roleAttrSet.Contains(friendlyName)))
                {
                    foreach (var val in values)
                    {
                        if (seenGroups.Add(val))
                        {
                            rawGroups.Add(val);
                        }
                    }
                }
            }
        }

        return (displayName, email, rawGroups);
    }

    private static List<string> MapGroupsToRoles(
        IReadOnlyList<string> rawGroups,
        IDictionary<string, string>? groupToRoleMap,
        string? appRolePrefix)
    {
        var mapped = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        Dictionary<string, string>? lookup = null;
        if (groupToRoleMap is { Count: > 0 })
        {
            // Build case-insensitive lookup in case caller supplied a default ordinal dictionary
            lookup = new Dictionary<string, string>(groupToRoleMap.Count, StringComparer.OrdinalIgnoreCase);
            foreach (var kvp in groupToRoleMap)
            {
                if (!string.IsNullOrWhiteSpace(kvp.Key) && !string.IsNullOrWhiteSpace(kvp.Value))
                {
                    lookup[kvp.Key.Trim()] = kvp.Value.Trim();
                }
            }
        }

        var normalizedPrefix = string.IsNullOrWhiteSpace(appRolePrefix) ? null : appRolePrefix.Trim();

        foreach (var rawGroup in rawGroups)
        {
            if (string.IsNullOrWhiteSpace(rawGroup))
            {
                continue;
            }

            var trimmed = rawGroup.Trim();
            string? resolvedRole = null;

            // 1. Explicit GroupToRoleMap entry (e.g. Entra ID Security Group GUID or group display name)
            if (lookup is not null && lookup.TryGetValue(trimmed, out var explicitRole))
            {
                resolvedRole = CanonicalizeRoleName(explicitRole);
            }

            // 2. Entra ID App Role with configured AppRolePrefix (e.g. "NineLives.DetonationOperator")
            if (resolvedRole is null &&
                normalizedPrefix is not null &&
                trimmed.StartsWith(normalizedPrefix, StringComparison.OrdinalIgnoreCase) &&
                trimmed.Length > normalizedPrefix.Length)
            {
                resolvedRole = CanonicalizeRoleName(trimmed[normalizedPrefix.Length..]);
            }

            // 3. Direct valid NineLivesRoles value (e.g. "SocAnalyst")
            resolvedRole ??= CanonicalizeRoleName(trimmed);

            if (resolvedRole is not null && seen.Add(resolvedRole))
            {
                mapped.Add(resolvedRole);
            }
        }

        return mapped;
    }

    private static string? CanonicalizeRoleName(string? roleName)
    {
        if (string.IsNullOrWhiteSpace(roleName))
        {
            return null;
        }

        foreach (var knownRole in NineLivesRoles.All)
        {
            if (string.Equals(knownRole, roleName.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return knownRole;
            }
        }

        return null;
    }

    private static bool MatchesAnyCandidate(string attrName, string friendlyName, string[] candidates)
    {
        foreach (var candidate in candidates)
        {
            if (string.Equals(attrName, candidate, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrEmpty(friendlyName) &&
                 string.Equals(friendlyName, candidate, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryParseSamlTimestamp(string value, out DateTimeOffset timestamp)
    {
        return DateTimeOffset.TryParse(
            value.Trim(),
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out timestamp);
    }

    private static DateTimeOffset? MinTimestamp(DateTimeOffset? a, DateTimeOffset? b)
    {
        if (a is null) return b;
        if (b is null) return a;
        return a.Value <= b.Value ? a : b;
    }

    private static string DeflateAndBase64Encode(string xml)
    {
        var utf8Bytes = Utf8NoBom.GetBytes(xml);
        using var output = new MemoryStream();
        using (var deflate = new DeflateStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(utf8Bytes, 0, utf8Bytes.Length);
        }

        return Convert.ToBase64String(output.GetBuffer(), 0, (int)output.Length);
    }

    private static void PruneIfNeeded(ConcurrentDictionary<string, DateTimeOffset> cache, DateTimeOffset now)
    {
        if (cache.Count < MaxCacheEntriesBeforePrune)
        {
            return;
        }

        foreach (var kvp in cache)
        {
            if (kvp.Value <= now)
            {
                cache.TryRemove(kvp.Key, out _);
            }
        }
    }

    private sealed class Utf8StringWriter : StringWriter
    {
        public override Encoding Encoding => Utf8NoBom;
    }
}
