using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;

namespace NineLives.Security.Saml;

public sealed record XmlDsigVerificationResult(
    bool IsValid,
    string? Error = null,
    string? MatchedCertificateThumbprint = null,
    string? SignedElementId = null);

/// <summary>
/// Pure .NET Native AOT XML Digital Signature (XMLDSig) verifier and signer for SAML 2.0.
/// Enforces strong algorithms (rejects SHA-1 by default) and defends against XML Signature Wrapping (XSW).
/// </summary>
public static class XmlDsigVerifier
{
    public static readonly XNamespace DsNamespace = "http://www.w3.org/2000/09/xmldsig#";
    public static readonly XNamespace EcNamespace = "http://www.w3.org/2001/10/xml-exc-c14n#";
    private static readonly XNamespace SamlAssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";

    // Transforms
    public const string EnvelopedSignatureTransform = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

    // Digest algorithms (SHA-1 explicitly excluded)
    public const string DigestSha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
    public const string DigestSha384 = "http://www.w3.org/2001/04/xmldsig-more#sha384";
    public const string DigestSha512 = "http://www.w3.org/2001/04/xmlenc#sha512";

    // Signature algorithms (SHA-1 explicitly excluded)
    public const string SignatureRsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    public const string SignatureRsaSha384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
    public const string SignatureRsaSha512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
    public const string SignatureEcdsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    public const string SignatureEcdsaSha384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";

    /// <summary>
    /// Verifies an enveloped XMLDSig signature directly attached to <paramref name="targetElement"/>
    /// against one or more pinned trusted X.509 certificates.
    /// </summary>
    public static XmlDsigVerificationResult VerifyElementSignature(
        XElement targetElement,
        IReadOnlyList<X509Certificate2> trustedCertificates)
    {
        ArgumentNullException.ThrowIfNull(targetElement);

        if (trustedCertificates is null || trustedCertificates.Count == 0)
        {
            return new XmlDsigVerificationResult(false, "No trusted X.509 signing certificates were provided.");
        }

        // 1. Locate direct ds:Signature child under the target element (XSW defense)
        var directSignatures = targetElement.Elements(DsNamespace + "Signature").ToList();
        if (directSignatures.Count == 0)
        {
            return new XmlDsigVerificationResult(false, "Target element does not contain a direct ds:Signature child.");
        }

        if (directSignatures.Count > 1)
        {
            return new XmlDsigVerificationResult(false, "Target element contains multiple ds:Signature children.");
        }

        var signatureElement = directSignatures[0];

        // 2. Verify target element has an ID attribute and that all IDs in the entire document are strictly unique (XSW defense)
        var targetId = targetElement.Attribute("ID")?.Value;
        if (string.IsNullOrWhiteSpace(targetId))
        {
            return new XmlDsigVerificationResult(false, "Signed target element is missing an ID attribute.");
        }

        var documentRoot = GetDocumentRoot(targetElement);
        if (!ValidateUniqueDocumentIds(documentRoot, targetElement, targetId, out var idError))
        {
            return new XmlDsigVerificationResult(false, idError);
        }

        // 3. Locate ds:SignedInfo and verify single ds:Reference matching "#<targetId>"
        var signedInfos = signatureElement.Elements(DsNamespace + "SignedInfo").ToList();
        if (signedInfos.Count != 1)
        {
            return new XmlDsigVerificationResult(false, "ds:Signature must contain exactly one ds:SignedInfo element.");
        }

        var signedInfo = signedInfos[0];
        var references = signedInfo.Elements(DsNamespace + "Reference").ToList();
        if (references.Count != 1)
        {
            return new XmlDsigVerificationResult(false, "ds:SignedInfo must contain exactly one ds:Reference element.");
        }

        var reference = references[0];
        var referenceUri = reference.Attribute("URI")?.Value;
        var expectedUri = "#" + targetId;
        if (!string.Equals(referenceUri, expectedUri, StringComparison.Ordinal))
        {
            return new XmlDsigVerificationResult(
                false,
                $"XML Signature Wrapping detected: ds:Reference URI '{referenceUri ?? "<missing>"}' does not match target ID '{expectedUri}'.");
        }

        // 4. Validate ds:Transforms
        var hasEnvelopedTransform = false;
        var referenceWithComments = false;
        HashSet<string>? referenceInclusivePrefixes = null;

        var transformsElement = reference.Element(DsNamespace + "Transforms");
        if (transformsElement is not null)
        {
            foreach (var transform in transformsElement.Elements(DsNamespace + "Transform"))
            {
                var alg = transform.Attribute("Algorithm")?.Value;
                if (string.Equals(alg, EnvelopedSignatureTransform, StringComparison.Ordinal))
                {
                    hasEnvelopedTransform = true;
                }
                else if (string.Equals(alg, ExclusiveXmlCanonicalizer.ExcC14NAlgorithm, StringComparison.Ordinal))
                {
                    referenceWithComments = false;
                    referenceInclusivePrefixes = ReadInclusivePrefixes(transform);
                }
                else if (string.Equals(alg, ExclusiveXmlCanonicalizer.ExcC14NWithCommentsAlgorithm, StringComparison.Ordinal))
                {
                    referenceWithComments = true;
                    referenceInclusivePrefixes = ReadInclusivePrefixes(transform);
                }
                else
                {
                    return new XmlDsigVerificationResult(
                        false,
                        $"Unsupported or disallowed XMLDSig transform algorithm '{alg ?? "<missing>"}'.");
                }
            }
        }

        if (!hasEnvelopedTransform)
        {
            return new XmlDsigVerificationResult(
                false,
                "ds:Reference is missing the required enveloped-signature transform.");
        }

        // 5. Validate DigestMethod (rejects SHA-1 and unknown algorithms)
        var digestAlgorithm = reference.Element(DsNamespace + "DigestMethod")?.Attribute("Algorithm")?.Value;
        if (!TryResolveDigestAlgorithm(digestAlgorithm, out var digestHashName))
        {
            return new XmlDsigVerificationResult(
                false,
                $"Unsupported or weak XMLDSig DigestMethod '{digestAlgorithm ?? "<missing>"}'.");
        }

        // 6. Compute digest over canonicalized target element WITHOUT its direct ds:Signature
        var canonicalTargetBytes = ExclusiveXmlCanonicalizer.Canonicalize(
            targetElement,
            referenceInclusivePrefixes,
            excludedElement: signatureElement,
            withComments: referenceWithComments);

        var computedDigest = ComputeHash(digestHashName, canonicalTargetBytes);

        var digestValueText = reference.Element(DsNamespace + "DigestValue")?.Value;
        if (!TryDecodeBase64(digestValueText, out var expectedDigest))
        {
            return new XmlDsigVerificationResult(false, "ds:DigestValue is missing or not valid Base64.");
        }

        if (computedDigest.Length != expectedDigest.Length ||
            !CryptographicOperations.FixedTimeEquals(computedDigest, expectedDigest))
        {
            return new XmlDsigVerificationResult(
                false,
                "XMLDSig digest verification failed: target element content does not match ds:DigestValue.");
        }

        // 7. Validate CanonicalizationMethod on ds:SignedInfo
        var c14nElement = signedInfo.Element(DsNamespace + "CanonicalizationMethod");
        var c14nAlgorithm = c14nElement?.Attribute("Algorithm")?.Value;
        bool signedInfoWithComments;
        if (string.Equals(c14nAlgorithm, ExclusiveXmlCanonicalizer.ExcC14NAlgorithm, StringComparison.Ordinal))
        {
            signedInfoWithComments = false;
        }
        else if (string.Equals(c14nAlgorithm, ExclusiveXmlCanonicalizer.ExcC14NWithCommentsAlgorithm, StringComparison.Ordinal))
        {
            signedInfoWithComments = true;
        }
        else
        {
            return new XmlDsigVerificationResult(
                false,
                $"Unsupported ds:CanonicalizationMethod '{c14nAlgorithm ?? "<missing>"}'.");
        }

        var signedInfoInclusivePrefixes = ReadInclusivePrefixes(c14nElement!);

        // 8. Validate SignatureMethod (rejects SHA-1 and unknown algorithms)
        var signatureAlgorithm = signedInfo.Element(DsNamespace + "SignatureMethod")?.Attribute("Algorithm")?.Value;
        if (!TryResolveSignatureAlgorithm(signatureAlgorithm, out var keyType, out var sigHashName))
        {
            return new XmlDsigVerificationResult(
                false,
                $"Unsupported or weak XMLDSig SignatureMethod '{signatureAlgorithm ?? "<missing>"}'.");
        }

        // 9. Canonicalize ds:SignedInfo and verify ds:SignatureValue against pinned trusted IdP certificates
        var canonicalSignedInfoBytes = ExclusiveXmlCanonicalizer.Canonicalize(
            signedInfo,
            signedInfoInclusivePrefixes,
            excludedElement: null,
            withComments: signedInfoWithComments);

        var signatureValueText = signatureElement.Element(DsNamespace + "SignatureValue")?.Value;
        if (!TryDecodeBase64(signatureValueText, out var signatureBytes))
        {
            return new XmlDsigVerificationResult(false, "ds:SignatureValue is missing or not valid Base64.");
        }

        foreach (var cert in trustedCertificates)
        {
            if (VerifySignatureWithCertificate(cert, keyType, sigHashName, canonicalSignedInfoBytes, signatureBytes))
            {
                return new XmlDsigVerificationResult(
                    IsValid: true,
                    Error: null,
                    MatchedCertificateThumbprint: cert.Thumbprint,
                    SignedElementId: targetId);
            }
        }

        return new XmlDsigVerificationResult(
            false,
            "XMLDSig signature verification failed against all pinned trusted IdP certificates.");
    }

    /// <summary>
    /// Signs an <see cref="XElement"/> (such as a SAML Response or Assertion) in-place with an enveloped
    /// standards-compliant XMLDSig signature using RSA or ECDSA from <paramref name="signingCertificate"/>.
    /// </summary>
    public static XElement SignElement(
        XElement targetElement,
        X509Certificate2 signingCertificate,
        string? signatureAlgorithm = null,
        string? digestAlgorithm = null,
        string? inclusiveNamespacesPrefixList = null)
    {
        ArgumentNullException.ThrowIfNull(targetElement);
        ArgumentNullException.ThrowIfNull(signingCertificate);

        if (!signingCertificate.HasPrivateKey)
        {
            throw new InvalidOperationException("Signing certificate does not contain a private key.");
        }

        var targetId = targetElement.Attribute("ID")?.Value;
        if (string.IsNullOrWhiteSpace(targetId))
        {
            throw new InvalidOperationException("Target element must have a non-empty ID attribute before signing.");
        }

        // Determine default algorithms from key type
        using var rsa = signingCertificate.GetRSAPrivateKey();
        using var ecdsa = rsa is null ? signingCertificate.GetECDsaPrivateKey() : null;

        if (rsa is null && ecdsa is null)
        {
            throw new InvalidOperationException("Signing certificate must have an RSA or ECDSA private key.");
        }

        signatureAlgorithm ??= rsa is not null
            ? SignatureRsaSha256
            : (ecdsa!.KeySize >= 384 ? SignatureEcdsaSha384 : SignatureEcdsaSha256);

        digestAlgorithm ??= rsa is not null
            ? DigestSha256
            : (ecdsa!.KeySize >= 384 ? DigestSha384 : DigestSha256);

        if (!TryResolveSignatureAlgorithm(signatureAlgorithm, out var keyType, out var sigHashName))
        {
            throw new ArgumentException($"Unsupported SignatureMethod '{signatureAlgorithm}'.", nameof(signatureAlgorithm));
        }

        if (!TryResolveDigestAlgorithm(digestAlgorithm, out var digestHashName))
        {
            throw new ArgumentException($"Unsupported DigestMethod '{digestAlgorithm}'.", nameof(digestAlgorithm));
        }

        // Remove any existing direct ds:Signature before computing digest
        targetElement.Elements(DsNamespace + "Signature").Remove();

        var inclusivePrefixes = ExclusiveXmlCanonicalizer.ParsePrefixList(inclusiveNamespacesPrefixList);

        // Compute digest over canonicalized target element
        var canonicalTargetBytes = ExclusiveXmlCanonicalizer.Canonicalize(
            targetElement,
            inclusivePrefixes.Count > 0 ? inclusivePrefixes : null,
            excludedElement: null,
            withComments: false);

        var digestBytes = ComputeHash(digestHashName, canonicalTargetBytes);
        var digestBase64 = Convert.ToBase64String(digestBytes);

        // Build ds:Transforms
        var excC14NTransform = new XElement(
            DsNamespace + "Transform",
            new XAttribute("Algorithm", ExclusiveXmlCanonicalizer.ExcC14NAlgorithm));

        if (!string.IsNullOrWhiteSpace(inclusiveNamespacesPrefixList))
        {
            excC14NTransform.Add(new XElement(
                EcNamespace + "InclusiveNamespaces",
                new XAttribute(XNamespace.Xmlns + "ec", EcNamespace.NamespaceName),
                new XAttribute("PrefixList", inclusiveNamespacesPrefixList.Trim())));
        }

        var signedInfo = new XElement(
            DsNamespace + "SignedInfo",
            new XElement(
                DsNamespace + "CanonicalizationMethod",
                new XAttribute("Algorithm", ExclusiveXmlCanonicalizer.ExcC14NAlgorithm)),
            new XElement(
                DsNamespace + "SignatureMethod",
                new XAttribute("Algorithm", signatureAlgorithm)),
            new XElement(
                DsNamespace + "Reference",
                new XAttribute("URI", "#" + targetId),
                new XElement(
                    DsNamespace + "Transforms",
                    new XElement(
                        DsNamespace + "Transform",
                        new XAttribute("Algorithm", EnvelopedSignatureTransform)),
                    excC14NTransform),
                new XElement(
                    DsNamespace + "DigestMethod",
                    new XAttribute("Algorithm", digestAlgorithm)),
                new XElement(DsNamespace + "DigestValue", digestBase64)));

        var signatureValueElement = new XElement(DsNamespace + "SignatureValue");
        var keyInfoElement = new XElement(
            DsNamespace + "KeyInfo",
            new XElement(
                DsNamespace + "X509Data",
                new XElement(
                    DsNamespace + "X509Certificate",
                    Convert.ToBase64String(signingCertificate.RawData))));

        var signatureElement = new XElement(
            DsNamespace + "Signature",
            new XAttribute(XNamespace.Xmlns + "ds", DsNamespace.NamespaceName),
            signedInfo,
            signatureValueElement,
            keyInfoElement);

        // Insert ds:Signature into targetElement in SAML 2.0 schema order (immediately after saml:Issuer if present)
        // BEFORE canonicalizing ds:SignedInfo so ancestor namespace context matches verification identically.
        var issuer = targetElement.Element(SamlAssertionNamespace + "Issuer");
        if (issuer is not null)
        {
            issuer.AddAfterSelf(signatureElement);
        }
        else
        {
            targetElement.AddFirst(signatureElement);
        }

        var canonicalSignedInfoBytes = ExclusiveXmlCanonicalizer.Canonicalize(
            signedInfo,
            inclusiveNamespacesPrefixList: null,
            excludedElement: null,
            withComments: false);

        byte[] signatureBytes;
        if (keyType == SignatureKeyType.Rsa)
        {
            if (rsa is null)
            {
                throw new InvalidOperationException("RSA signature algorithm requested but certificate does not have an RSA key.");
            }

            signatureBytes = rsa.SignData(canonicalSignedInfoBytes, sigHashName, RSASignaturePadding.Pkcs1);
        }
        else
        {
            if (ecdsa is null)
            {
                throw new InvalidOperationException("ECDSA signature algorithm requested but certificate does not have an ECDSA key.");
            }

            signatureBytes = ecdsa.SignData(
                canonicalSignedInfoBytes,
                sigHashName,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        signatureValueElement.Value = Convert.ToBase64String(signatureBytes);
        return signatureElement;
    }

    private static XElement GetDocumentRoot(XElement element)
    {
        var current = element;
        while (current.Parent is not null)
        {
            current = current.Parent;
        }

        return current;
    }

    private static bool ValidateUniqueDocumentIds(
        XElement documentRoot,
        XElement targetElement,
        string targetId,
        out string? error)
    {
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var targetMatches = 0;

        foreach (var el in documentRoot.DescendantsAndSelf())
        {
            foreach (var attr in el.Attributes())
            {
                if (attr.IsNamespaceDeclaration)
                {
                    continue;
                }

                // Check all common XML ID attribute casings (ID, Id, id, xml:id)
                var localName = attr.Name.LocalName;
                if (!string.Equals(localName, "ID", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var val = attr.Value;
                if (string.IsNullOrWhiteSpace(val))
                {
                    continue;
                }

                if (!seenIds.Add(val))
                {
                    error = $"XML Signature Wrapping detected: duplicate ID attribute '{val}' found in XML document.";
                    return false;
                }

                if (string.Equals(val, targetId, StringComparison.Ordinal))
                {
                    if (!ReferenceEquals(el, targetElement))
                    {
                        error = $"XML Signature Wrapping detected: ID '{targetId}' is bound to an unexpected element.";
                        return false;
                    }

                    targetMatches++;
                }
            }
        }

        if (targetMatches != 1)
        {
            error = $"Target ID '{targetId}' could not be uniquely resolved in the XML document.";
            return false;
        }

        error = null;
        return true;
    }

    private static HashSet<string>? ReadInclusivePrefixes(XElement parentElement)
    {
        var inclusiveEl = parentElement.Element(EcNamespace + "InclusiveNamespaces");
        var prefixList = inclusiveEl?.Attribute("PrefixList")?.Value;
        return string.IsNullOrWhiteSpace(prefixList)
            ? null
            : ExclusiveXmlCanonicalizer.ParsePrefixList(prefixList);
    }

    private static bool TryResolveDigestAlgorithm(string? algorithm, out HashAlgorithmName hashName)
    {
        switch (algorithm)
        {
            case DigestSha256:
                hashName = HashAlgorithmName.SHA256;
                return true;
            case DigestSha384:
                hashName = HashAlgorithmName.SHA384;
                return true;
            case DigestSha512:
                hashName = HashAlgorithmName.SHA512;
                return true;
            default:
                hashName = default;
                return false;
        }
    }

    private static bool TryResolveSignatureAlgorithm(
        string? algorithm,
        out SignatureKeyType keyType,
        out HashAlgorithmName hashName)
    {
        switch (algorithm)
        {
            case SignatureRsaSha256:
                keyType = SignatureKeyType.Rsa;
                hashName = HashAlgorithmName.SHA256;
                return true;
            case SignatureRsaSha384:
                keyType = SignatureKeyType.Rsa;
                hashName = HashAlgorithmName.SHA384;
                return true;
            case SignatureRsaSha512:
                keyType = SignatureKeyType.Rsa;
                hashName = HashAlgorithmName.SHA512;
                return true;
            case SignatureEcdsaSha256:
                keyType = SignatureKeyType.Ecdsa;
                hashName = HashAlgorithmName.SHA256;
                return true;
            case SignatureEcdsaSha384:
                keyType = SignatureKeyType.Ecdsa;
                hashName = HashAlgorithmName.SHA384;
                return true;
            default:
                keyType = default;
                hashName = default;
                return false;
        }
    }

    private static byte[] ComputeHash(HashAlgorithmName hashName, ReadOnlySpan<byte> data)
    {
        if (hashName == HashAlgorithmName.SHA256)
        {
            return SHA256.HashData(data);
        }

        if (hashName == HashAlgorithmName.SHA384)
        {
            return SHA384.HashData(data);
        }

        if (hashName == HashAlgorithmName.SHA512)
        {
            return SHA512.HashData(data);
        }

        throw new NotSupportedException($"Unsupported hash algorithm '{hashName.Name}'.");
    }

    private static bool VerifySignatureWithCertificate(
        X509Certificate2 cert,
        SignatureKeyType keyType,
        HashAlgorithmName hashName,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature)
    {
        try
        {
            if (keyType == SignatureKeyType.Rsa)
            {
                using var rsa = cert.GetRSAPublicKey();
                return rsa is not null && rsa.VerifyData(data, signature, hashName, RSASignaturePadding.Pkcs1);
            }

            using var ecdsa = cert.GetECDsaPublicKey();
            return ecdsa is not null &&
                   ecdsa.VerifyData(data, signature, hashName, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool TryDecodeBase64(string? text, out byte[] bytes)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            bytes = [];
            return false;
        }

        // Strip whitespace (XMLDSig base64 values often contain line breaks)
        var cleaned = string.Create(text.Length, text, static (span, src) =>
        {
            var idx = 0;
            foreach (var ch in src)
            {
                if (!char.IsWhiteSpace(ch))
                {
                    span[idx++] = ch;
                }
            }

            if (idx < span.Length)
            {
                span[idx..].Fill('\0');
            }
        }).TrimEnd('\0');

        try
        {
            bytes = Convert.FromBase64String(cleaned);
            return bytes.Length > 0;
        }
        catch (FormatException)
        {
            bytes = [];
            return false;
        }
    }

    private enum SignatureKeyType
    {
        Rsa,
        Ecdsa
    }
}
