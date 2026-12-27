using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;
using NineLives.Security.Saml;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Each check of a signature by itself. Several of them stop the same attack, so a test with a whole forged response still passes
/// when one is gone.
/// </summary>
public sealed class XmlDsigVerifierTests
{
    private static readonly XNamespace Ds = XmlDsigVerifier.DsNamespace;
    private static readonly XNamespace Saml = Saml2ServiceProvider.SamlNamespace;

    private static readonly X509Certificate2 Trusted = CreateRsa("CN=trusted");
    private static readonly X509Certificate2 Other = CreateRsa("CN=other");

    public static TheoryData<string, string> Tampering => new()
    {
        { "no signature", "does not contain a direct ds:Signature child" },
        { "signature inside of a child", "does not contain a direct ds:Signature child" },
        { "two signatures", "contains multiple ds:Signature children" },
        { "no ID", "is missing an ID attribute" },
        { "same ID elsewhere", "duplicate ID attribute '_signed'" },
        { "same ID in small letters before it", "ID '_signed' is bound to an unexpected element" },
        { "ID as xml:id only", "is missing an ID attribute" },
        { "two of another ID", "duplicate ID attribute '_twice'" },
        { "two SignedInfo", "exactly one ds:SignedInfo" },
        { "no SignedInfo", "exactly one ds:SignedInfo" },
        { "two references", "exactly one ds:Reference" },
        { "no reference", "exactly one ds:Reference" },
        { "reference to something else", "does not match target ID '#_signed'" },
        { "reference to the whole document", "ds:Reference URI '' does not match" },
        { "reference to nothing", "ds:Reference URI '<missing>' does not match" },
        { "transform that runs a program", "disallowed XMLDSig transform algorithm 'http://www.w3.org/TR/1999/REC-xslt-19991116'" },
        { "transform without a name", "disallowed XMLDSig transform algorithm '<missing>'" },
        { "no enveloped transform", "missing the required enveloped-signature transform" },
        { "no transforms", "missing the required enveloped-signature transform" },
        { "digest with SHA-1", "weak XMLDSig DigestMethod 'http://www.w3.org/2000/09/xmldsig#sha1'" },
        { "no digest method", "weak XMLDSig DigestMethod '<missing>'" },
        { "no digest", "ds:DigestValue is missing or not valid Base64" },
        { "digest that is no Base64", "ds:DigestValue is missing or not valid Base64" },
        { "beginning of the digest", "digest verification failed" },
        { "another person", "digest verification failed" },
        { "another attribute", "digest verification failed" },
        { "canonicalization that keeps the context", "Unsupported ds:CanonicalizationMethod 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315'" },
        { "no canonicalization", "Unsupported ds:CanonicalizationMethod '<missing>'" },
        { "signature with SHA-1", "weak XMLDSig SignatureMethod 'http://www.w3.org/2000/09/xmldsig#rsa-sha1'" },
        { "signature with a shared secret", "weak XMLDSig SignatureMethod 'http://www.w3.org/2001/04/xmldsig-more#hmac-sha256'" },
        { "no signature value", "ds:SignatureValue is missing or not valid Base64" },
        { "signature value that is no Base64", "ds:SignatureValue is missing or not valid Base64" },
        { "another person with the right digest", "failed against all pinned trusted IdP certificates" },
        { "signature with another key", "failed against all pinned trusted IdP certificates" },
        { "signature for another kind of key", "failed against all pinned trusted IdP certificates" },
        { "changed signature value", "failed against all pinned trusted IdP certificates" }
    };

    [Theory]
    [MemberData(nameof(Tampering))]
    public void SignatureThatWasTamperedWith_IsRefusedForItsReason(string how, string reason)
    {
        var (document, target) = Signed(Trusted);
        Tamper(how, document, target);

        var result = XmlDsigVerifier.VerifyElementSignature(target, [Trusted]);

        Assert.False(result.IsValid);
        Assert.Contains(reason, result.Error, StringComparison.Ordinal);
        Assert.Null(result.MatchedCertificateThumbprint);
    }

    [Fact]
    public void Signature_IsOnlyValidForACertificateThatIsTrusted()
    {
        var (_, target) = Signed(Trusted);

        var valid = XmlDsigVerifier.VerifyElementSignature(target, [Other, Trusted]);

        Assert.Equal((true, null, Trusted.Thumbprint, "_signed"), (valid.IsValid, valid.Error, valid.MatchedCertificateThumbprint, valid.SignedElementId));
        // The response brings its own certificate along, which proves nothing
        Assert.NotNull(target.Descendants(Ds + "X509Certificate").Single());
        Assert.Contains("failed against all", XmlDsigVerifier.VerifyElementSignature(target, [Other]).Error, StringComparison.Ordinal);
        Assert.Contains("No trusted", XmlDsigVerifier.VerifyElementSignature(target, []).Error, StringComparison.Ordinal);
        Assert.Contains("No trusted", XmlDsigVerifier.VerifyElementSignature(target, null!).Error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(XmlDsigVerifier.SignatureRsaSha256, XmlDsigVerifier.DigestSha256, 0)]
    [InlineData(XmlDsigVerifier.SignatureRsaSha384, XmlDsigVerifier.DigestSha384, 0)]
    [InlineData(XmlDsigVerifier.SignatureRsaSha512, XmlDsigVerifier.DigestSha512, 0)]
    [InlineData(XmlDsigVerifier.SignatureEcdsaSha256, XmlDsigVerifier.DigestSha256, 256)]
    [InlineData(XmlDsigVerifier.SignatureEcdsaSha384, XmlDsigVerifier.DigestSha384, 384)]
    [InlineData(null, null, 0)]
    [InlineData(null, null, 256)]
    [InlineData(null, null, 384)]
    public void EveryAlgorithm_Works(string? signature, string? digest, int curve)
    {
        using var certificate = curve == 0 ? CreateRsa("CN=a") : CreateEcdsa(curve);
        var (_, target) = Signed(certificate, signature, digest);

        Assert.Equal((true, null), (XmlDsigVerifier.VerifyElementSignature(target, [certificate]).IsValid, XmlDsigVerifier.VerifyElementSignature(target, [certificate]).Error));
        Assert.False(XmlDsigVerifier.VerifyElementSignature(target, [Trusted]).IsValid);
    }

    /// <summary>A provider may say that comments in the signature count. Then nobody can add or remove one.</summary>
    [Theory]
    [InlineData(ExclusiveXmlCanonicalizer.ExcC14NWithCommentsAlgorithm, false)]
    [InlineData(ExclusiveXmlCanonicalizer.ExcC14NAlgorithm, true)]
    public void CommentInTheSignature_CountsWhenTheProviderSaysSo(string algorithm, bool isValidWithoutIt)
    {
        var (_, target) = Signed(Trusted);
        var signature = target.Element(Ds + "Signature")!;
        var signedInfo = signature.Element(Ds + "SignedInfo")!;
        signedInfo.Element(Ds + "CanonicalizationMethod")!.SetAttributeValue("Algorithm", algorithm);
        signedInfo.AddFirst(new XComment("of the provider"));
        using (var key = Trusted.GetRSAPrivateKey()!)
        {
            var signed = ExclusiveXmlCanonicalizer.Canonicalize(signedInfo, null, excludedElement: null, withComments: algorithm.EndsWith("#WithComments", StringComparison.Ordinal));
            signature.Element(Ds + "SignatureValue")!.Value = Convert.ToBase64String(key.SignData(signed, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }

        Assert.True(XmlDsigVerifier.VerifyElementSignature(target, [Trusted]).IsValid);
        signedInfo.Nodes().OfType<XComment>().Single().Remove();
        Assert.Equal(isValidWithoutIt, XmlDsigVerifier.VerifyElementSignature(target, [Trusted]).IsValid);
    }

    /// <summary>Some providers write the Base64 text in lines.</summary>
    [Fact]
    public void LineBreaksInTheSignature_AreAllowed()
    {
        var (_, target) = Signed(Trusted);
        var value = target.Descendants(Ds + "SignatureValue").Single();
        value.Value = $"\n  {value.Value[..64]}\r\n\t{value.Value[64..]}\n";

        Assert.True(XmlDsigVerifier.VerifyElementSignature(target, [Trusted]).IsValid);
    }

    private static void Tamper(string how, XElement document, XElement target)
    {
        var signature = target.Element(Ds + "Signature")!;
        var signedInfo = signature.Element(Ds + "SignedInfo")!;
        var reference = signedInfo.Element(Ds + "Reference")!;
        var transforms = reference.Element(Ds + "Transforms")!;
        var digest = reference.Element(Ds + "DigestValue")!;
        var name = target.Descendants(Saml + "NameID").Single();
        XAttribute Algorithm(XElement parent, string of) => parent.Element(Ds + of)!.Attribute("Algorithm")!;

        switch (how)
        {
            case "no signature": signature.Remove(); break;
            case "signature inside of a child": signature.Remove(); target.Element(Saml + "Subject")!.Add(signature); break;
            case "two signatures": signature.AddAfterSelf(new XElement(signature)); break;
            case "no ID": target.Attribute("ID")!.Remove(); break;
            case "same ID elsewhere": document.Add(new XElement(Saml + "Assertion", new XAttribute("ID", "_signed"))); break;
            case "same ID in small letters before it": document.AddFirst(new XElement("extension", new XAttribute("id", "_signed"))); break;
            case "ID as xml:id only": target.Attribute("ID")!.Remove(); target.SetAttributeValue(XNamespace.Xml + "id", "_signed"); break;
            case "two of another ID": document.Add(new XElement("a", new XAttribute("ID", "_twice")), new XElement("b", new XAttribute("Id", "_twice"))); break;
            case "two SignedInfo": signedInfo.AddAfterSelf(new XElement(signedInfo)); break;
            case "no SignedInfo": signedInfo.Remove(); break;
            case "two references": reference.AddAfterSelf(new XElement(reference)); break;
            case "no reference": reference.Remove(); break;
            case "reference to something else": reference.SetAttributeValue("URI", "#_other"); break;
            case "reference to the whole document": reference.SetAttributeValue("URI", ""); break;
            case "reference to nothing": reference.Attribute("URI")!.Remove(); break;
            case "transform that runs a program": transforms.Add(new XElement(Ds + "Transform", new XAttribute("Algorithm", "http://www.w3.org/TR/1999/REC-xslt-19991116"))); break;
            case "transform without a name": transforms.Add(new XElement(Ds + "Transform")); break;
            case "no enveloped transform": transforms.Elements().First().Remove(); break;
            case "no transforms": transforms.Remove(); break;
            case "digest with SHA-1": Algorithm(reference, "DigestMethod").Value = "http://www.w3.org/2000/09/xmldsig#sha1"; break;
            case "no digest method": reference.Element(Ds + "DigestMethod")!.Remove(); break;
            case "no digest": digest.Value = " "; break;
            case "digest that is no Base64": digest.Value = "not*base64"; break;
            case "beginning of the digest": digest.Value = Convert.ToBase64String(Convert.FromBase64String(digest.Value)[..8]); break;
            case "another person": name.Value = "admin@contoso.example"; break;
            case "another attribute": target.SetAttributeValue("Version", "3.0"); break;
            case "canonicalization that keeps the context": Algorithm(signedInfo, "CanonicalizationMethod").Value = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"; break;
            case "no canonicalization": signedInfo.Element(Ds + "CanonicalizationMethod")!.Remove(); break;
            case "signature with SHA-1": Algorithm(signedInfo, "SignatureMethod").Value = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"; break;
            case "signature with a shared secret": Algorithm(signedInfo, "SignatureMethod").Value = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"; break;
            case "no signature value": signature.Element(Ds + "SignatureValue")!.Remove(); break;
            case "signature value that is no Base64": signature.Element(Ds + "SignatureValue")!.Value = "not*base64"; break;
            case "another person with the right digest":
                name.Value = "admin@contoso.example";
                digest.Value = Convert.ToBase64String(SHA256.HashData(ExclusiveXmlCanonicalizer.Canonicalize(target, null, excludedElement: signature, withComments: false)));
                break;
            case "signature with another key":
                using (var key = CreateRsa("CN=trusted"))
                {
                    XmlDsigVerifier.SignElement(target, key);
                }

                break;
            case "signature for another kind of key": Algorithm(signedInfo, "SignatureMethod").Value = XmlDsigVerifier.SignatureEcdsaSha256; break;
            case "changed signature value":
                var value = Convert.FromBase64String(signature.Element(Ds + "SignatureValue")!.Value);
                value[^1] ^= 1;
                signature.Element(Ds + "SignatureValue")!.Value = Convert.ToBase64String(value);
                break;
            default: throw new ArgumentOutOfRangeException(nameof(how), how, null);
        }
    }

    private static (XElement Document, XElement Target) Signed(X509Certificate2 certificate, string? signature = null, string? digest = null)
    {
        var document = XElement.Parse($"""
            <samlp:Response xmlns:samlp="{Saml2ServiceProvider.SamlpNamespace}" xmlns:saml="{Saml}" ID="_response"><saml:Assertion ID="_signed" Version="2.0"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>ana@contoso.example</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>
            """, LoadOptions.PreserveWhitespace);
        var target = document.Element(Saml + "Assertion")!;
        XmlDsigVerifier.SignElement(target, certificate, signature, digest);
        return (document, target);
    }

    private static X509Certificate2 CreateRsa(string name)
    {
        using var key = RSA.Create(2048);
        return new CertificateRequest(name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static X509Certificate2 CreateEcdsa(int size)
    {
        using var key = ECDsa.Create(size == 384 ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256);
        return new CertificateRequest("CN=curve", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }
}
