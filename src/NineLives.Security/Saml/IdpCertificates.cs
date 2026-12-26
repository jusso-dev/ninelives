using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NineLives.Security.Saml;

/// <summary>The certificates in <c>Saml2:IdpSigningCertificatesPem</c>, with which the identity provider signs.</summary>
public static class IdpCertificates
{
    /// <summary>Reads PEM or plain Base64. Throws one of the exceptions of <see cref="IsUnreadable"/> for anything else.</summary>
    public static X509Certificate2 Read(string text)
    {
        // .env files and most secret stores carry a PEM on one line with literal "\n" escapes.
        var trimmed = text.Replace("\\n", "\n", StringComparison.Ordinal).Trim();
        return trimmed.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal)
            ? X509Certificate2.CreateFromPem(trimmed)
            : X509CertificateLoader.LoadCertificate(Convert.FromBase64String(trimmed));
    }

    public static bool CanRead(string text)
    {
        try
        {
            using var certificate = Read(text);
            return true;
        }
        catch (Exception ex) when (IsUnreadable(ex))
        {
            return false;
        }
    }

    public static bool IsUnreadable(Exception ex) => ex is CryptographicException or FormatException or ArgumentException;

    /// <summary>
    /// When the last of them ends. Sign-in still works then, because the certificate is pinned, but by that day the
    /// identity provider will sign with one that is not in the list.
    /// </summary>
    public static DateTimeOffset? LastExpiryUtc(IEnumerable<string> texts)
    {
        DateTimeOffset? last = null;
        foreach (var text in texts.Where(t => !string.IsNullOrWhiteSpace(t)))
        {
            try
            {
                using var certificate = Read(text);
                var expiry = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
                last = last > expiry ? last : expiry;
            }
            catch (Exception ex) when (IsUnreadable(ex))
            {
                // Reported at the start, and when somebody signs in
            }
        }

        return last;
    }
}
