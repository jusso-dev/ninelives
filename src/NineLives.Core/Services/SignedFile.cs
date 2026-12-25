using System.Formats.Asn1;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Reads digital signatures (PKCS #7) and certificates. A signature can be next to what it signs, as in most signed
/// emails, or around it. Outlook shows a message inside a signature like any other, and does the same with a signature that
/// nobody trusts, so attackers can use it as a wrapper.
/// </summary>
internal static partial class SignedFile
{
    public const string Signature = "Digital Signature (PKCS #7)";
    public const string Certificate = "Certificate (X.509)";

    private const string DataType = "1.2.840.113549.1.7.1";

    // Signatures of programs and time stamps have a hash value there
    private static readonly string[] OtherTypes = ["1.3.6.1.4.1.311.", "1.2.840.113549.1.9.16.1.4"];

    private static ReadOnlySpan<byte> SignedDataType => [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];

    private static readonly Asn1Tag Explicit = new(TagClass.ContextSpecific, 0);

    public static bool Is(string type) => type is Signature or Certificate;

    /// <summary>Returns null for anything else, and also when there is something behind it.</summary>
    public static string? Detect(ReadOnlySpan<byte> content)
    {
        const int maxPadding = 16;
        if (content.Length < 32 || content[0] != 0x30)
        {
            return null;
        }

        var body = content[HeaderLength(content)..];
        var type = body.StartsWith(SignedDataType) ? Signature
            : body[0] == 0x30 && body[HeaderLength(body)..].StartsWith((ReadOnlySpan<byte>)[0xA0, 3, 2, 1, 2, 2]) ? Certificate
            : null;
        try
        {
            if (type is not null)
            {
                AsnDecoder.ReadEncodedValue(content, AsnEncodingRules.BER, out _, out _, out var length);
                return content.Length - length <= maxPadding ? type : null;
            }
        }
        catch (AsnContentException)
        {
            // Only begins like one
        }

        return null;
    }

    /// <summary>The file inside a signature, if there is one.</summary>
    public static IEnumerable<(string Name, Func<Stream>? Open)> Read(string fileName, byte[] file)
    {
        byte[] content;
        try
        {
            var signed = new AsnReader(file, AsnEncodingRules.BER).ReadSequence();
            signed.ReadObjectIdentifier();
            signed = signed.ReadSequence(Explicit).ReadSequence();
            signed.ReadInteger();
            signed.ReadSetOf(skipSortOrderValidation: true);
            var inside = signed.ReadSequence();
            var type = inside.ReadObjectIdentifier();
            if (!inside.HasData || OtherTypes.Any(t => type.StartsWith(t, StringComparison.Ordinal)))
            {
                return [];
            }

            content = type == DataType ? inside.ReadSequence(Explicit).ReadOctetString() : throw new InvalidDataException("The signature is around something that is not known.");
        }
        catch (AsnContentException ex)
        {
            throw new InvalidDataException("The signature is damaged.", ex);
        }

        var start = Encoding.Latin1.GetString(content.AsSpan(0, Math.Min(content.Length, 200)));
        var name = SignatureName().Replace(fileName, string.Empty);
        return content.Length == 0 ? [] :
            [(MimeHeader().IsMatch(start) ? "signed-message.eml" : name.Length > 0 && name != fileName && name.Contains('.', StringComparison.Ordinal) ? name : "signed content", ArchiveFiles.InMemory(content))];
    }

    /// <summary>Without a length, an element ends with a mark.</summary>
    private static int HeaderLength(ReadOnlySpan<byte> element) => 2 + (element[1] > 0x80 && element[1] <= 0x84 ? element[1] - 0x80 : 0);

    [GeneratedRegex(@"\.p7[msbc]$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SignatureName();

    [GeneratedRegex(@"^\s*(?:Content-[A-Za-z\-]{2,40}|MIME-Version)[ \t]*:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MimeHeader();
}
