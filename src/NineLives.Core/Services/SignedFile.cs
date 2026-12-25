using System.Formats.Asn1;
using System.Runtime.InteropServices;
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

    // Signatures of programs and time stamps have a hash value there, which is short
    private static readonly string[] HashTypes = ["1.3.6.1.4.1.311.2.1.4", "1.2.840.113549.1.9.16.1.4"];
    private const int MaxHash = 2048;

    // The longest texts in a certificate are addresses and terms of use
    private const int MaxText = 400;

    private static ReadOnlySpan<byte> SignedDataType => [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];

    private static readonly Asn1Tag Explicit = new(TagClass.ContextSpecific, 0);
    private static readonly Asn1Tag Second = new(TagClass.ContextSpecific, 1);

    public static bool Is(string type) => type is Signature or Certificate;

    /// <summary>
    /// Returns null for anything else, and also when a part is missing, is no part of a signature or follows behind it. Only
    /// what is exactly one is left out of some checks.
    /// </summary>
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
        if (type is null)
        {
            return null;
        }

        try
        {
            AsnDecoder.ReadEncodedValue(content, AsnEncodingRules.BER, out _, out _, out var length);
            if (content.Length - length > maxPadding)
            {
                return null;
            }

            var file = new AsnReader(content[..length].ToArray(), AsnEncodingRules.BER).ReadSequence();
            if (type == Certificate)
            {
                file.ReadSequence();
                file.ReadSequence();
                file.ReadBitString(out _);
            }
            else
            {
                var inside = Open(file, out var signed);
                inside.ReadObjectIdentifier();
                if (inside.HasData)
                {
                    var value = inside.ReadSequence(Explicit);
                    value.ReadEncodedValue();
                    value.ThrowIfNotEmpty();
                    inside.ThrowIfNotEmpty();
                }

                foreach (var tag in new[] { Explicit, Second })
                {
                    if (signed.HasData && signed.PeekTag().HasSameClassAndValue(tag))
                    {
                        signed.ReadSetOf(skipSortOrderValidation: true, tag);
                    }
                }

                signed.ReadSetOf(skipSortOrderValidation: true);
                signed.ThrowIfNotEmpty();
            }

            file.ThrowIfNotEmpty();
            return type;
        }
        catch (AsnContentException)
        {
            // Only begins like one
            return null;
        }
    }

    /// <summary>The file inside a signature, if there is one.</summary>
    public static IEnumerable<(string Name, Func<Stream>? Open)> Read(string fileName, byte[] file)
    {
        const int maxHeaders = 16 * 1024;
        byte[] content;
        try
        {
            var inside = Open(new AsnReader(file, AsnEncodingRules.BER).ReadSequence(), out _);
            var type = inside.ReadObjectIdentifier();
            if (!inside.HasData)
            {
                return [];
            }

            var value = inside.ReadSequence(Explicit);
            if (HashTypes.Contains(type) && value.PeekEncodedValue().Length <= MaxHash)
            {
                return [];
            }

            content = type == DataType ? value.ReadOctetString() : throw new InvalidDataException("The signature is around something that is not known.");
        }
        catch (AsnContentException ex)
        {
            throw new InvalidDataException("The signature is damaged.", ex);
        }

        var start = Encoding.Latin1.GetString(content.AsSpan(0, Math.Min(content.Length, maxHeaders)));
        var name = SignatureName().Replace(fileName, string.Empty);
        return content.Length == 0 ? [] :
            [(MimeHeader().IsMatch(start) ? "signed-message.eml"

                // A phone goes by the name of the file, although it is signed
                : fileName.TrimEnd(' ', '.').EndsWith(".mobileconfig", StringComparison.OrdinalIgnoreCase) ? "signed-profile.mobileconfig"
                : name.Length > 0 && name != fileName && name.Contains('.', StringComparison.Ordinal) ? name : "signed content", ArchiveFiles.InMemory(content))];
    }

    /// <summary>True when there is more text next to the content than any certificate has. It could be a page that some program shows.</summary>
    public static bool HasOtherText(byte[] file, string type)
    {
        var contentStart = 0;
        var contentEnd = 0;
        if (type == Signature)
        {
            try
            {
                var inside = Open(new AsnReader(file, AsnEncodingRules.BER).ReadSequence(), out _);
                inside.ReadObjectIdentifier();
                if (inside.HasData && MemoryMarshal.TryGetArray(inside.ReadSequence(Explicit).PeekEncodedValue(), out var content))
                {
                    // Read as a file of its own
                    (contentStart, contentEnd) = (content.Offset, content.Offset + content.Count);
                }
            }
            catch (AsnContentException)
            {
                return true;
            }
        }

        var run = 0;
        for (var i = 0; i < file.Length; i++)
        {
            i = i == contentStart ? contentEnd : i;
            run = i < file.Length && file[i] is >= 0x20 and <= 0x7E or (byte)'\r' or (byte)'\n' or (byte)'\t' ? run + 1 : 0;
            if (run > MaxText)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns what is signed. The certificates and the signatures follow in the other reader.</summary>
    private static AsnReader Open(AsnReader file, out AsnReader signed)
    {
        file.ReadObjectIdentifier();
        var outer = file.ReadSequence(Explicit);
        signed = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        signed.ReadInteger();
        signed.ReadSetOf(skipSortOrderValidation: true);
        return signed.ReadSequence();
    }

    /// <summary>Without a length, an element ends with a mark.</summary>
    private static int HeaderLength(ReadOnlySpan<byte> element) => 2 + (element[1] > 0x80 && element[1] <= 0x84 ? element[1] - 0x80 : 0);

    [GeneratedRegex(@"\.p7[msbc]$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SignatureName();

    /// <summary>The first of these headers, with others in front of it.</summary>
    [GeneratedRegex(@"^\s{0,10}(?>[A-Za-z][A-Za-z0-9\-]{0,60}[ \t]*:[^\r\n]*\r?\n(?>[ \t][^\r\n]*\r?\n)*){0,100}?(?:Content-[A-Za-z\-]{2,40}|MIME-Version)[ \t]*:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MimeHeader();
}
