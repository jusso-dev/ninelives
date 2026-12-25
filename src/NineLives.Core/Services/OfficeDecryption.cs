using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace NineLives.Core.Services;

/// <summary>
/// Opens Office files that are encrypted with the password that is built into Excel (MS-OFFCRYPTO). Excel tries it before
/// it asks for one, so a workbook with this password opens like any other, while its content is hidden from scanners.
/// </summary>
[SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "The file format prescribes it.")]
[SuppressMessage("Security", "CA5351:Do Not Use Broken Cryptographic Algorithms", Justification = "The file format prescribes it.")]
[SuppressMessage("Security", "CA5358:Review cipher mode usage with cryptography experts", Justification = "The file format prescribes it.")]
internal static class OfficeDecryption
{
    private const int Rc4Algorithm = 0x6801;
    private const int MaxSpinCount = 200_000;
    private const int WorkbookBlock = 1024;
    private const int PackageSegment = 4096;
    private const int AesBlock = 16;

    private const string BuiltIn = "VelvetSweatshop";

    private static IEnumerable<string> Candidates(AnalysisBudget budget) => ArchivePasswords.Candidates(budget).Prepend(BuiltIn);

    /// <summary>
    /// The one that is built into Excel is always tried, so that other files in front cannot use up what there is for passwords.
    /// </summary>
    private static bool Take(AnalysisBudget budget, int rounds, bool isBuiltIn) => isBuiltIn ? budget.BuiltInTriesLeft-- > 0 && !budget.IsOutOfTime : budget.TakeHashRounds(rounds);

    /// <summary>Decrypts the document in an "EncryptedPackage". Returns null when it has another password.</summary>
    /// <param name="password">Null when Excel opens it without asking.</param>
    public static byte[]? DecryptPackage(byte[] info, byte[] package, AnalysisBudget budget, out string? password)
    {
        password = null;
        foreach (var candidate in Candidates(budget))
        {
            if (DecryptPackage(info, package, budget, candidate) is { } document)
            {
                password = candidate == BuiltIn ? null : candidate;
                return document;
            }
        }

        return null;
    }

    private static byte[]? DecryptPackage(byte[] info, byte[] package, AnalysisBudget budget, string password)
    {
        const int sizeLength = 8;
        if (info.Length < 8 || package.Length < sizeLength)
        {
            return null;
        }

        var encrypted = package.AsSpan(sizeLength);
        encrypted = encrypted[..(encrypted.Length / AesBlock * AesBlock)];
        try
        {
            var isAgile = BinaryPrimitives.ReadUInt32LittleEndian(info) == 0x0004_0004;
            var document = isAgile ? DecryptAgile(info.AsSpan(8).ToArray(), encrypted, budget, password) : DecryptStandard(info, encrypted, budget, password);
            var size = BinaryPrimitives.ReadUInt64LittleEndian(package);
            return document?[..(int)Math.Min(size, (ulong)document.Length)];
        }
        catch (Exception ex) when (ex is CryptographicException or XmlException or FormatException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>Decrypts a legacy workbook. Returns null when it has another password.</summary>
    /// <param name="settings">The content of the FILEPASS record.</param>
    /// <param name="records">Where the content of each record begins, how long it is and how much of it is never encrypted.</param>
    /// <param name="foundPassword">Null when Excel opens it without asking.</param>
    public static byte[]? DecryptWorkbook(byte[] workbook, ReadOnlySpan<byte> settings, IEnumerable<(int Start, int Length, int Plain)> records, AnalysisBudget budget, out string? foundPassword)
    {
        const int rc4Settings = 54;
        foundPassword = null;
        if (settings.Length < rc4Settings || BinaryPrimitives.ReadUInt16LittleEndian(settings) != 1)
        {
            return null;
        }

        Func<int, byte[]>? keyOf = null;
        foreach (var candidate in Candidates(budget))
        {
            var password = Encoding.Unicode.GetBytes(candidate);
            keyOf = BinaryPrimitives.ReadUInt32LittleEndian(settings[2..]) == 0x0001_0001
                ? FindRc4Key(settings.Slice(6, 16), settings.Slice(22, 16), settings.Slice(38, 16), password)
                : StandardSettings.Read(settings[2..]) is { Algorithm: Rc4Algorithm } standard ? FindRc4Key(standard, password) : null;
            if (keyOf is not null)
            {
                foundPassword = candidate == BuiltIn ? null : candidate;
                break;
            }
        }

        if (keyOf is null)
        {
            return null;
        }

        // The key changes every kilobyte, and what is not encrypted counts all the same
        var stream = new byte[workbook.Length];
        for (var block = 0; block * WorkbookBlock < stream.Length; block++)
        {
            var part = stream.AsSpan(block * WorkbookBlock, Math.Min(WorkbookBlock, stream.Length - (block * WorkbookBlock)));
            Rc4.Transform(keyOf(block), part).CopyTo(part);
        }

        var decrypted = (byte[])workbook.Clone();
        foreach (var (start, length, plain) in records)
        {
            for (var i = start + plain; i < start + length; i++)
            {
                decrypted[i] ^= stream[i];
            }
        }

        return decrypted;
    }

    /// <summary>The way of Excel 97.</summary>
    private static Func<int, byte[]>? FindRc4Key(ReadOnlySpan<byte> salt, ReadOnlySpan<byte> verifier, ReadOnlySpan<byte> verifierHash, byte[] password)
    {
        var start = MD5.HashData(password)[..5];
        var salted = MD5.HashData([.. Enumerable.Repeat<byte[]>([.. start, .. salt], 16).SelectMany(s => s)])[..5];
        byte[] KeyOf(int block) => MD5.HashData([.. salted, .. BitConverter.GetBytes(block)]);

        var check = Rc4.Transform(KeyOf(0), [.. verifier, .. verifierHash]);
        return MD5.HashData(check.AsSpan(0, 16)).AsSpan().SequenceEqual(check.AsSpan(16)) ? KeyOf : null;
    }

    /// <summary>The way of Excel 2002 and later.</summary>
    private static Func<int, byte[]>? FindRc4Key(StandardSettings settings, byte[] password)
    {
        var start = SHA1.HashData([.. settings.Salt, .. password]);
        byte[] KeyOf(int block)
        {
            var key = SHA1.HashData([.. start, .. BitConverter.GetBytes(block)])[..Math.Clamp(settings.KeyLength, 5, 16)];
            return key.Length == 5 ? [.. key, .. new byte[11]] : key;
        }

        var check = Rc4.Transform(KeyOf(0), [.. settings.Verifier, .. settings.VerifierHash]);
        return SHA1.HashData(check.AsSpan(0, 16)).AsSpan().SequenceEqual(check.AsSpan(16, 20)) ? KeyOf : null;
    }

    /// <summary>The way of Office 2007.</summary>
    private static byte[]? DecryptStandard(ReadOnlySpan<byte> info, ReadOnlySpan<byte> encrypted, AnalysisBudget budget, string text)
    {
        const int spinCount = 50_000;
        if (StandardSettings.Read(info) is not { Algorithm: 0x660E or 0x660F or 0x6610, KeyLength: 16 or 24 or 32 } settings || !Take(budget, spinCount, text == BuiltIn))
        {
            return null;
        }

        var password = Encoding.Unicode.GetBytes(text);
        var hash = SHA1.HashData([.. settings.Salt, .. password]);
        hash = SHA1.HashData([.. Spin(HashAlgorithmName.SHA1, hash, spinCount), 0, 0, 0, 0]);
        byte[] Derive(byte filler)
        {
            var block = new byte[64];
            block.AsSpan().Fill(filler);
            for (var i = 0; i < hash.Length; i++)
            {
                block[i] ^= hash[i];
            }

            return SHA1.HashData(block);
        }

        using var aes = Aes.Create();
        aes.Key = [.. Derive(0x36).Concat(Derive(0x5C)).Take(settings.KeyLength)];
        var verifier = aes.DecryptEcb(settings.Verifier, PaddingMode.None);
        var verifierHash = aes.DecryptEcb(settings.VerifierHash.AsSpan(0, settings.VerifierHash.Length / AesBlock * AesBlock), PaddingMode.None);
        return verifierHash.AsSpan().StartsWith(SHA1.HashData(verifier)) ? aes.DecryptEcb(encrypted, PaddingMode.None) : null;
    }

    /// <summary>The way of Office 2010 and later, whose settings are XML.</summary>
    private static byte[]? DecryptAgile(byte[] info, ReadOnlySpan<byte> encrypted, AnalysisBudget budget, string text)
    {
        AgileSettings? data = null, key = null;
        using var reader = XmlReader.Create(new MemoryStream(info), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.Element && reader.LocalName is "keyData")
            {
                data ??= AgileSettings.Read(reader);
            }
            else if (reader.NodeType == XmlNodeType.Element && reader.LocalName is "encryptedKey")
            {
                key ??= AgileSettings.Read(reader);
            }
        }

        // Whoever writes the file decides how long the key takes
        if (data is null || key is null || key.SpinCount > MaxSpinCount || !Take(budget, key.SpinCount, text == BuiltIn))
        {
            return null;
        }

        var password = Encoding.Unicode.GetBytes(text);
        var hash = Spin(key.Hash, CryptographicOperations.HashData(key.Hash, [.. key.Salt, .. password]), key.SpinCount);
        byte[] Open(ReadOnlySpan<byte> purpose, string value)
        {
            using var aes = Aes.Create();
            aes.Key = Resize(CryptographicOperations.HashData(key.Hash, [.. hash, .. purpose]), key.KeyLength);
            return aes.DecryptCbc(Convert.FromBase64String(value), Resize(key.Salt, AesBlock), PaddingMode.None);
        }

        var verifier = Open([0xFE, 0xA7, 0xD2, 0x76, 0x3B, 0x4B, 0x9E, 0x79], key.VerifierInput);
        var expected = CryptographicOperations.HashData(key.Hash, verifier.AsSpan(0, Math.Min(verifier.Length, key.Salt.Length)));
        if (!Open([0xD7, 0xAA, 0x0F, 0x6D, 0x30, 0x61, 0x34, 0x4E], key.VerifierValue).AsSpan().StartsWith(expected))
        {
            return null;
        }

        using var cipher = Aes.Create();
        cipher.Key = Resize(Open([0x14, 0x6E, 0x0B, 0xE7, 0xAB, 0xAC, 0xD0, 0xD6], key.KeyValue), data.KeyLength);
        var document = new byte[encrypted.Length];
        for (var (at, segment) = (0, 0); at < document.Length; at += PackageSegment, segment++)
        {
            var start = Resize(CryptographicOperations.HashData(data.Hash, [.. data.Salt, .. BitConverter.GetBytes(segment)]), AesBlock);
            cipher.DecryptCbc(encrypted.Slice(at, Math.Min(PackageSegment, document.Length - at)), start, document.AsSpan(at), PaddingMode.None);
        }

        return document;
    }

    private static byte[] Spin(HashAlgorithmName algorithm, byte[] hash, int count)
    {
        var input = new byte[hash.Length + 4];
        for (var i = 0; i < count; i++)
        {
            BinaryPrimitives.WriteInt32LittleEndian(input, i);
            hash.CopyTo(input, 4);
            CryptographicOperations.HashData(algorithm, input, hash);
        }

        return hash;
    }

    private static byte[] Resize(byte[] value, int length)
    {
        var resized = new byte[length];
        resized.AsSpan().Fill(0x36);
        value.AsSpan(0, Math.Min(length, value.Length)).CopyTo(resized);
        return resized;
    }

    private sealed record StandardSettings(int Algorithm, int KeyLength, byte[] Salt, byte[] Verifier, byte[] VerifierHash)
    {
        /// <param name="info">Version, flags, the length of the header, the header itself and what the password is checked with.</param>
        public static StandardSettings? Read(ReadOnlySpan<byte> info)
        {
            const int fixedPart = 12;
            const int saltLength = 16;
            if (info.Length < fixedPart || BinaryPrimitives.ReadUInt16LittleEndian(info[2..]) != 2)
            {
                return null;
            }

            var headerLength = BinaryPrimitives.ReadUInt32LittleEndian(info[8..]);
            if (headerLength < 32 || headerLength > info.Length - fixedPart)
            {
                return null;
            }

            var header = info.Slice(fixedPart, (int)headerLength);
            var check = info[(fixedPart + (int)headerLength)..];
            var bits = BinaryPrimitives.ReadInt32LittleEndian(header[16..]);
            return check.Length < 4 + saltLength + 16 + 4 + 20 ? null : new StandardSettings(
                BinaryPrimitives.ReadInt32LittleEndian(header[8..]),
                bits == 0 ? 5 : bits / 8,
                check.Slice(4, saltLength).ToArray(),
                check.Slice(4 + saltLength, 16).ToArray(),
                check[(4 + saltLength + 16 + 4)..][..Math.Min(32, check.Length - (4 + saltLength + 16 + 4))].ToArray());
        }
    }

    private sealed record AgileSettings(HashAlgorithmName Hash, int KeyLength, byte[] Salt, int SpinCount, string VerifierInput, string VerifierValue, string KeyValue)
    {
        public static AgileSettings? Read(XmlReader element)
        {
            string Text(string name) => element.GetAttribute(name) ?? string.Empty;
            int Number(string name) => int.TryParse(Text(name), NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : 0;

            HashAlgorithmName? hash = Text("hashAlgorithm") switch
            {
                "SHA1" or "SHA-1" => HashAlgorithmName.SHA1,
                "SHA256" => HashAlgorithmName.SHA256,
                "SHA384" => HashAlgorithmName.SHA384,
                "SHA512" => HashAlgorithmName.SHA512,
                _ => null
            };
            return hash is null || Text("cipherAlgorithm") != "AES" || Text("cipherChaining") != "ChainingModeCBC" || Number("keyBits") is not (128 or 192 or 256)
                ? null
                : new AgileSettings(hash.Value, Number("keyBits") / 8, Convert.FromBase64String(Text("saltValue")), Number("spinCount"), Text("encryptedVerifierHashInput"), Text("encryptedVerifierHashValue"), Text("encryptedKeyValue"));
        }
    }
}
