using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Reads PDFs that are encrypted but open without a password, such as those that may not be printed. Whoever opens one
/// notices nothing, while its links and scripts are out of sight for everything that only reads the file.
/// </summary>
internal sealed partial class PdfDecryption
{
    private const int MaxDictionaryLength = 8 * 1024;
    private const int MaxCandidates = 20;
    private const int AesBlock = 16;

    /// <summary>What a password is filled up with.</summary>
    private static readonly byte[] Padding = Convert.FromHexString("28BF4E5E4E758A4164004E56FFFA01082E2E00B6D0683E802F0CA9FE6453697A");

    private readonly byte[] _key;
    private readonly bool _hasObjectKeys;
    private readonly Cipher _streams;
    private readonly Cipher _strings;
    private ((int, int) Source, Cipher Cipher, byte[] Key)? _last;

    private PdfDecryption(string reference, int objectNumber, byte[] key, bool hasObjectKeys, Cipher streams, Cipher strings, bool hasPlainMetadata)
    {
        HasPlainMetadata = hasPlainMetadata;
        Reference = reference;
        ObjectNumber = objectNumber;
        _key = key;
        _hasObjectKeys = hasObjectKeys;
        _streams = streams;
        _strings = strings;
    }

    private enum Cipher
    {
        None,
        RC4,
        Aes
    }

    /// <summary>The entry that names the object with the settings, such as "/Encrypt 8 0 R".</summary>
    public string Reference { get; }

    /// <summary>The description of the file is not encrypted, so that others can sort it without opening it.</summary>
    public bool HasPlainMetadata { get; }

    /// <summary>The object with the settings, which are not encrypted themselves.</summary>
    public int ObjectNumber { get; }

    /// <summary>Returns null for a file that is not encrypted, needs an unknown password, or is encrypted in a way that is not known.</summary>
    public static PdfDecryption? Find(byte[] file, AnalysisBudget budget)
    {
        foreach (var password in ArchivePasswords.Candidates(budget).Prepend(string.Empty))
        {
            if (Find(file.AsSpan(), password, out var isEncrypted) is { } decryption)
            {
                if (password.Length > 0)
                {
                    budget.OpenedWith[file] = password;
                }

                return decryption;
            }

            if (!isEncrypted)
            {
                break;
            }
        }

        return null;
    }

    private static PdfDecryption? Find(ReadOnlySpan<byte> file, string password, out bool isEncrypted)
    {
        isEncrypted = false;
        var candidates = 0;
        for (var at = file.LastIndexOf("/Encrypt"u8); at >= 0 && candidates < MaxCandidates; at = file[..at].LastIndexOf("/Encrypt"u8), candidates++)
        {
            var entry = PdfText.EncryptionEntry().Match(Encoding.Latin1.GetString(file.Slice(at, Math.Min(100, file.Length - at))));
            if (entry.Success && entry.Index == 0)
            {
                isEncrypted = true;
                return Open(file, entry, password);
            }
        }

        return null;
    }

    /// <summary>Returns null when the data is not what its encryption makes of anything.</summary>
    public byte[]? Decrypt(ReadOnlySpan<byte> data, (int Number, int Generation) source, bool isString)
    {
        var cipher = isString ? _strings : _streams;
        if (cipher == Cipher.None)
        {
            return data.ToArray();
        }

        var key = _hasObjectKeys ? KeyOf(source, cipher) : _key;
        if (cipher == Cipher.RC4)
        {
            return Rc4.Transform(key, data);
        }

        // The end of a line can follow the data of a stream
        var length = (data.Length - AesBlock) / AesBlock * AesBlock;
        if (data.Length == 0 || length <= 0)
        {
            return data.Length is 0 or >= AesBlock and < AesBlock + 3 ? [] : null;
        }

        var plain = DecryptAes(key, data[..AesBlock], data.Slice(AesBlock, length));
        return plain[^1] is >= 1 and <= AesBlock ? plain[..^plain[^1]] : null;
    }

    private static PdfDecryption? Open(ReadOnlySpan<byte> file, Match entry, string password)
    {
        var number = entry.Groups[1].Value;
        if (!int.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out var objectNumber))
        {
            return null;
        }

        var header = Encoding.ASCII.GetBytes($"{number} {entry.Groups[2].Value} obj");
        var start = file.LastIndexOf(header);
        if (start < 0 || (start > 0 && char.IsAsciiDigit((char)file[start - 1])))
        {
            return null;
        }

        var settings = Settings.Read(file[(start + header.Length)..]);
        var version = settings.Number("V") ?? 0;
        var (streams, strings) = version switch
        {
            1 or 2 => (Cipher.RC4, Cipher.RC4),
            4 or 5 => (settings.CipherOf("StmF"), settings.CipherOf("StrF")),
            _ => ((Cipher?)null, (Cipher?)null)
        };
        if (streams is null || strings is null || settings.Has("EFF"))
        {
            return null;
        }

        var key = version == 5 ? FindLongKey(settings, Encoding.UTF8.GetBytes(password)) : FindKey(file, settings, version, Encoding.Latin1.GetBytes(password));
        return key is null ? null : new PdfDecryption(entry.Value, objectNumber, key, version < 5, streams.Value, strings.Value, settings.HasPlainMetadata);
    }

    /// <summary>For the versions before PDF 2.0. The key depends on the ID of the file, too.</summary>
    [SuppressMessage("Security", "CA5351:Do Not Use Broken Cryptographic Algorithms", Justification = "The file format prescribes it.")]
    private static byte[]? FindKey(ReadOnlySpan<byte> file, Settings settings, long version, byte[] password)
    {
        if (settings.Text("O") is not { Length: >= 32 } owner || settings.Text("U") is not { Length: >= 32 } user || settings.Number("P") is not { } permissions)
        {
            return null;
        }

        var revision = settings.Number("R") ?? 0;
        if (version == 4 && revision != 4)
        {
            return null;
        }

        var length = revision < 3 ? 5 : version == 4 ? 16 : (int)Math.Clamp((settings.Number("Length") ?? 40) / 8, 5L, 16L);
        var permissionBytes = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(permissionBytes, unchecked((int)permissions));
        foreach (var id in ReadIds(file))
        {
            byte[] seed = [.. password.Concat(Padding).Take(Padding.Length), .. owner[..32], .. permissionBytes, .. id, .. revision >= 4 && settings.HasPlainMetadata ? [0xFF, 0xFF, 0xFF, 0xFF] : Array.Empty<byte>()];
            var hash = MD5.HashData(seed);
            for (var i = 0; revision >= 3 && i < 50; i++)
            {
                hash = MD5.HashData(hash.AsSpan(0, length));
            }

            var key = hash[..length];
            var check = revision < 3 ? Rc4.Transform(key, Padding) : MD5.HashData([.. Padding, .. id]);
            for (var i = 0; revision >= 3 && i < 20; i++)
            {
                check = Rc4.Transform([.. key.Select(b => (byte)(b ^ i))], check);
            }

            if (check.AsSpan().SequenceEqual(user.AsSpan(0, check.Length)))
            {
                return key;
            }
        }

        return null;
    }

    /// <summary>For AES with 256 bits, whose key is kept in the file, encrypted with a hash of the password.</summary>
    private static byte[]? FindLongKey(Settings settings, byte[] password)
    {
        if (settings.Text("U") is not { Length: >= 48 } user || settings.Text("UE") is not { Length: >= 32 } encryptedKey || settings.Number("R") is not (5 or 6))
        {
            return null;
        }

        var isHardened = settings.Number("R") == 6;
        return Hash(password, user.AsSpan(32, 8), isHardened).AsSpan().SequenceEqual(user.AsSpan(0, 32))
            ? DecryptAes(Hash(password, user.AsSpan(40, 8), isHardened), new byte[AesBlock], encryptedKey.AsSpan(0, 32))
            : null;
    }

    /// <summary>The hash of a password. PDF 2.0 repeats it with varying algorithms to slow down guessing.</summary>
    private static byte[] Hash(byte[] password, ReadOnlySpan<byte> salt, bool isHardened)
    {
        var key = SHA256.HashData([.. password, .. salt]);
        using var aes = Aes.Create();
        for (var (round, last) = (0, 0); isHardened && (round < 64 || last > round - 32); round++)
        {
            byte[] input = [.. Enumerable.Repeat<byte[]>([.. password, .. key], 64).SelectMany(k => k)];
            aes.Key = key[..AesBlock];
            var encrypted = aes.EncryptCbc(input, key.AsSpan(AesBlock, AesBlock), PaddingMode.None);
            last = encrypted[^1];
            key = (encrypted.Take(AesBlock).Sum(b => b) % 3) switch
            {
                0 => SHA256.HashData(encrypted),
                1 => SHA384.HashData(encrypted),
                _ => SHA512.HashData(encrypted)
            };
        }

        return key[..32];
    }

    /// <summary>The first part of the ID in each trailer. Only the right one leads to a key that fits.</summary>
    private static List<byte[]> ReadIds(ReadOnlySpan<byte> file)
    {
        var ids = new List<byte[]>();
        for (var at = file.LastIndexOf("/ID"u8); at >= 0 && ids.Count < MaxCandidates; at = file[..at].LastIndexOf("/ID"u8))
        {
            var entry = file.Slice(at + 3, Math.Min(MaxDictionaryLength, file.Length - at - 3)).TrimStart(" \t\r\n"u8);
            if (entry.StartsWith("["u8) && Settings.Read(entry[1..], maxStrings: 1).Strings is [var id])
            {
                ids.Add(id);
            }
        }

        ids.Add([]);
        return ids;
    }

    [SuppressMessage("Security", "CA5351:Do Not Use Broken Cryptographic Algorithms", Justification = "The file format prescribes it.")]
    private byte[] KeyOf((int Number, int Generation) source, Cipher cipher)
    {
        // An object can have thousands of strings
        if (_last is { } last && last.Source == source && last.Cipher == cipher)
        {
            return last.Key;
        }

        byte[] seed =
        [
            .. _key, (byte)source.Number, (byte)(source.Number >> 8), (byte)(source.Number >> 16), (byte)source.Generation, (byte)(source.Generation >> 8),
            .. cipher == Cipher.Aes ? "sAlT"u8 : []
        ];
        var key = MD5.HashData(seed)[..Math.Min(_key.Length + 5, 16)];
        _last = (source, cipher, key);
        return key;
    }

    private static byte[] DecryptAes(byte[] key, ReadOnlySpan<byte> start, ReadOnlySpan<byte> data)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.DecryptCbc(data, start, PaddingMode.None);
    }

    /// <param name="Structure">The dictionary, with the number of each string in its place.</param>
    private sealed partial record Settings(string Structure, List<byte[]> Strings)
    {
        public static Settings Read(ReadOnlySpan<byte> source, int maxStrings = 20)
        {
            source = source[..Math.Min(source.Length, MaxDictionaryLength)];
            var structure = new StringBuilder();
            var strings = new List<byte[]>();
            var depth = 0;
            for (var i = 0; i < source.Length && strings.Count < maxStrings;)
            {
                var pair = source.Slice(i, Math.Min(2, source.Length - i));
                if (pair.SequenceEqual("<<"u8) || pair.SequenceEqual(">>"u8))
                {
                    depth += pair[0] == '<' ? 1 : -1;
                    structure.Append(pair[0] == '<' ? "<<" : ">>");
                    i += 2;
                    if (depth <= 0)
                    {
                        break;
                    }

                    continue;
                }

                if (source[i] == '%')
                {
                    // A comment, which can look like a setting
                    var line = source[i..].IndexOfAny((byte)'\r', (byte)'\n');
                    i = line < 0 ? source.Length : i + line;
                    continue;
                }

                var value = new List<byte>();
                var end = source[i] == '(' ? PdfText.ReadString(source, i + 1, value) : -1;
                if (source[i] == '<' && source[i..].IndexOf((byte)'>') is var length and > 0)
                {
                    value.AddRange(PdfText.DecodeHex(source.Slice(i + 1, length)));
                    end = i + length + 1;
                }

                if (end > 0)
                {
                    structure.Append(CultureInfo.InvariantCulture, $"({strings.Count})");
                    strings.Add([.. value]);
                }
                else
                {
                    structure.Append(char.IsWhiteSpace((char)source[i]) ? ' ' : (char)source[i]);
                }

                i = Math.Max(i + 1, end);
            }

            return new Settings(Spaces().Replace(PdfText.DecodeNames(structure.ToString()), " "), strings);
        }

        /// <summary>What follows a key. A key that is there twice counts as missing, because readers disagree about which one is meant.</summary>
        private string? After(string name, string kind = "") => After(Structure, name, kind);

        /// <param name="kind">How the value begins. A name can be there as a value, too.</param>
        private static string? After(string structure, string name, string kind)
        {
            string? found = null;
            for (var at = structure.IndexOf($"/{name}", StringComparison.Ordinal); at >= 0; at = structure.IndexOf($"/{name}", at + 1, StringComparison.Ordinal))
            {
                var end = at + name.Length + 1;
                if (end < structure.Length && structure[end] is ' ' or '/' or '(' or '<' or '[' or '>' && structure.AsSpan(end).TrimStart(' ').StartsWith(kind, StringComparison.Ordinal))
                {
                    if (found is not null)
                    {
                        return null;
                    }

                    found = structure[end..].TrimStart(' ');
                }
            }

            return found;
        }

        public bool HasPlainMetadata => After("EncryptMetadata")?.StartsWith("false", StringComparison.Ordinal) ?? false;

        public bool Has(string name) => Structure.Contains($"/{name}", StringComparison.Ordinal);

        public long? Number(string name) =>
            After(name) is { } value && long.TryParse(value.AsSpan(0, value.AsSpan().IndexOfAnyExcept("-0123456789") is var end and >= 0 ? end : value.Length), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number) ? number : null;

        public byte[]? Text(string name) =>
            After(name) is ['(', .. var value] && value.IndexOf(')', StringComparison.Ordinal) is var end and > 0 &&
            int.TryParse(value.AsSpan(0, end), NumberStyles.None, CultureInfo.InvariantCulture, out var index) && index < Strings.Count ? Strings[index] : null;

        /// <summary>Looks up the filter that streams or strings go through. Returns null for one that is not known.</summary>
        public Cipher? CipherOf(string use)
        {
            if (!Has(use))
            {
                return Cipher.None;
            }

            var filter = NameIn(After(use));
            if (filter is null or "Identity")
            {
                return filter is null ? null : Cipher.None;
            }

            return NameIn(After(After(filter, "<<")?.Split(">>")[0] ?? string.Empty, "CFM", "/")) switch
            {
                "V2" => Cipher.RC4,
                "AESV2" or "AESV3" => Cipher.Aes,
                _ => null
            };
        }

        private static string? NameIn(string? value) => value is ['/', .. var name] ? name[..(name.AsSpan().IndexOfAny(" /(<[>") is var end and >= 0 ? end : name.Length)] : null;

        [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
        private static partial Regex Spaces();
    }
}
