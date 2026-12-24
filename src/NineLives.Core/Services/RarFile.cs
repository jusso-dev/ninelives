using System.Buffers.Binary;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Lists the files in a RAR archive, in both of its formats. The compression is not public, so only files that are stored
/// as they are can be read. The names alone say whether there is a script or a program in it.
/// </summary>
internal static class RarFile
{
    /// <summary>The name of a block with data that Windows attaches to a file under another name.</summary>
    private const string Stream = "STM";

    private const string NotRead = "The file is compressed in a way that is not read, or in several archives.";

    public static bool Is(ReadOnlySpan<byte> content) => content.StartsWith("Rar!\u001A\u0007"u8);

    /// <summary>Returns where an archive begins, also behind something else, or -1.</summary>
    public static int Find(ReadOnlySpan<byte> content) => content.IndexOf("Rar!\u001A\u0007"u8);

    /// <returns>The files, with null instead of a way to open those that are protected with a password.</returns>
    public static IEnumerable<(string Name, Func<Stream>? Open)> Read(byte[] archive)
    {
        archive = Is(archive) ? archive : archive[Math.Max(0, Find(archive))..];
        return archive.AsSpan().StartsWith("Rar!\u001A\u0007\u0001\0"u8) ? ReadNew(archive) : ReadOld(archive);
    }

    /// <summary>The format of RAR 5. Most numbers have seven bits in each byte.</summary>
    private static IEnumerable<(string Name, Func<Stream>? Open)> ReadNew(byte[] archive)
    {
        const int file = 2;
        const int service = 3;
        const int encryption = 4;
        const int end = 5;
        const int hasExtra = 1;
        const int hasData = 2;
        const int isSplit = 8 | 0x10;
        for (var at = 8L; at < archive.Length;)
        {
            const int checksumLength = 4;
            at += checksumLength;
            var headerLength = Number(archive, ref at);
            var next = at + headerLength;
            var kind = Number(archive, ref at);
            var flags = Number(archive, ref at);
            var extraLength = (flags & hasExtra) != 0 ? Number(archive, ref at) : 0;
            var dataLength = (flags & hasData) != 0 ? Number(archive, ref at) : 0;
            if (kind == encryption)
            {
                yield return ("encrypted list of files", null);
                yield break;
            }

            if (kind == end)
            {
                yield break;
            }

            if (next > archive.Length || dataLength > archive.Length - next)
            {
                throw new InvalidDataException("The archive is cut off.");
            }

            if (kind is file or service && ReadNewFile(archive, at, (int)next, extraLength, dataLength, (flags & isSplit) != 0) is { } entry)
            {
                if (kind == file)
                {
                    yield return entry;
                }
                else if (entry.Name == Stream)
                {
                    yield return ("alternate data stream", () => throw new NotSupportedException(NotRead));
                }
            }

            at = next + dataLength;
        }

        throw new InvalidDataException("The archive is cut off.");
    }

    private static (string Name, Func<Stream>? Open)? ReadNewFile(byte[] archive, long at, int data, long extraLength, long dataLength, bool isSplit)
    {
        const int isFolder = 1;
        const int hasTime = 2;
        const int hasChecksum = 4;
        var flags = Number(archive, ref at);
        Number(archive, ref at);
        Number(archive, ref at);
        at += (flags & hasTime) != 0 ? 4 : 0;
        at += (flags & hasChecksum) != 0 ? 4 : 0;
        var method = Number(archive, ref at) >> 7 & 7;
        Number(archive, ref at);
        var nameLength = Number(archive, ref at);
        if (nameLength > data - at)
        {
            throw new InvalidDataException("A name in the archive is damaged.");
        }

        // A link has no content of its own but the path it leads to, which can be on another computer
        var extras = ReadExtras(archive, data - extraLength, data);
        return (flags & isFolder) != 0 ? null : (FileName(Encoding.UTF8.GetString(archive, (int)at, (int)nameLength)),
            extras.IsEncrypted ? null : Open(archive, data, dataLength, method == 0 && !isSplit && !extras.IsLink));
    }

    private static (bool IsEncrypted, bool IsLink) ReadExtras(byte[] archive, long at, int end)
    {
        const int encryption = 1;
        const int link = 5;
        var (isEncrypted, isLink) = (false, false);
        while (at > 0 && at < end)
        {
            var length = Number(archive, ref at);
            var next = at + length;
            var kind = Number(archive, ref at);
            isEncrypted |= kind == encryption;
            isLink |= kind == link;
            at = next;
        }

        return (isEncrypted, isLink);
    }

    /// <summary>The format before that, which many programs still write.</summary>
    private static IEnumerable<(string Name, Func<Stream>? Open)> ReadOld(byte[] archive)
    {
        const int headerLength = 7;
        const int main = 0x73;
        const int file = 0x74;
        const int service = 0x7A;
        const int end = 0x7B;
        const int isEncrypted = 0x80;
        const int hasData = 0x8000;
        var isEmpty = true;
        for (var at = 7L; at < archive.Length;)
        {
            var start = (int)at;
            if (start + headerLength > archive.Length)
            {
                throw new InvalidDataException("The archive is cut off.");
            }

            var kind = archive[start + 2];
            var flags = BinaryPrimitives.ReadUInt16LittleEndian(archive.AsSpan(start + 3));
            var length = BinaryPrimitives.ReadUInt16LittleEndian(archive.AsSpan(start + 5));
            if (kind == main && (flags & isEncrypted) != 0)
            {
                yield return ("encrypted list of files", null);
                yield break;
            }

            if (kind == end)
            {
                yield break;
            }

            if (length < headerLength || start + length > archive.Length)
            {
                throw new InvalidDataException("The archive is damaged.");
            }

            var dataLength = ((flags & hasData) != 0 || kind is file or service) && length >= headerLength + 4 ? BinaryPrimitives.ReadUInt32LittleEndian(archive.AsSpan(start + headerLength)) : 0L;
            if (kind is file or service && ReadOldFile(archive, start, length, flags, ref dataLength) is { } entry && (kind == file || entry.Name == Stream))
            {
                isEmpty = false;
                yield return kind == file ? entry : ("alternate data stream", () => throw new NotSupportedException(NotRead));
            }

            at = start + length + dataLength;
        }

        // The mark for the end was added later on, so its lack alone means nothing
        if (isEmpty)
        {
            throw new InvalidDataException("The archive ends before its first file.");
        }
    }

    private static (string Name, Func<Stream>? Open)? ReadOldFile(byte[] archive, int start, int length, int flags, ref long dataLength)
    {
        const int fixedLength = 32;
        const int largeLength = 8;
        const int isSplit = 1 | 2;
        const int isEncrypted = 4;
        const int isLarge = 0x100;
        const int hasWideName = 0x200;
        const int folderMask = 0xE0;
        const int stored = 0x30;
        var nameStart = fixedLength + ((flags & isLarge) != 0 ? largeLength : 0);
        var nameLength = length >= fixedLength ? BinaryPrimitives.ReadUInt16LittleEndian(archive.AsSpan(start + 26)) : 0;
        if (length < nameStart + nameLength)
        {
            throw new InvalidDataException("A name in the archive is damaged.");
        }

        dataLength += (flags & isLarge) != 0 ? (long)BinaryPrimitives.ReadUInt32LittleEndian(archive.AsSpan(start + fixedLength)) << 32 : 0;
        if ((flags & folderMask) == folderMask)
        {
            return null;
        }

        // Behind a zero, the name is there again in a compressed form, with all of its characters. That one counts.
        var name = archive.AsSpan(start + nameStart, nameLength);
        var text = (flags & hasWideName) != 0 && name.IndexOf((byte)0) is var zero and >= 0 ? DecodeName(name[..zero], name[(zero + 1)..]) : Encoding.UTF8.GetString(name);
        return (FileName(text), (flags & isEncrypted) != 0 ? null : Open(archive, start + length, dataLength, archive[start + 25] == stored && (flags & isSplit) == 0));
    }

    /// <summary>
    /// Two bits for each step say whether a letter is there with one byte, with the high byte that most letters have, with
    /// both of its bytes, or whether it is the same as in the short name.
    /// </summary>
    private static string DecodeName(ReadOnlySpan<byte> shortName, ReadOnlySpan<byte> encoded)
    {
        var name = new StringBuilder();
        if (encoded.IsEmpty)
        {
            return Encoding.UTF8.GetString(shortName);
        }

        var high = encoded[0] << 8;
        var (steps, bits) = (0, 0);
        for (var at = 1; at < encoded.Length;)
        {
            if (bits == 0)
            {
                (steps, bits) = (encoded[at++], 8);
                continue;
            }

            bits -= 2;
            var next = encoded[at++];
            switch (steps >> bits & 3)
            {
                case 0:
                    name.Append((char)next);
                    break;
                case 1:
                    name.Append((char)(high | next));
                    break;
                case 2 when at < encoded.Length:
                    name.Append((char)(next | encoded[at++] << 8));
                    break;
                case 3:
                    var isChanged = (next & 0x80) != 0 && at < encoded.Length;
                    var change = isChanged ? encoded[at++] : 0;
                    for (var count = (next & 0x7F) + 2; count > 0 && name.Length < shortName.Length; count--)
                    {
                        name.Append((char)(isChanged ? high | (byte)(shortName[name.Length] + change) : shortName[name.Length]));
                    }

                    break;
            }
        }

        return name.ToString();
    }

    private static string FileName(string path) => Path.GetFileName(path.Replace('\\', '/'));

    private static Func<Stream> Open(byte[] archive, long start, long length, bool isReadable) => () =>
        !isReadable ? throw new NotSupportedException(NotRead)
            : start + length <= archive.Length ? new MemoryStream(archive, (int)start, (int)length, writable: false)
            : throw new InvalidDataException("The archive is cut off.");

    private static long Number(byte[] archive, ref long at)
    {
        var value = 0L;
        for (var shift = 0; shift < 56; shift += 7)
        {
            var part = at < archive.Length ? archive[at++] : throw new InvalidDataException("The archive is cut off.");
            value |= (long)(part & 0x7F) << shift;
            if ((part & 0x80) == 0)
            {
                return value;
            }
        }

        throw new InvalidDataException("A number in the archive is damaged.");
    }
}
