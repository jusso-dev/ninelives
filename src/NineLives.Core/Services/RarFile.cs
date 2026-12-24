using System.Buffers.Binary;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Lists the files in a RAR archive, in both of its formats. The compression is not public, so only files that are stored
/// as they are can be read. The names alone say whether there is a script or a program in it.
/// </summary>
internal static class RarFile
{
    private const string NotRead = "The file is compressed in a way that is not read, or in several archives.";

    public static bool Is(ReadOnlySpan<byte> content) => content.StartsWith("Rar!\u001A\u0007"u8);

    /// <returns>The files, with null instead of a way to open those that are protected with a password.</returns>
    public static IEnumerable<(string Name, Func<Stream>? Open)> Read(byte[] archive) =>
        archive.AsSpan().StartsWith("Rar!\u001A\u0007\u0001\0"u8) ? ReadNew(archive) : ReadOld(archive);

    /// <summary>The format of RAR 5. Most numbers have seven bits in each byte.</summary>
    private static IEnumerable<(string Name, Func<Stream>? Open)> ReadNew(byte[] archive)
    {
        const int file = 2;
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

            if (kind == file && ReadNewFile(archive, at, (int)next, extraLength, dataLength, (flags & isSplit) != 0) is { } entry)
            {
                yield return entry;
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

        return (flags & isFolder) != 0 ? null : (FileName(Encoding.UTF8.GetString(archive, (int)at, (int)nameLength)), IsEncrypted(archive, data - extraLength, data) ? null : Open(archive, data, dataLength, method == 0 && !isSplit));
    }

    private static bool IsEncrypted(byte[] archive, long at, int end)
    {
        const int encryption = 1;
        while (at > 0 && at < end)
        {
            var length = Number(archive, ref at);
            var next = at + length;
            if (Number(archive, ref at) == encryption)
            {
                return true;
            }

            at = next;
        }

        return false;
    }

    /// <summary>The format before that, which many programs still write.</summary>
    private static IEnumerable<(string Name, Func<Stream>? Open)> ReadOld(byte[] archive)
    {
        const int headerLength = 7;
        const int main = 0x73;
        const int file = 0x74;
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

            var dataLength = (flags & hasData) != 0 && length >= headerLength + 4 ? BinaryPrimitives.ReadUInt32LittleEndian(archive.AsSpan(start + headerLength)) : 0L;
            if (kind == file && ReadOldFile(archive, start, length, flags, ref dataLength) is { } entry)
            {
                isEmpty = false;
                yield return entry;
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

        // Behind a zero, the name is there again in a compressed form, with all of its characters
        var name = archive.AsSpan(start + nameStart, nameLength);
        name = (flags & hasWideName) != 0 && name.IndexOf((byte)0) is var zero and >= 0 ? name[..zero] : name;
        return (FileName(Encoding.UTF8.GetString(name)), (flags & isEncrypted) != 0 ? null : Open(archive, start + length, dataLength, archive[start + 25] == stored && (flags & isSplit) == 0));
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
