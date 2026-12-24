using System.Buffers.Binary;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Lists the files of a disk image (ISO 9660, with Joliet names). Windows opens one with a double click, and files in it
/// lose the mark that they came from the internet, which makes it a popular wrapping for malware.
/// </summary>
internal static class IsoImage
{
    private const int Sector = 2048;
    private const int FirstDescriptor = 16;
    private const int MaxDescriptors = 32;
    private const int MaxDirectories = 500;

    // Directories can overlap, so their number alone does not limit the work
    private const long MaxDirectoryBytes = 4 * 1024 * 1024;

    public static bool IsIso(ReadOnlySpan<byte> content) =>
        content.Length > (FirstDescriptor + 1) * Sector && content.Slice(FirstDescriptor * Sector + 1, 5).SequenceEqual("CD001"u8);

    /// <summary>An image can have several lists of its files, which do not have to agree. All of them are read.</summary>
    public static IEnumerable<(string Name, Func<Stream>? Open)> Read(byte[] image)
    {
        var (roots, hasUdf) = FindRoots(image);
        var directories = new Queue<(uint Extent, uint Length, bool IsJoliet)>(roots);
        var seenDirectories = roots.Select(root => root.Extent).ToHashSet();
        var seenFiles = new HashSet<(uint, uint)>();
        var bytesLeft = MaxDirectoryBytes;
        while (directories.TryDequeue(out var directory))
        {
            bytesLeft -= directory.Length;
            if (bytesLeft < 0 || seenDirectories.Count > MaxDirectories)
            {
                throw new InvalidDataException("The image has too many directories.");
            }

            foreach (var (name, extent, length, isDirectory) in ReadDirectory(image, directory.Extent, directory.Length, directory.IsJoliet))
            {
                if (isDirectory && seenDirectories.Add(extent))
                {
                    directories.Enqueue((extent, length, directory.IsJoliet));
                }
                else if (!isDirectory && seenFiles.Add((extent, length)))
                {
                    yield return (name, () => Open(image, extent, length));
                }
            }
        }

        if (hasUdf)
        {
            // Windows shows this list when there is one, and it can name files that the others leave out
            throw new InvalidDataException("The image has a UDF directory, which is not read.");
        }
    }

    private static (IReadOnlyList<(uint Extent, uint Length, bool IsJoliet)> Roots, bool HasUdf) FindRoots(byte[] image)
    {
        const int rootRecord = 156;
        var roots = new List<(uint, uint, bool)>();
        for (var i = FirstDescriptor; i < FirstDescriptor + MaxDescriptors && (i + 1) * Sector <= image.Length; i++)
        {
            var descriptor = image.AsSpan(i * Sector, Sector);
            if (descriptor.Slice(1, 4).SequenceEqual("NSR0"u8))
            {
                return (roots, true);
            }

            if (!descriptor.Slice(1, 5).SequenceEqual("CD001"u8) || descriptor[0] is not (1 or 2))
            {
                continue;
            }

            var root = (BinaryPrimitives.ReadUInt32LittleEndian(descriptor[(rootRecord + 2)..]), BinaryPrimitives.ReadUInt32LittleEndian(descriptor[(rootRecord + 10)..]));
            var isJoliet = descriptor[0] == 2 && descriptor[88] == '%' && descriptor[89] == '/' && descriptor[90] is (byte)'@' or (byte)'C' or (byte)'E';

            // Joliet first, because its long names are the ones that Windows shows
            roots.Insert(isJoliet ? 0 : roots.Count, (root.Item1, root.Item2, isJoliet));
        }

        return (roots.Count > 0 ? roots : throw new InvalidDataException("The image has no directory."), false);
    }

    private static List<(string Name, uint Extent, uint Length, bool IsDirectory)> ReadDirectory(byte[] image, uint extent, uint length, bool isJoliet)
    {
        const int fixedLength = 33;
        var entries = new List<(string, uint, uint, bool)>();
        var start = extent * (long)Sector;
        var end = start + length;
        if (end > image.Length)
        {
            throw new InvalidDataException("A directory lies outside the image.");
        }

        for (var at = start; at < end;)
        {
            var size = image[at];
            if (size < fixedLength || at + size > end)
            {
                // Records do not cross sectors, so the rest of this one is empty
                at = (at / Sector + 1) * Sector;
                continue;
            }

            var record = image.AsSpan((int)at, size);
            at += size;
            var nameBytes = record.Slice(fixedLength, Math.Min(record[32], size - fixedLength));
            if (nameBytes is [0] or [1] or [])
            {
                // The directory itself and the one above
                continue;
            }

            var name = (isJoliet ? Encoding.BigEndianUnicode : Encoding.Latin1).GetString(nameBytes);
            var version = name.LastIndexOf(';');
            entries.Add((version > 0 ? name[..version] : name, BinaryPrimitives.ReadUInt32LittleEndian(record[2..]), BinaryPrimitives.ReadUInt32LittleEndian(record[10..]), (record[25] & 2) != 0));
        }

        return entries;
    }

    private static MemoryStream Open(byte[] image, uint extent, uint length)
    {
        var start = extent * (long)Sector;
        return start + length <= image.Length
            ? new MemoryStream(image, (int)start, (int)length, writable: false)
            : throw new InvalidDataException("The file lies outside the image.");
    }
}
