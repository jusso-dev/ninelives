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

    public static bool IsIso(ReadOnlySpan<byte> content) =>
        content.Length > (FirstDescriptor + 1) * Sector && content.Slice(FirstDescriptor * Sector + 1, 5).SequenceEqual("CD001"u8);

    public static IEnumerable<(string Name, Func<Stream>? Open)> Read(byte[] image)
    {
        var (root, isJoliet) = FindRoot(image);
        var directories = new Queue<(uint Extent, uint Length)>([root]);
        var seen = new HashSet<uint> { root.Extent };
        while (directories.TryDequeue(out var directory))
        {
            foreach (var (name, extent, length, isDirectory) in ReadDirectory(image, directory.Extent, directory.Length, isJoliet))
            {
                if (!isDirectory)
                {
                    yield return (name, () => Open(image, extent, length));
                }
                else if (seen.Add(extent) && seen.Count <= MaxDirectories)
                {
                    directories.Enqueue((extent, length));
                }
            }
        }

        if (seen.Count > MaxDirectories)
        {
            throw new InvalidDataException("The image has too many directories.");
        }
    }

    private static ((uint Extent, uint Length) Root, bool IsJoliet) FindRoot(byte[] image)
    {
        const int rootRecord = 156;
        (uint, uint)? primary = null;
        for (var i = FirstDescriptor; i < FirstDescriptor + MaxDescriptors && (i + 1) * Sector <= image.Length; i++)
        {
            var descriptor = image.AsSpan(i * Sector, Sector);
            if (!descriptor.Slice(1, 5).SequenceEqual("CD001"u8) || descriptor[0] == 0xFF)
            {
                break;
            }

            var root = (BinaryPrimitives.ReadUInt32LittleEndian(descriptor[(rootRecord + 2)..]), BinaryPrimitives.ReadUInt32LittleEndian(descriptor[(rootRecord + 10)..]));
            if (descriptor[0] == 2 && descriptor[88] == '%' && descriptor[89] == '/')
            {
                // The long names, which are the ones that Windows shows
                return (root, true);
            }

            primary = descriptor[0] == 1 ? root : primary;
        }

        return (primary ?? throw new InvalidDataException("The image has no directory."), false);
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
