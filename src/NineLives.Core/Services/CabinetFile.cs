using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Reads a cabinet (.cab, MS-CAB), which Windows opens like a folder. Several files are compressed as one stream, in the
/// blocks of ZIP files. The other two ways to compress them are rare, and those files are only listed.
/// </summary>
internal static class CabinetFile
{
    private const int MaxUnpacked = 32 * 1024 * 1024;
    private const long MaxWork = 6L * MaxUnpacked;

    [Flags]
    private enum Has
    {
        PreviousCabinet = 1,
        NextCabinet = 2,
        Reserve = 4
    }

    public static bool Is(ReadOnlySpan<byte> content) => content.StartsWith("MSCF"u8);

    public static IEnumerable<(string Name, Func<Stream>? Open)> Read(byte[] cabinet)
    {
        const int entryLength = 16;
        const int isUtf8 = 0x80;
        var at = 36;
        var flags = (Has)Short(cabinet, 30);
        var (folderReserve, blockReserve) = (0, 0);
        if (flags.HasFlag(Has.Reserve))
        {
            (folderReserve, blockReserve) = (Byte(cabinet, 38), Byte(cabinet, 39));
            at = 40 + Short(cabinet, 36);
        }

        // The names of the cabinets in front of this one and behind it, and of their disks
        foreach (var _ in new[] { Has.PreviousCabinet, Has.NextCabinet }.Where(f => flags.HasFlag(f)).SelectMany(_ => Enumerable.Range(0, 2)))
        {
            Text(cabinet, ref at, isUtf8: false);
        }

        var folders = at;
        var folderCount = Short(cabinet, 26);
        var workLeft = MaxWork;
        var opened = -1;
        byte[]? unpacked = [];
        at = (int)Math.Min(cabinet.Length, Number(cabinet, 16));
        for (var files = Short(cabinet, 28); files > 0; files--)
        {
            var (length, start, folder) = (Number(cabinet, at), Number(cabinet, at + 4), Short(cabinet, at + 8));
            var attributes = Short(cabinet, at + 14);
            at += entryLength;
            var name = Text(cabinet, ref at, (attributes & isUtf8) != 0);
            yield return (Path.GetFileName(name.Replace('\\', '/')), () =>
            {
                if (folder >= folderCount)
                {
                    throw new InvalidDataException("A part of the file is in another cabinet.");
                }

                if (opened != folder)
                {
                    // A damaged stream is not tried again for each file in it
                    var entry = folders + (folder * (8 + folderReserve));
                    (unpacked, opened) = (null, folder);
                    unpacked = Unpack(cabinet, (int)Math.Min(cabinet.Length, Number(cabinet, entry)), Short(cabinet, entry + 4), Short(cabinet, entry + 6) & 0x0F, blockReserve, ref workLeft);
                }

                return unpacked is not null && start + (long)length <= unpacked.Length ? new MemoryStream(unpacked, (int)start, (int)length, writable: false) : throw new InvalidDataException("The file is damaged, or behind too many others.");
            }
            );
        }
    }

    private static byte[] Unpack(byte[] cabinet, int at, int blocks, int method, int reserve, ref long workLeft)
    {
        const int stored = 0;
        const int likeZip = 1;
        const int headerLength = 8;
        if (method is not (stored or likeZip))
        {
            throw new NotSupportedException("The files are compressed in a way that is not read.");
        }

        using var output = new MemoryStream();
        for (; blocks > 0 && output.Length < MaxUnpacked && workLeft > 0; blocks--)
        {
            // Blocks without any output cost something as well
            const int costOfABlock = 32 * 1024;
            var (packed, unpacked) = (Short(cabinet, at + 4), Short(cabinet, at + 6));
            workLeft -= costOfABlock + packed;
            at += headerLength + reserve;
            if (at + packed > cabinet.Length)
            {
                throw new InvalidDataException("The cabinet is cut off.");
            }

            if (method == stored)
            {
                output.Write(cabinet, at, packed);
            }
            else
            {
                Inflate(cabinet.AsSpan(at, packed), unpacked, output);
            }

            at += packed;
        }

        return output.ToArray();
    }

    /// <summary>
    /// Each block can refer to the one before it, which .NET has no way to say. So the end of what is there already is put
    /// in front, in a form that is not compressed.
    /// </summary>
    private static void Inflate(ReadOnlySpan<byte> block, int length, MemoryStream output)
    {
        const int window = 32 * 1024;
        if (!block.StartsWith("CK"u8))
        {
            throw new InvalidDataException("A block of the cabinet is damaged.");
        }

        var known = (int)Math.Min(window, output.Length);
        var data = new MemoryStream(known + block.Length + 5);
        data.WriteByte(0);
        data.Write([(byte)known, (byte)(known >> 8), (byte)~known, (byte)(~known >> 8)]);
        data.Write(output.GetBuffer().AsSpan((int)output.Length - known, known));
        data.Write(block[2..]);
        data.Position = 0;

        var unpacked = new byte[known + length];
        using var inflater = new DeflateStream(data, CompressionMode.Decompress);
        var read = inflater.ReadAtLeast(unpacked, unpacked.Length, throwOnEndOfStream: false);
        output.Write(unpacked, known, Math.Max(0, read - known));
    }

    private static string Text(byte[] cabinet, ref int at, bool isUtf8)
    {
        const int maxLength = 256;
        var length = at < cabinet.Length ? cabinet.AsSpan(at, Math.Min(maxLength, cabinet.Length - at)).IndexOf((byte)0) : -1;
        if (length < 0)
        {
            throw new InvalidDataException("A name in the cabinet is damaged.");
        }

        var text = (isUtf8 ? Encoding.UTF8 : Encoding.Latin1).GetString(cabinet, at, length);
        at += length + 1;
        return text;
    }

    private static int Byte(byte[] cabinet, int at) => at < cabinet.Length ? cabinet[at] : throw new InvalidDataException("The cabinet is cut off.");

    private static int Short(byte[] cabinet, int at) => at + 2 <= cabinet.Length ? BinaryPrimitives.ReadUInt16LittleEndian(cabinet.AsSpan(at)) : throw new InvalidDataException("The cabinet is cut off.");

    private static uint Number(byte[] cabinet, int at) => at + 4 <= cabinet.Length ? BinaryPrimitives.ReadUInt32LittleEndian(cabinet.AsSpan(at)) : throw new InvalidDataException("The cabinet is cut off.");
}
