using System.Buffers.Binary;
using System.Text;
using Xunit;

namespace NineLives.Tests;

/// <summary>A stream, or a storage when it has children.</summary>
internal sealed record Node(string Name, byte[]? Data = null, Node[]? Children = null, Guid Class = default);

/// <summary>Writes compound files with 512-byte sectors, and streams below 4 KiB in the mini stream.</summary>
internal static class CompoundFileWriter
{
    /// <param name="isScattered">Stores the sectors of each stream in reverse, so that none is there in one piece.</param>
    public static byte[] Write(IEnumerable<Node> nodes, bool isScattered = false)
    {
        const uint end = 0xFFFFFFFE, free = 0xFFFFFFFF;
        var fat = new List<uint> { 0xFFFFFFFD };
        var sectors = new List<byte[]> { new byte[512] };
        var miniFat = new List<uint>();
        var mini = new MemoryStream();
        var directory = new List<byte[]>();

        uint Store(byte[] data)
        {
            var first = (uint)sectors.Count;
            foreach (var chunk in data.Chunk(512))
            {
                var sector = new byte[512];
                chunk.CopyTo(sector, 0);
                sectors.Add(sector);
                fat.Add((uint)sectors.Count);
            }

            if (sectors.Count == first)
            {
                return end;
            }

            fat[^1] = end;
            if (!isScattered)
            {
                return first;
            }

            sectors.Reverse((int)first, sectors.Count - (int)first);
            for (var i = (int)first; i < fat.Count; i++)
            {
                fat[i] = i == first ? end : (uint)i - 1;
            }

            return (uint)fat.Count - 1;
        }

        uint StoreMini(byte[] data)
        {
            var first = (uint)miniFat.Count;
            foreach (var chunk in data.Chunk(64))
            {
                var sector = new byte[64];
                chunk.CopyTo(sector, 0);
                mini.Write(sector);
                miniFat.Add((uint)miniFat.Count + 1);
            }

            if (miniFat.Count == first)
            {
                return end;
            }

            miniFat[^1] = end;
            return first;
        }

        byte[] Entry(string name, byte type, uint start, int size)
        {
            var entry = new byte[128];
            Encoding.Unicode.GetBytes(name).CopyTo(entry, 0);
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(64), (ushort)((name.Length * 2) + 2));
            entry[66] = type;
            foreach (var link in new[] { 68, 72, 76 })
            {
                BinaryPrimitives.WriteUInt32LittleEndian(entry.AsSpan(link), free);
            }

            BinaryPrimitives.WriteUInt32LittleEndian(entry.AsSpan(116), start);
            BinaryPrimitives.WriteInt32LittleEndian(entry.AsSpan(120), size);
            directory.Add(entry);
            return entry;
        }

        void Add(byte[] parent, IEnumerable<Node> children)
        {
            var (link, owner) = (76, parent);
            foreach (var node in children)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(owner.AsSpan(link), (uint)directory.Count);
                var data = node.Data ?? [];
                var entry = Entry(node.Name, (byte)(node.Children is null ? 2 : 1), data.Length >= 4096 ? Store(data) : StoreMini(data), data.Length);
                node.Class.ToByteArray().CopyTo(entry, 80);
                Add(entry, node.Children ?? []);
                (link, owner) = (72, entry);
            }
        }

        var root = Entry("Root Entry", 5, 0, 0);
        Add(root, nodes);
        BinaryPrimitives.WriteUInt32LittleEndian(root.AsSpan(116), Store(mini.ToArray()));
        BinaryPrimitives.WriteInt32LittleEndian(root.AsSpan(120), (int)mini.Length);
        var directoryStart = Store([.. directory.SelectMany(e => e)]);
        var miniFatStart = Store([.. miniFat.SelectMany(BitConverter.GetBytes)]);

        // One table has room for 128 sectors, itself included. More of them are at the end.
        var more = new List<uint>();
        while (fat.Count > 128 * (more.Count + 1))
        {
            more.Add((uint)fat.Count);
            fat.Add(0xFFFFFFFD);
            sectors.Add([]);
        }

        Assert.InRange(more.Count, 0, 108);
        fat.AddRange(Enumerable.Repeat(free, (128 * (more.Count + 1)) - fat.Count));
        foreach (var (table, index) in more.Prepend(0u).Select((sector, i) => (sector, i)))
        {
            sectors[(int)table] = [.. fat.Skip(128 * index).Take(128).SelectMany(BitConverter.GetBytes)];
        }

        var header = Enumerable.Repeat((byte)0xFF, 512).ToArray();
        Array.Clear(header, 0, 80);
        ((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]).CopyTo(header);
        void Number(int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(offset), value);
        Number(24, 0x0003003E);
        Number(28, 0x0009FFFE);
        Number(32, 6);
        Number(44, (uint)more.Count + 1);
        for (var i = 0; i < more.Count; i++)
        {
            Number(80 + (4 * i), more[i]);
        }

        Number(48, directoryStart);
        Number(56, 4096);
        Number(60, miniFatStart);
        Number(64, 1);
        Number(68, end);
        return [.. header, .. sectors.SelectMany(s => s)];
    }
}
