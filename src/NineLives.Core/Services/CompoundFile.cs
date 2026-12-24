using System.Buffers.Binary;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Reads the streams of an OLE compound file (MS-CFB), the container of Outlook messages and old Office files. Attackers write these files,
/// so chains that loop end, and the bytes read in total are limited to twice the size of the file.
/// </summary>
internal sealed class CompoundFile
{
    private const uint LastSector = 0xFFFFFFFA;
    private const int EntrySize = 128;
    private const int MaxEntries = 20_000;
    private const int MaxDepth = 16;
    private const int HeaderFatSectors = 109;

    private readonly byte[] _content;
    private readonly int _sectorSize;
    private readonly int _miniSectorSize;
    private readonly uint _miniStreamLimit;
    private readonly uint[] _fat;
    private readonly uint[] _miniFat;
    private readonly byte[] _directory;
    private readonly byte[] _miniStream;
    private long _budget;

    /// <summary>The names in it are not case-sensitive.</summary>
    /// <param name="ClassId">The program that a storage belongs to, when it is an object.</param>
    public sealed record Storage(IReadOnlyDictionary<string, byte[]> Streams, IReadOnlyDictionary<string, Storage> Storages, Guid ClassId)
    {
        public byte[]? this[string name] => Streams.GetValueOrDefault(name);
    }

    private CompoundFile(byte[] content)
    {
        _content = content;
        _budget = content.Length * 2L;
        _sectorSize = 1 << Math.Clamp((int)BinaryPrimitives.ReadUInt16LittleEndian(content.AsSpan(30)), 7, 12);
        _miniSectorSize = 1 << Math.Clamp((int)BinaryPrimitives.ReadUInt16LittleEndian(content.AsSpan(32)), 4, 9);
        _miniStreamLimit = Number(56);

        var fatSectors = Enumerable.Range(0, HeaderFatSectors).Select(i => Number(76 + (4 * i))).ToList();
        var next = Number(68);
        for (var i = 0; next < LastSector && i < content.Length / _sectorSize; i++)
        {
            var more = Numbers(Sector(next));
            fatSectors.AddRange(more.SkipLast(1));
            next = more.Length > 0 ? more[^1] : LastSector;
        }

        _fat = fatSectors.Where(s => s < LastSector).Take(content.Length / _sectorSize).SelectMany(s => Numbers(Sector(s))).ToArray();
        _directory = Chain(Number(48), long.MaxValue);
        _miniFat = Numbers(Chain(Number(60), long.MaxValue));

        // The tables and the directory can be anywhere, only the content matters
        IsInPieces = IsIncomplete = false;
        _miniStream = _directory.Length < EntrySize ? [] : Chain(DirectoryNumber(0, 116), DirectoryNumber(0, 120));
        Root = _directory.Length < EntrySize ? new Storage(new Dictionary<string, byte[]>(), new Dictionary<string, Storage>(), Guid.Empty) : ReadStorage(0, [], depth: 0);
    }

    public Storage Root { get; }

    public int Length => _content.Length;

    /// <summary>A stream is spread over the file, so that its content is not there in one piece.</summary>
    public bool IsInPieces { get; private set; }

    /// <summary>Something was left out: it is damaged, there twice, or beyond the limits.</summary>
    public bool IsIncomplete { get; private set; }

    /// <summary>Returns nothing when the file is damaged beyond reading.</summary>
    public static CompoundFile? Open(byte[] content)
    {
        if (content.Length < 512 || !content.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0]))
        {
            return null;
        }

        var file = new CompoundFile(content);
        return file._directory.Length < EntrySize ? null : file;
    }

    private Storage ReadStorage(uint storage, HashSet<uint> seen, int depth)
    {
        var streams = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        var storages = new Dictionary<string, Storage>(StringComparer.OrdinalIgnoreCase);

        // The entries of a storage form a binary tree
        var waiting = new Stack<uint>([DirectoryNumber(storage, 76)]);
        while (waiting.TryPop(out var index))
        {
            if (index >= _directory.Length / EntrySize)
            {
                continue;
            }

            // Two storages can point to the same entry, and only the first one that is read has it
            if (seen.Count >= MaxEntries || !seen.Add(index))
            {
                IsIncomplete = true;
                continue;
            }

            waiting.Push(DirectoryNumber(index, 68));
            waiting.Push(DirectoryNumber(index, 72));
            var entry = _directory.AsSpan((int)index * EntrySize, EntrySize);
            var nameLength = Math.Clamp(BinaryPrimitives.ReadUInt16LittleEndian(entry[64..]) - 2, 0, 62);
            var name = Encoding.Unicode.GetString(entry[..(nameLength & ~1)]);
            if (entry[66] == 1)
            {
                // Reading can find out itself that something is missing, so it has to be done before the flag is read
                var isAdded = depth < MaxDepth && storages.TryAdd(name, ReadStorage(index, seen, depth + 1));
                IsIncomplete |= !isAdded;
            }
            else if (entry[66] == 2)
            {
                var size = DirectoryNumber(index, 120);
                var start = DirectoryNumber(index, 116);
                var isAdded = streams.TryAdd(name, size < _miniStreamLimit ? MiniChain(start, size) : Chain(start, size));
                IsIncomplete |= !isAdded;
            }
            else
            {
                IsIncomplete = true;
            }
        }

        return new Storage(streams, storages, new Guid(_directory.AsSpan(((int)storage * EntrySize) + 80, 16)));
    }

    private byte[] Chain(uint sector, long size)
    {
        // Counting first saves a copy of what can be most of the file
        var sectors = new List<uint>();
        var length = 0L;
        for (var i = 0; sector < _fat.Length && i <= _fat.Length && length < size && _budget > 0; i++, sector = _fat[sector])
        {
            var part = Sector(sector).Length;
            sectors.Add(sector);
            length += Math.Min(part, size - length);
            _budget -= part + 1;
            IsInPieces |= _fat[sector] != sector + 1 && _fat[sector] < LastSector;
        }

        var data = new byte[length];
        var at = 0;
        foreach (var part in sectors)
        {
            var bytes = Sector(part);
            bytes = bytes[..Math.Min(bytes.Length, data.Length - at)];
            bytes.CopyTo(data.AsSpan(at));
            at += bytes.Length;
        }

        IsIncomplete |= data.Length < size;
        return data;
    }

    private byte[] MiniChain(uint sector, long size)
    {
        using var data = new MemoryStream();
        for (var i = 0; sector < _miniFat.Length && i <= _miniFat.Length && data.Length < size && _budget > 0; i++, sector = _miniFat[sector])
        {
            var start = (long)sector * _miniSectorSize;
            if (start >= _miniStream.Length)
            {
                break;
            }

            var part = _miniStream.AsSpan((int)start, (int)Math.Min(_miniSectorSize, _miniStream.Length - start));
            data.Write(part[..(int)Math.Min(part.Length, size - data.Length)]);
            _budget -= part.Length + 1;
            IsInPieces |= _miniFat[sector] != sector + 1 && _miniFat[sector] < LastSector;
        }

        IsIncomplete |= data.Length < size;
        return data.ToArray();
    }

    private ReadOnlySpan<byte> Sector(uint sector)
    {
        var start = (sector + 1L) * _sectorSize;
        return start >= _content.Length ? [] : _content.AsSpan((int)start, (int)Math.Min(_sectorSize, _content.Length - start));
    }

    private uint Number(int offset) => BinaryPrimitives.ReadUInt32LittleEndian(_content.AsSpan(offset));

    private uint DirectoryNumber(uint entry, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(_directory.AsSpan(((int)entry * EntrySize) + offset));

    private static uint[] Numbers(ReadOnlySpan<byte> bytes)
    {
        var numbers = new uint[bytes.Length / 4];
        for (var i = 0; i < numbers.Length; i++)
        {
            numbers[i] = BinaryPrimitives.ReadUInt32LittleEndian(bytes[(i * 4)..]);
        }

        return numbers;
    }
}
