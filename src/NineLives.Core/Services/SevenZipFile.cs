using System.Security.Cryptography;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>
/// Reads a 7-Zip archive. Its list of files is at the end and mostly compressed itself. Several files are compressed as one
/// stream, so the files in front of the wanted one have to be unpacked, too.
/// </summary>
internal static class SevenZipFile
{
    private const int HeaderLength = 32;
    private const int MaxUnpacked = 32 * 1024 * 1024;
    private const int MaxHeaderLength = 8 * 1024 * 1024;
    private const int MaxCount = 200_000;

    // Archives with several streams could make each of them expand to the limit
    private const long MaxWork = 3L * MaxUnpacked;

    private enum Id : byte
    {
        End = 0,
        Header = 1,
        ArchiveProperties = 2,
        AdditionalStreams = 3,
        MainStreams = 4,
        Files = 5,
        PackInfo = 6,
        UnpackInfo = 7,
        SubStreams = 8,
        Size = 9,
        Checksum = 0x0A,
        Folder = 0x0B,
        UnpackSizes = 0x0C,
        StreamCounts = 0x0D,
        EmptyStreams = 0x0E,
        EmptyFiles = 0x0F,
        Names = 0x11,
        EncodedHeader = 0x17
    }

    private sealed record Coder(ulong Method, byte[] Properties, int Inputs, int Outputs);

    /// <summary>Files that are compressed as one stream.</summary>
    private sealed record Folder(List<Coder> Coders, List<(int Input, int Output)> Links, List<int> PackedInputs)
    {
        public long[] UnpackedLengths { get; set; } = [];
        public long[] FileLengths { get; set; } = [];
        public uint? Checksum { get; set; }
        public uint?[] FileChecksums { get; set; } = [];

        /// <summary>The length of what comes out at the end, which is not the input of another step.</summary>
        public long Length => Enumerable.Range(0, UnpackedLengths.Length).Where(i => Links.All(l => l.Output != i)).Select(i => UnpackedLengths[i]).FirstOrDefault();
    }

    private sealed record Streams(long PackedStart, long[] PackedLengths, List<Folder> Folders)
    {
        public static readonly Streams None = new(0, [], []);
    }

    public static bool Is(ReadOnlySpan<byte> content) => content.StartsWith((ReadOnlySpan<byte>)[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);

    /// <summary>Returns where an archive begins, also behind something else, or -1. The version follows its mark.</summary>
    public static int Find(ReadOnlySpan<byte> content) => content.IndexOf((ReadOnlySpan<byte>)[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0]);

    /// <returns>The files, with null instead of a way to open those that are protected with a password.</returns>
    public static IEnumerable<(string Name, Func<Stream>? Open)> Read(byte[] archive, AnalysisBudget budget)
    {
        var original = archive;
        string? password = null;
        var keys = new Keys(budget);
        archive = Is(archive) ? archive : archive[Math.Max(0, Find(archive))..];
        if (archive.Length < HeaderLength)
        {
            throw new InvalidDataException("The archive is cut off.");
        }

        var start = HeaderLength + (long)BinaryPrimitives.ReadUInt64LittleEndian(archive.AsSpan(12));
        var length = (long)BinaryPrimitives.ReadUInt64LittleEndian(archive.AsSpan(20));
        if (length == 0)
        {
            // An empty archive ends here. In a longer one, 7-Zip looks for the list of files itself.
            if (archive.Length == HeaderLength)
            {
                yield break;
            }

            throw new InvalidDataException("The archive does not say where its list of files is.");
        }

        var workLeft = MaxWork;
        var header = Slice(archive, start, length);
        for (var layers = 0; header.Count > 0 && header[0] == (byte)Id.EncodedHeader; layers++)
        {
            const int maxLayers = 4;
            var reader = new Reader(header[1..]);
            var streams = ReadStreams(reader);
            if (layers == maxLayers || streams.Folders.Count == 0)
            {
                throw new InvalidDataException("The list of files is damaged.");
            }

            if (IsEncrypted(streams.Folders[0]))
            {
                password ??= FindPassword(archive, streams, 0, keys, null, list => list.Length > 0 && list[0] is (byte)Id.Header or (byte)Id.EncodedHeader)?.Password;
                if (password is null)
                {
                    // Not even the names can be read
                    yield return ("encrypted list of files", null);
                    yield break;
                }

                budget.NoteOpenedWith(original, password);
            }

            header = new ArraySegment<byte>(Unpack(archive, streams, 0, MaxHeaderLength, ref workLeft, password, keys));
        }

        var (files, main) = ReadHeader(new Reader(header));
        var folder = 0;
        var fileInFolder = 0;
        var offset = 0L;
        byte[]? unpacked = null;
        var searched = -1;
        var isLocked = false;
        var damaged = -1;
        foreach (var (name, hasContent) in files)
        {
            var fileName = Path.GetFileName(name.Replace('\\', '/'));
            if (!hasContent)
            {
                yield return (fileName, () => Stream.Null);
                continue;
            }

            while (folder < main.Folders.Count && fileInFolder >= main.Folders[folder].FileLengths.Length)
            {
                (folder, fileInFolder, offset, unpacked) = (folder + 1, 0, 0, null);
            }

            if (folder >= main.Folders.Count)
            {
                throw new InvalidDataException("There are more names than files.");
            }

            var (index, from, size) = (folder, offset, main.Folders[folder].FileLengths[fileInFolder]);
            var checksum = main.Folders[folder].FileChecksums.ElementAtOrDefault(fileInFolder);
            if (searched != index)
            {
                // Each part of the archive can have a password of its own
                searched = index;
                isLocked = false;
                if (IsEncrypted(main.Folders[index]))
                {
                    var found = FindPassword(archive, main, index, keys, password, data => IsRight(main.Folders[index], data));
                    isLocked = found is null;
                    if (found is { } right)
                    {
                        (password, unpacked) = (right.Password, right.Data);
                        budget.NoteOpenedWith(original, password);
                    }
                }
            }

            offset += size;
            fileInFolder++;
            yield return (fileName, isLocked ? null : () =>
            {
                // The others in a damaged stream are lost as well, and trying again costs as much as the first time
                if (damaged == index)
                {
                    throw new InvalidDataException("The compressed data is damaged.");
                }

                damaged = unpacked is null ? index : damaged;
                unpacked ??= Unpack(archive, main, index, MaxUnpacked, ref workLeft, password, keys);
                damaged = -1;
                return from + size > unpacked.Length ? throw new InvalidDataException("The file is damaged, or behind too many others.")
                    : IsEncrypted(main.Folders[index]) && checksum is not null && ArchivePasswords.ChecksumOf(unpacked.AsSpan((int)from, (int)size)) != checksum ? throw new InvalidDataException("The file is damaged, or has another password.")
                    : new MemoryStream(unpacked, (int)from, (int)size, writable: false);
            }
            );
        }

        if (HasMore(main, folder, fileInFolder))
        {
            throw new InvalidDataException("There are more files than names.");
        }
    }

    /// <summary>Content without a name is there for nobody but a program that reads the archive in another way.</summary>
    private static bool HasMore(Streams streams, int folder, int fileInFolder) =>
        streams.Folders.Skip(folder + 1).Any(f => f.FileLengths.Length > 0) || (folder < streams.Folders.Count && fileInFolder < streams.Folders[folder].FileLengths.Length);

    private const ulong AesMethod = 0x06F10701;
    private const ulong Lzma2 = 0x21;
    private const ulong Lzma = 0x030101;

    private static bool IsEncrypted(Folder folder) => folder.Coders.Any(c => c.Method == AesMethod);

    /// <summary>Files that are only stored come out of every password, so only their checksum says whether it is the right one.</summary>
    private static bool IsRight(Folder folder, byte[] data)
    {
        var at = 0L;
        for (var i = 0; i < folder.FileLengths.Length && data.Length == folder.Length; at += folder.FileLengths[i], i++)
        {
            if (folder.FileChecksums.ElementAtOrDefault(i) is { } checksum)
            {
                return at + folder.FileLengths[i] <= data.Length && ArchivePasswords.ChecksumOf(data.AsSpan((int)at, (int)folder.FileLengths[i])) == checksum;
            }
        }

        return data.Length == folder.Length && folder.Coders.Any(c => c.Method is Lzma or Lzma2);
    }

    /// <param name="likely">The password of another part of the archive.</param>
    private static (string Password, byte[] Data)? FindPassword(byte[] archive, Streams streams, int index, Keys keys, string? likely, Func<byte[], bool> isRight)
    {
        if (streams.Folders[index].Length > AnalysisBudget.MaxBytes)
        {
            return null;
        }

        foreach (var password in (likely is null ? [] : new[] { likely }).Concat(ArchivePasswords.Candidates(keys.Budget)).Distinct(StringComparer.Ordinal))
        {
            var workLeft = (long)AnalysisBudget.MaxBytes;
            try
            {
                if (!keys.Budget.IsOutOfTime && Unpack(archive, streams, index, AnalysisBudget.MaxBytes, ref workLeft, password, keys) is var data && isRight(data))
                {
                    return (password, data);
                }
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or ArgumentException or IndexOutOfRangeException or OverflowException)
            {
                // Another password
            }
        }

        return null;
    }

    /// <summary>The keys of an archive. Every part of it can have the same one, which takes long to calculate.</summary>
    private sealed class Keys(AnalysisBudget budget)
    {
        private readonly Dictionary<string, byte[]> _known = new(StringComparer.Ordinal);

        public AnalysisBudget Budget => budget;

        public byte[] Get(string password, byte[] salt, int power)
        {
            const int maxPower = 22;
            const int roundsPerUnit = 16;
            var name = $"{power} {Convert.ToHexString(salt)} {password}";
            if (_known.TryGetValue(name, out var known))
            {
                return known;
            }

            if (power > maxPower || !budget.TakeHashRounds((1 << power) / roundsPerUnit))
            {
                throw new InvalidDataException("The key takes too long to calculate.");
            }

            // Many rounds at once, because each call takes longer than the hashing itself
            const int roundsAtOnce = 1024;
            byte[] round = [.. salt, .. Encoding.Unicode.GetBytes(password), .. new byte[sizeof(ulong)]];
            var rounds = new byte[round.Length * roundsAtOnce];
            for (var i = 0; i < roundsAtOnce; i++)
            {
                round.CopyTo(rounds, i * round.Length);
            }

            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            for (var number = 0L; number < 1L << power;)
            {
                var count = (int)Math.Min(roundsAtOnce, (1L << power) - number);
                for (var i = 0; i < count; i++, number++)
                {
                    BinaryPrimitives.WriteInt64LittleEndian(rounds.AsSpan(((i + 1) * round.Length) - sizeof(ulong)), number);
                }

                hash.AppendData(rounds, 0, count * round.Length);
            }

            return _known[name] = hash.GetHashAndReset();
        }
    }

    /// <summary>AES with 256 bits.</summary>
    private static ArraySegment<byte> Decrypt(byte[] settings, ArraySegment<byte> data, long length, string? password, Keys keys)
    {
        const int block = 16;
        if (password is null || settings.Length == 0)
        {
            throw new InvalidDataException("The files are protected with a password.");
        }

        var (saltLength, startLength) = settings.Length > 1 ? (((settings[0] >> 7) & 1) + (settings[1] >> 4), ((settings[0] >> 6) & 1) + (settings[1] & 0x0F)) : (0, 0);
        var front = Math.Min(2, settings.Length);
        if (settings.Length < front + saltLength + startLength)
        {
            throw new InvalidDataException("The settings of the encryption are cut off.");
        }

        var start = new byte[block];
        settings.AsSpan(front + saltLength, startLength).CopyTo(start);
        using var aes = Aes.Create();
        aes.Key = keys.Get(password, settings[front..(front + saltLength)], settings[0] & 0x3F);
        var plain = aes.DecryptCbc(data.AsSpan(0, data.Count / block * block), start, PaddingMode.None);
        return new ArraySegment<byte>(plain, 0, (int)Math.Clamp(length, 0, plain.Length));
    }

    private static ArraySegment<byte> Slice(byte[] archive, long start, long length) =>
        start >= 0 && length >= 0 && start <= archive.Length && length <= archive.Length - start ? new ArraySegment<byte>(archive, (int)start, (int)length) : throw new InvalidDataException("The archive is cut off.");

    /// <summary>Goes through the steps, such as a filter for programs behind the compression.</summary>
    private static byte[] Unpack(byte[] archive, Streams streams, int index, int limit, ref long workLeft, string? password, Keys keys)
    {
        var folder = streams.Folders[index];
        if (folder.PackedInputs.Count != 1 || folder.Coders.Any(c => c.Inputs != 1 || c.Outputs != 1))
        {
            throw new NotSupportedException("The files are compressed in a way that is not read.");
        }

        var packedIndex = streams.Folders.Take(index).Sum(f => f.PackedInputs.Count);
        if (packedIndex >= streams.PackedLengths.Length)
        {
            throw new InvalidDataException("The compressed data is missing.");
        }

        var data = Slice(archive, HeaderLength + streams.PackedStart + streams.PackedLengths.Take(packedIndex).Sum(), streams.PackedLengths[packedIndex]);
        var step = folder.PackedInputs[0];
        for (var steps = 0; steps < folder.Coders.Count; steps++)
        {
            limit = (int)Math.Min(limit, Math.Max(0, workLeft));
            var coder = folder.Coders[step];
            data = coder.Method == AesMethod ? Decrypt(coder.Properties, data, folder.UnpackedLengths[step], password, keys) : Decode(coder, data, folder.UnpackedLengths[step], limit);
            workLeft -= data.Count;
            if (folder.Links.FindIndex(l => l.Output == step) is var link && link < 0)
            {
                return data.Offset == 0 && data.Count == data.Array!.Length ? data.Array : [.. data];
            }

            step = folder.Links[link].Input;
        }

        throw new InvalidDataException("The steps to unpack the files go round in circles.");
    }

    private static ArraySegment<byte> Decode(Coder coder, ArraySegment<byte> data, long length, int limit)
    {
        const ulong stored = 0;
        const ulong delta = 3;
        const ulong x86 = 0x03030103;
        const ulong deflate = 0x040108;
        limit = (int)Math.Clamp(length, 0, limit);
        switch (coder.Method)
        {
            case stored:
                return data[..Math.Min(data.Count, limit)];
            case Lzma:
                return LzmaDecoder.Decode(data, coder.Properties, length, limit);
            case Lzma2:
                return LzmaDecoder.DecodeBlocks(data, limit);
            case deflate:
                using (var output = new MemoryStream())
                {
                    using var input = new LimitedStream(new DeflateStream(new MemoryStream(data.Array!, data.Offset, data.Count, writable: false), CompressionMode.Decompress), limit);
                    input.CopyTo(output);
                    return output.ToArray();
                }

            case delta:
                return UndoDelta([.. data], coder.Properties.Length > 0 ? coder.Properties[0] + 1 : 1);
            case x86:
                return UndoX86([.. data]);
            default:
                throw new NotSupportedException("The files are compressed in a way that is not read.");
        }
    }

    private static byte[] UndoDelta(byte[] data, int distance)
    {
        for (var i = distance; i < data.Length; i++)
        {
            data[i] += data[i - distance];
        }

        return data;
    }

    /// <summary>In programs, jumps are stored with their target instead of the distance, which repeats more often.</summary>
    private static byte[] UndoX86(byte[] data)
    {
        const int instructionLength = 5;
        static bool IsSign(byte value) => value is 0 or 0xFF;
        ReadOnlySpan<bool> allowed = [true, true, true, false, true, false, false, false];
        ReadOnlySpan<byte> bitOf = [0, 1, 2, 2, 3, 3, 3, 3];
        var previousMask = 0u;
        var previous = -instructionLength;
        for (var at = 0; at <= data.Length - instructionLength;)
        {
            if ((data[at] & 0xFE) != 0xE8)
            {
                at++;
                continue;
            }

            var distance = at - previous;
            previous = at;
            if (distance > 3)
            {
                previousMask = 0;
            }
            else
            {
                previousMask = (previousMask << (distance - 1)) & 7;
                if (previousMask != 0 && (!allowed[(int)previousMask] || IsSign(data[at + 4 - bitOf[(int)previousMask]])))
                {
                    previousMask = (previousMask << 1) | 1;
                    at++;
                    continue;
                }
            }

            if (!IsSign(data[at + 4]))
            {
                previousMask = (previousMask << 1) | 1;
                at++;
                continue;
            }

            var source = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at + 1));
            uint target;
            while (true)
            {
                target = source - (uint)(at + instructionLength);
                if (previousMask == 0)
                {
                    break;
                }

                var shift = bitOf[(int)previousMask] * 8;
                if (!IsSign((byte)(target >> (24 - shift))))
                {
                    break;
                }

                source = target ^ ((1u << (32 - shift)) - 1);
            }

            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(at + 1), (target & 0x00FFFFFF) | (0 - ((target >> 24) & 1)) << 24);
            at += instructionLength;
        }

        return data;
    }

    private static (List<(string Name, bool HasContent)> Files, Streams Streams) ReadHeader(Reader reader)
    {
        if (reader.Next() != (byte)Id.Header)
        {
            throw new InvalidDataException("The list of files is damaged.");
        }

        var streams = Streams.None;
        var names = new List<string>();
        var hasNoContent = Array.Empty<bool>();
        var isEmptyFile = Array.Empty<bool>();
        for (var id = (Id)reader.Next(); id != Id.End; id = (Id)reader.Next())
        {
            switch (id)
            {
                case Id.ArchiveProperties:
                    while (reader.Next() != 0)
                    {
                        reader.Skip(reader.Number());
                    }

                    break;
                case Id.AdditionalStreams:
                    ReadStreams(reader);
                    break;
                case Id.MainStreams:
                    streams = ReadStreams(reader);
                    break;
                case Id.Files:
                    var count = reader.Count();
                    for (var property = reader.Number(); property != 0; property = reader.Number())
                    {
                        var part = reader.Take(reader.Number());
                        if (property == (byte)Id.EmptyStreams)
                        {
                            hasNoContent = part.Flags(count);
                        }
                        else if (property == (byte)Id.EmptyFiles)
                        {
                            // The others are folders
                            isEmptyFile = part.Flags(hasNoContent.Count(f => f));
                        }
                        else if (property == (byte)Id.Names && part.Next() == 0)
                        {
                            names.AddRange(part.Text().Split('\0').Take(count));
                        }
                    }

                    names.AddRange(Enumerable.Repeat(string.Empty, count - names.Count));
                    break;
                default:
                    throw new InvalidDataException("The list of files is damaged.");
            }
        }

        var files = new List<(string, bool)>();
        var empty = 0;
        for (var i = 0; i < names.Count; i++)
        {
            var hasContent = i >= hasNoContent.Length || !hasNoContent[i];
            if (hasContent || (empty++ is var index && index < isEmptyFile.Length && isEmptyFile[index]))
            {
                files.Add((names[i], hasContent));
            }
        }

        return (files, streams);
    }

    private static Streams ReadStreams(Reader reader)
    {
        var start = 0L;
        var lengths = Array.Empty<long>();
        var folders = new List<Folder>();
        var hasCounts = false;
        for (var id = (Id)reader.Next(); id != Id.End; id = (Id)reader.Next())
        {
            switch (id)
            {
                case Id.PackInfo:
                    start = reader.Number();
                    var packed = reader.Count();
                    for (var part = (Id)reader.Next(); part != Id.End; part = (Id)reader.Next())
                    {
                        if (part == Id.Size)
                        {
                            lengths = reader.Numbers(packed);
                        }
                        else
                        {
                            reader.Checksums(packed);
                        }
                    }

                    break;
                case Id.UnpackInfo:
                    ReadFolders(reader, folders);
                    break;
                case Id.SubStreams:
                    hasCounts = true;
                    ReadFileLengths(reader, folders);
                    break;
                default:
                    throw new InvalidDataException("The list of streams is damaged.");
            }
        }

        foreach (var folder in folders.Where(_ => !hasCounts))
        {
            folder.FileLengths = [folder.Length];
            folder.FileChecksums = [folder.Checksum];
        }

        return new Streams(start, lengths, folders);
    }

    private static void ReadFolders(Reader reader, List<Folder> folders)
    {
        reader.Expect((byte)Id.Folder);
        var count = reader.Count();
        reader.Expect(0);
        for (var i = 0; i < count; i++)
        {
            folders.Add(ReadFolder(reader));
        }

        reader.Expect((byte)Id.UnpackSizes);
        foreach (var folder in folders)
        {
            folder.UnpackedLengths = reader.Numbers(folder.Coders.Sum(c => c.Outputs));
        }

        for (var part = (Id)reader.Next(); part != Id.End; part = (Id)reader.Next())
        {
            var checksums = reader.Checksums(count);
            for (var i = 0; i < count; i++)
            {
                folders[i].Checksum = checksums[i];
            }
        }
    }

    private static Folder ReadFolder(Reader reader)
    {
        const int maxCoders = 32;
        const int isComplex = 0x10;
        const int hasProperties = 0x20;
        var coders = new List<Coder>();
        var count = reader.Number();
        if (count is < 1 or > maxCoders)
        {
            throw new InvalidDataException("The steps to unpack the files are damaged.");
        }

        for (var i = 0; i < count; i++)
        {
            var flags = reader.Next();
            var method = 0UL;
            for (var n = 0; n < (flags & 0x0F); n++)
            {
                method = method << 8 | reader.Next();
            }

            var (inputs, outputs) = (flags & isComplex) != 0 ? (reader.Number(), reader.Number()) : (1, 1);
            if (inputs is < 1 or > maxCoders || outputs is < 1 or > maxCoders)
            {
                throw new InvalidDataException("The steps to unpack the files are damaged.");
            }

            coders.Add(new Coder(method, (flags & hasProperties) != 0 ? reader.Take(reader.Number()).Rest() : [], (int)inputs, (int)outputs));
        }

        var allInputs = coders.Sum(c => c.Inputs);
        var allOutputs = coders.Sum(c => c.Outputs);
        var links = Enumerable.Range(0, allOutputs - 1).Select(_ => ((int)reader.Below(allInputs), (int)reader.Below(allOutputs))).ToList();
        var packed = allInputs - links.Count;
        var packedInputs = packed == 1 ? Enumerable.Range(0, allInputs).Where(i => links.All(l => l.Item1 != i)).Take(1).ToList()
            : Enumerable.Range(0, Math.Max(0, packed)).Select(_ => (int)reader.Below(allInputs)).ToList();
        return packedInputs.Count > 0 ? new Folder(coders, links, packedInputs) : throw new InvalidDataException("The steps to unpack the files are damaged.");
    }

    private static void ReadFileLengths(Reader reader, List<Folder> folders)
    {
        var counts = Enumerable.Repeat(1, folders.Count).ToArray();
        var hasLengths = false;
        for (var part = (Id)reader.Next(); part != Id.End; part = (Id)reader.Next())
        {
            switch (part)
            {
                case Id.StreamCounts:
                    counts = folders.Select(_ => reader.Count()).ToArray();
                    break;
                case Id.Size:
                    // The last one is what remains
                    hasLengths = true;
                    for (var i = 0; i < folders.Count; i++)
                    {
                        var lengths = counts[i] > 0 ? reader.Numbers(counts[i] - 1) : [];
                        folders[i].FileLengths = counts[i] == 0 ? [] : [.. lengths, Math.Max(0, folders[i].Length - lengths.Sum())];
                    }

                    break;
                case Id.Checksum:
                    var listed = new Queue<uint?>(reader.Checksums(folders.Select((f, i) => counts[i] == 1 && f.Checksum is not null ? 0L : counts[i]).Sum()));
                    for (var i = 0; i < folders.Count; i++)
                    {
                        folders[i].FileChecksums = counts[i] == 1 && folders[i].Checksum is not null ? [folders[i].Checksum] : [.. Enumerable.Range(0, (int)counts[i]).Select(_ => listed.Dequeue())];
                    }

                    break;
                default:
                    throw new InvalidDataException("The list of lengths is damaged.");
            }
        }

        foreach (var folder in folders.Where(f => f.FileChecksums.Length == 0 && f.FileLengths.Length <= 1))
        {
            folder.FileChecksums = [folder.Checksum];
        }

        for (var i = 0; i < folders.Count && !hasLengths; i++)
        {
            folders[i].FileLengths = counts[i] switch { 0 => [], 1 => [folders[i].Length], _ => throw new InvalidDataException("The lengths of the files are missing.") };
        }
    }

    /// <summary>Reads the list of files. Everything in it comes from the file, so each number is checked.</summary>
    private sealed class Reader(ArraySegment<byte> data)
    {
        private int _at;

        private int Left => data.Count - _at;

        public byte Next() => _at < data.Count ? data[_at++] : throw new InvalidDataException("The list of files is cut off.");

        public void Expect(byte value)
        {
            if (Next() != value)
            {
                throw new InvalidDataException("The list of files is damaged.");
            }
        }

        /// <summary>The first bits say how many bytes follow.</summary>
        public long Number()
        {
            var first = Next();
            var value = 0UL;
            for (var i = 0; i < 8; i++)
            {
                var mask = 0x80 >> i;
                if ((first & mask) == 0)
                {
                    value |= (ulong)(first & (mask - 1)) << (8 * i);
                    break;
                }

                value |= (ulong)Next() << (8 * i);
            }

            return value <= long.MaxValue / 4 ? (long)value : throw new InvalidDataException("A number in the list of files is damaged.");
        }

        public long Below(int limit) => Number() is var value && value < limit ? value : throw new InvalidDataException("A number in the list of files is damaged.");

        /// <summary>Nothing is reserved for a number that is larger than what can follow.</summary>
        public int Count() => Number() is var value && value <= Math.Min(MaxCount, data.Count * 8L) ? (int)value : throw new InvalidDataException("A number in the list of files is damaged.");

        public long[] Numbers(int count)
        {
            var numbers = new long[count <= Left ? count : throw new InvalidDataException("The list of files is cut off.")];
            var sum = 0L;
            for (var i = 0; i < count; i++)
            {
                numbers[i] = Number();
                sum = checked(sum + numbers[i]);
            }

            return numbers;
        }

        public bool[] Flags(int count)
        {
            var flags = new bool[count];
            var (bits, mask) = (0, 0);
            for (var i = 0; i < count; i++)
            {
                if (mask == 0)
                {
                    (bits, mask) = (Next(), 0x80);
                }

                flags[i] = (bits & mask) != 0;
                mask >>= 1;
            }

            return flags;
        }

        /// <summary>Checksums are not compared, because a wrong one does not keep other programs from unpacking the file.</summary>
        public uint?[] Checksums(long total)
        {
            var isAll = Next() != 0;
            var count = total <= Math.Min(MaxCount, isAll ? Left / 4 : Left * 8L) ? (int)total : throw new InvalidDataException("A number in the list of files is damaged.");
            var defined = isAll ? Enumerable.Repeat(true, count).ToArray() : Flags(count);
            return defined.Select(isDefined =>
            {
                if (!isDefined)
                {
                    return (uint?)null;
                }

                Skip(4);
                return BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(_at - 4));
            }).ToArray();
        }

        public void Skip(long count) => _at += count <= Left ? (int)count : throw new InvalidDataException("The list of files is cut off.");

        public Reader Take(long count)
        {
            var start = _at;
            Skip(count);
            return new Reader(data.Slice(start, (int)count));
        }

        public byte[] Rest() => [.. data[_at..]];

        public string Text() => Encoding.Unicode.GetString(data[_at..]);
    }
}
