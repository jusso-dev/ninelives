using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Runtime.ExceptionServices;
using System.Text;

namespace NineLives.Core.Services;

/// <param name="Content">Null when the file was not read.</param>
/// <param name="Problem">Why the file was not read, or not completely.</param>
internal readonly record struct ArchivedFile(string Name, byte[]? Content, ArchiveProblem Problem);

internal enum ArchiveProblem
{
    None,
    Limit,
    Password,
    Damaged,
    TimedOut,

    /// <summary>The archive itself is damaged, so there may be files that nobody knows of.</summary>
    ArchiveDamaged
}

/// <summary>Reads the files inside an archive into memory. Nothing is written to disk, so their paths do not matter.</summary>
internal static class ArchiveFiles
{
    public const string Zip = "ZIP Archive";
    public const string Gzip = "GZIP Archive";
    public const string Tar = "TAR Archive";
    public const string Iso = "ISO Disk Image";
    public const string Tnef = "Outlook Attachment Container (winmail.dat)";
    public const string OneNote = "OneNote Document";
    public const string SevenZip = "7-Zip Archive";
    public const string Rar = "RAR Archive";
    public const string Cabinet = "Cabinet Archive";
    public const string Mailbox = "Mailbox File (mbox)";
    public const string Uuencoded = "Uuencoded Archive";
    public const string OfficeDocument = "Office Open XML Document (OOXML)";

    private const int MaxListed = 2000;
    private const int MaxParts = 10_000;
    private const int MaxEntries = 200_000;
    private const int MaxJoinedZips = 10;
    private const int ZipEnd = 22;
    private const int TarBlock = 512;
    private const int MaxTarNameLength = 64 * 1024;

    public static bool IsArchive(string type) => type is Zip or Gzip or Tar or Iso or Tnef or OneNote or SevenZip or Rar or Cabinet or Mailbox or Uuencoded or OfficeDocument or SignedFile.Signature;

    public static IEnumerable<ArchivedFile> Read(string type, string archiveName, byte[] archive, AnalysisBudget budget) =>
        Read(Open(type, archiveName, archive, budget), budget, type == Gzip ? () => OpenWithoutChecksum(archive) : null);

    /// <param name="alternative">Another way to open a file that is damaged.</param>
    public static IEnumerable<ArchivedFile> Read(IEnumerable<(string Name, Func<Stream>? Open)> source, AnalysisBudget budget, Func<Stream>? alternative = null)
    {
        using var files = source.GetEnumerator();
        for (var listed = 0; ; listed++)
        {
            ArchivedFile file;
            try
            {
                if (!files.MoveNext())
                {
                    yield break;
                }

                file = listed < MaxListed ? ReadContent(files.Current.Name, files.Current.Open, budget) : new ArchivedFile(string.Empty, null, ArchiveProblem.ArchiveDamaged);
                if (alternative is not null && file is { Content: null, Problem: ArchiveProblem.Damaged })
                {
                    file = ReadContent(file.Name, alternative, budget) with { Problem = ArchiveProblem.Damaged };
                }
            }
            catch (Exception ex) when (IsDamage(ex))
            {
                file = new ArchivedFile(string.Empty, null, ArchiveProblem.ArchiveDamaged);
            }

            yield return file;
            if (file.Problem == ArchiveProblem.ArchiveDamaged)
            {
                yield break;
            }
        }
    }

    /// <summary>For a file that is in memory as it is, which saves a copy of it.</summary>
    public static Func<Stream> InMemory(byte[] content) => () => new MemoryStream(content, 0, content.Length, writable: false, publiclyVisible: true);

    /// <summary>
    /// True for the header of a TAR file. Its checksum is what every program checks, while the signature is missing in
    /// older files and easily written into others.
    /// </summary>
    public static bool IsTar(ReadOnlySpan<byte> content)
    {
        const int checksumOffset = 148;
        const int checksumLength = 8;
        if (content.Length < TarBlock || content[0] == 0)
        {
            return false;
        }

        var sum = 0L;
        for (var i = 0; i < TarBlock; i++)
        {
            sum += i is >= checksumOffset and < checksumOffset + checksumLength ? ' ' : content[i];
        }

        return ReadNumber(content.Slice(checksumOffset, checksumLength)) == sum;
    }

    /// <summary>
    /// True when a ZIP file ends here, whatever is in front of it. Its directory is at the end, so a picture or a text can
    /// be an archive or a Java program at the same time.
    /// </summary>
    public static bool EndsLikeAZip(ReadOnlySpan<byte> content) =>
        IndexOfZipEnd(content) is var end and >= 0 && content.Slice(end + 10, 2) is not [0, 0];

    /// <summary>True when nothing follows the ZIP file, which says itself how long the comment at its end is.</summary>
    public static bool IsZipToTheEnd(ReadOnlySpan<byte> content) =>
        IndexOfZipEnd(content) is var end and >= 0 && end + ZipEnd + BinaryPrimitives.ReadUInt16LittleEndian(content[(end + 20)..]) >= content.Length;

    /// <summary>
    /// Opens the ZIP files in a file, the last one first. When several are joined, programs disagree about which one they
    /// show. The caller must be done with one before it asks for the next.
    /// </summary>
    public static IEnumerable<ZipArchive> OpenZips(byte[] content)
    {
        var length = content.Length;
        var hasUnlistedFiles = false;
        for (var count = 0; count == 0 || EndsLikeAZip(content.AsSpan(0, length)); count++)
        {
            if (count == MaxJoinedZips)
            {
                throw new InvalidDataException("Too many archives are joined.");
            }

            var (start, firstFile) = LocateZip(content.AsSpan(0, length), ref hasUnlistedFiles);
            using var zip = new ZipArchive(new MemoryStream(content, start, length - start, writable: false), ZipArchiveMode.Read);
            yield return zip;
            length = firstFile;
        }

        if (hasUnlistedFiles || content.AsSpan(0, length).StartsWith("PK\u0003\u0004"u8))
        {
            throw new InvalidDataException("The archive has files that its directory does not list.");
        }
    }

    private static int IndexOfZipEnd(ReadOnlySpan<byte> content)
    {
        var tail = Math.Max(0, content.Length - ZipEnd - ushort.MaxValue);
        return content[tail..].LastIndexOf("PK\u0005\u0006"u8) is var end and >= 0 && content.Length - tail - end >= ZipEnd ? tail + end : -1;
    }

    /// <summary>
    /// Finds where the last ZIP file begins, and the first file in it. Positions in it count from its own beginning, which
    /// .NET takes for the beginning of everything, while other programs allow for what is in front.
    /// </summary>
    /// <param name="hasUnlistedFiles">Becomes true when there is a file behind another one that the directory does not list.</param>
    private static (int Start, int FirstFile) LocateZip(ReadOnlySpan<byte> content, ref bool hasUnlistedFiles)
    {
        const int entryLength = 46;
        var end = IndexOfZipEnd(content);
        if (end < 0)
        {
            return (0, 0);
        }

        var offset = BinaryPrimitives.ReadUInt32LittleEndian(content[(end + 16)..]);
        var directory = end - (long)BinaryPrimitives.ReadUInt32LittleEndian(content[(end + 12)..]);
        var start = directory - offset;
        if (directory == end)
        {
            // It lists nothing, so everything else is in front of it
            return (end, end);
        }

        if (start <= 0 || !IsZipEntry(content, directory))
        {
            (start, directory) = (0, offset);
        }

        var firstFile = directory;
        var files = new Dictionary<long, long>();
        for (var entry = directory; entry + entryLength <= end && IsZipEntry(content, entry);)
        {
            var header = content.Slice((int)entry, entryLength);
            var file = start + BinaryPrimitives.ReadUInt32LittleEndian(header[42..]);
            firstFile = Math.Min(firstFile, file);
            files[file] = BinaryPrimitives.ReadUInt32LittleEndian(header[20..]);
            entry += entryLength + BinaryPrimitives.ReadUInt16LittleEndian(header[28..]) + BinaryPrimitives.ReadUInt16LittleEndian(header[30..]) + BinaryPrimitives.ReadUInt16LittleEndian(header[32..]);
        }

        foreach (var (file, packedLength) in files)
        {
            const int fileHeader = 30;
            if (file < 0 || file + fileHeader > directory)
            {
                continue;
            }

            var names = content[((int)file + 26)..];
            var next = file + fileHeader + BinaryPrimitives.ReadUInt16LittleEndian(names) + BinaryPrimitives.ReadUInt16LittleEndian(names[2..]) + packedLength;
            foreach (var checksum in (ReadOnlySpan<int>)[0, 12, 16, 20, 24])
            {
                // The lengths and the checksum can be behind the content, in several forms
                hasUnlistedFiles |= next + checksum + 4 <= directory && content[(int)(next + checksum)..].StartsWith("PK\u0003\u0004"u8) && !files.ContainsKey(next + checksum);
            }
        }

        return ((int)start, firstFile < end ? (int)firstFile : 0);
    }

    private static bool IsZipEntry(ReadOnlySpan<byte> content, long position) =>
        position >= 0 && position < content.Length && content[(int)position..].StartsWith("PK\u0001\u0002"u8);

    private static bool IsDamage(Exception exception) =>
        exception is InvalidDataException or IOException or NotSupportedException or ArgumentException or FormatException or InvalidOperationException or OverflowException or IndexOutOfRangeException;

    /// <returns>The files, with null instead of a way to open those that are protected with a password.</returns>
    private static IEnumerable<(string Name, Func<Stream>? Open)> Open(string type, string archiveName, byte[] archive, AnalysisBudget budget)
    {
        switch (type)
        {
            case Uuencoded:
                var encoded = Encoding.Latin1.GetString(archive);
                foreach (var file in EmailParser.ReadUuencoded(encoded))
                {
                    yield return (file.Name, () => new MemoryStream(file.Content, writable: false));
                }

                if (!EmailParser.IsWithinLimit(encoded))
                {
                    throw new InvalidDataException("There are too many files in it.");
                }

                break;

            case Mailbox:
                foreach (var (index, email) in MailboxFile.Split(archive).Index())
                {
                    yield return ($"email-{(index + 1).ToString(CultureInfo.InvariantCulture)}.eml", () => new MemoryStream(archive, email.Start, email.Length, writable: false));
                }

                break;

            case Zip or OfficeDocument:
                foreach (var zip in OpenZips(archive))
                {
                    var isDocument = OfficeText.IsDocument(zip);
                    var list = isDocument ? PartList.Read(zip) : null;
                    var parts = 0;
                    var password = ArchivePasswords.FindFor(zip, budget);
                    if (password is not null)
                    {
                        budget.NoteOpenedWith(archive, password);
                    }

                    var entries = zip.Entries.Where(e => e.Name.Length > 0 || e.Length > 0);
                    foreach (var entry in isDocument ? entries : MostUrgentFirst(entries, e => e.FullName).OrderBy(e => e.Length > AnalysisBudget.MaxBytes))
                    {
                        // Each part is opened to see what it is, and a list can name the same one again and again
                        if (isDocument && (++parts > MaxParts || budget.IsOutOfTime))
                        {
                            throw new InvalidDataException("The document has too many parts.");
                        }

                        // The parts of a document are read as a whole elsewhere. Anything else in it is a file of its own.
                        if (entry.IsEncrypted || list is null || !IsDocumentPart(entry, list))
                        {
                            // A folder has no content, whatever its name ends with
                            yield return (entry.Name.Length > 0 ? entry.Name : entry.FullName.Trim('/', '\\'), !entry.IsEncrypted ? entry.Open : password is null ? null : () => entry.Open(password));
                        }
                    }
                }

                break;

            case Gzip:
                var name = Path.GetFileName(archiveName);
                yield return (
                    name.EndsWith(".tgz", StringComparison.OrdinalIgnoreCase) ? Path.ChangeExtension(name, ".tar")
                        : name.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? name[..^3]
                        : $"{name} (unpacked)",
                    () => new GZipStream(new MemoryStream(archive, writable: false), CompressionMode.Decompress));
                break;

            case Tar or Iso or Rar:
                // Whatever is behind a damaged place, what is in front of it was read
                var (known, damage) = UntilDamage(type == Tar ? OpenTar(archive) : type == Iso ? IsoImage.Read(archive) : RarFile.Read(archive));
                budget.HasUnusablePassword |= type == Rar && known.Exists(f => f.Open is null);
                foreach (var (path, open) in MostUrgentFirst(known, f => f.Name))
                {
                    yield return (type == Tar ? Path.GetFileName(path) : path, open);
                }

                damage?.Throw();
                break;

            default:
                foreach (var file in type switch
                {
                    OneNote => OneNoteFile.Read(archive),
                    SevenZip => SevenZipFile.Read(archive, budget),
                    Cabinet => CabinetFile.Read(archive),
                    SignedFile.Signature => SignedFile.Read(archiveName, archive),
                    _ => TnefFile.Read(archive)
                })
                {
                    yield return file;
                }

                break;
        }
    }

    /// <summary>
    /// An archive can have more files than are read. A project of software has thousands, and the one that does something
    /// can be the last.
    /// </summary>
    private static IOrderedEnumerable<T> MostUrgentFirst<T>(IEnumerable<T> files, Func<T, string> path) =>
        files.OrderBy(file => StaticArtifactAnalyzer.UrgencyOf(path(file))).ThenBy(file => path(file).Count(ch => ch is '/' or '\\'));

    private static (List<(string Name, Func<Stream>? Open)> Files, ExceptionDispatchInfo? Damage) UntilDamage(IEnumerable<(string Name, Func<Stream>? Open)> source)
    {
        var files = new List<(string Name, Func<Stream>? Open)>();
        try
        {
            files.AddRange(source.Take(MaxEntries));
            return (files, files.Count < MaxEntries ? null : ExceptionDispatchInfo.Capture(new InvalidDataException("The archive has too many files.")));
        }
        catch (Exception ex) when (IsDamage(ex))
        {
            return (files, ExceptionDispatchInfo.Capture(ex));
        }
    }

    /// <summary>With a wrong checksum, .NET returns nothing at all, while other programs warn and unpack the file.</summary>
    private static DeflateStream OpenWithoutChecksum(byte[] archive)
    {
        const int fixedHeader = 10;
        var flags = archive.Length > fixedHeader ? archive[3] : throw new InvalidDataException("The archive is damaged.");
        var start = fixedHeader;
        if ((flags & 4) != 0 && start + 2 <= archive.Length)
        {
            start += 2 + (archive[start] | archive[start + 1] << 8);
        }

        // The name and the comment end with a zero
        foreach (var flag in new[] { 8, 16 })
        {
            if ((flags & flag) != 0)
            {
                start = Array.IndexOf(archive, (byte)0, Math.Min(start, archive.Length)) is var end and >= 0 ? end + 1 : archive.Length;
            }
        }

        start = Math.Min(start + ((flags & 2) != 0 ? 2 : 0), archive.Length);
        return new DeflateStream(new MemoryStream(archive, start, archive.Length - start, writable: false), CompressionMode.Decompress);
    }

    /// <summary>
    /// .NET has a reader for TAR files, but it reserves as much memory as a header claims to need, so a file of one
    /// kilobyte could ask for two gigabytes.
    /// </summary>
    private static IEnumerable<(string Name, Func<Stream>? Open)> OpenTar(byte[] archive)
    {
        string? longName = null;
        var isEmpty = true;
        for (var offset = 0L; offset + TarBlock <= archive.Length;)
        {
            var header = archive.AsMemory((int)offset, TarBlock);
            if (header.Span[0] == 0)
            {
                // Padding at the end, after which some programs append more
                offset += TarBlock;
                continue;
            }

            var size = ReadNumber(header.Span.Slice(124, 12));
            var start = offset + TarBlock;
            if (!IsTar(header.Span) || size < 0 || start + size > archive.Length)
            {
                throw new InvalidDataException("The archive is damaged.");
            }

            var content = new ArraySegment<byte>(archive, (int)start, (int)size);
            switch ((char)header.Span[156])
            {
                // Programs that do not know a kind take it for a file. These are links, folders, devices and what is said about others.
                case not ('1' or '2' or '3' or '4' or '5' or '6' or 'g' or 'x' or 'L' or 'K' or 'V'):
                    yield return (longName ?? Text(header.Span[..100]), () => new MemoryStream(content.Array!, content.Offset, content.Count, writable: false));
                    longName = null;
                    isEmpty = false;
                    break;
                case 'L' when size <= MaxTarNameLength:
                    longName = Text(content);
                    break;
                case 'x' when size <= MaxTarNameLength:
                    longName = Text(content).Split('\n').Select(line => line.IndexOf(" path=", StringComparison.Ordinal) is var at and >= 0 ? line[(at + 6)..] : null).FirstOrDefault(n => n is not null);
                    break;
            }

            offset = start + ((size + TarBlock - 1) / TarBlock * TarBlock);
        }

        if (isEmpty || longName is not null)
        {
            throw new InvalidDataException("The archive ends before its first file, or after the name of another one.");
        }
    }

    private static string Text(ReadOnlySpan<byte> field)
    {
        var end = field.IndexOf((byte)0);
        return Encoding.UTF8.GetString(end < 0 ? field : field[..end]);
    }

    /// <summary>Octal digits or, for large files, a binary number. Returns -1 for anything else.</summary>
    private static long ReadNumber(ReadOnlySpan<byte> field)
    {
        if ((field[0] & 0x80) != 0)
        {
            var value = field[0] & 0x7FL;
            foreach (var part in field[1..])
            {
                if (value > int.MaxValue)
                {
                    return -1;
                }

                value = value << 8 | part;
            }

            return value;
        }

        var digits = Encoding.ASCII.GetString(field).Trim(' ', '\0');
        return digits.Length > 0 && digits.All(ch => ch is >= '0' and <= '7') ? Convert.ToInt64(digits, 8) : -1;
    }

    /// <summary>
    /// Text parts are read elsewhere. Pictures, fonts and settings say nothing, but only if they are what their name
    /// says: an embedded object works from any folder and with any name.
    /// </summary>
    private static bool IsDocumentPart(ZipArchiveEntry entry, PartList list)
    {
        if (list.Foreign.Contains(entry.FullName) || ReadStart(entry) is not { } start || StartsLikeAFile(start))
        {
            return false;
        }

        const int maxProbe = 1024;

        // Word takes in pages, web archives and other documents as well, and a list says what they are, not their name
        return Path.GetExtension(entry.Name).ToLowerInvariant() switch
        {
            ".xml" or ".rels" or ".vml" => IsTextPart(entry),
            ".rdf" => OfficeText.IsMarkup(start) && !IsPage(entry),
            ".bin" or ".png" or ".jpg" or ".jpeg" or ".gif" or ".bmp" or ".tif" or ".tiff" or ".emf" or ".wmf" or ".svm" or ".odttf" or ".fntdata" or ".ttf" or ".wdp" => !IsText(start),
            // Power BI keeps its report as a text without a name for its kind
            "" => entry.Name == "mimetype" || !(IsText(start) || StaticArtifactAnalyzer.ReadUtf16(ReadStart(entry, maxProbe) ?? []) is not null),
            // No program opens these on their own
            ".dat" => list.Packed.Contains(entry.FullName),
            _ => false
        };
    }

    /// <summary>
    /// False for a page, for instructions to build a program, and for a file whose first element is not where it can be found.
    /// The list of a document, or something that looks like one, can be there to hide these.
    /// </summary>
    private static bool IsTextPart(ZipArchiveEntry entry)
    {
        const int maxFront = 64 * 1024;
        try
        {
            using var part = new LimitedStream(entry.Open(), maxFront);
            return OfficeText.ReadRoot(part).Name is not ("" or "Project") and var name && !OfficeText.IsPageName(name);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException)
        {
            return true;
        }
    }

    /// <summary>The pictures that a document shows, the smallest ones first. A code is much smaller than a photo.</summary>
    public static IEnumerable<byte[]> ReadPictures(byte[] document)
    {
        const int maxLength = 20 * 1024 * 1024;
        const int maxPictures = 200;
        foreach (var zip in OpenZips(document))
        {
            foreach (var entry in zip.Entries.Where(e => !e.IsEncrypted && e.Length is > 0 and <= maxLength &&
                Path.GetExtension(e.Name).ToLowerInvariant() is ".png" or ".jpg" or ".jpeg" or ".jfif" or ".jpe" or ".gif" or ".bmp" or ".webp" or ".tif" or ".tiff" && !e.FullName.StartsWith("docProps/", StringComparison.OrdinalIgnoreCase)).OrderBy(e => e.Length).Take(maxPictures))
            {
                var picture = new MemoryStream();
                try
                {
                    using var stream = new LimitedStream(entry.Open(), maxLength);
                    stream.CopyTo(picture);
                }
                catch (Exception ex) when (IsDamage(ex))
                {
                    // What came before the damage is shown
                }

                yield return picture.ToArray();
            }
        }
    }

    /// <summary>True for a part that is a page or a drawing, whatever its name is.</summary>
    public static bool IsPage(ZipArchiveEntry entry)
    {
        const int maxFront = 64 * 1024;
        try
        {
            // Illustrator writes the first element with an abbreviation that only a full XML reader understands
            using var part = new LimitedStream(entry.Open(), maxFront);
            return OfficeText.IsPage(part) || StaticArtifactAnalyzer.IsPage(Encoding.UTF8.GetString(ReadStart(entry, maxFront) ?? []));
        }
        catch (Exception ex) when (IsDamage(ex))
        {
            return false;
        }
    }

    /// <summary>Pictures, fonts and settings of printers are never text, not even their first bytes.</summary>
    private static bool IsText(ReadOnlySpan<byte> start) => !start.IsEmpty && !start.ContainsAnyExcept(TextBytes);

    private static readonly SearchValues<byte> TextBytes = SearchValues.Create([(byte)'\t', (byte)'\r', (byte)'\n', 0xEF, 0xBB, 0xBF, .. Enumerable.Range(0x20, 0x5F).Select(b => (byte)b)]);

    /// <summary>Returns null for a file that cannot be read.</summary>
    public static byte[]? ReadStart(ZipArchiveEntry entry, int length = 16)
    {
        try
        {
            using var stream = entry.Open();
            var start = new byte[length];
            return start[..stream.ReadAtLeast(start, start.Length, throwOnEndOfStream: false)];
        }
        catch (Exception ex) when (IsDamage(ex))
        {
            return null;
        }
    }

    /// <summary>OLE objects, archives, programs, and PDF and RTF files.</summary>
    private static bool StartsLikeAFile(ReadOnlySpan<byte> start) =>
        start.StartsWith((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0]) || start.StartsWith("PK"u8) || start.StartsWith("MZ"u8) ||
        start.StartsWith("%PDF"u8) || start.StartsWith("{\\rt"u8);

    private static ArchivedFile ReadContent(string name, Func<Stream>? open, AnalysisBudget budget)
    {
        if (open is null)
        {
            budget.NeedsPassword = true;
            return new ArchivedFile(name, null, ArchiveProblem.Password);
        }

        if (budget.IsOutOfTime)
        {
            return new ArchivedFile(name, null, ArchiveProblem.TimedOut);
        }

        if (budget.IsUsedUp)
        {
            return new ArchivedFile(name, null, ArchiveProblem.Limit);
        }

        budget.FilesLeft--;
        using var content = new MemoryStream();
        try
        {
            using var stream = open();
            if (stream is MemoryStream whole && whole.TryGetBuffer(out var existing) && existing.Count == existing.Array!.Length)
            {
                return budget.Take(existing.Count) ? new ArchivedFile(name, existing.Array, ArchiveProblem.None) : new ArchivedFile(name, null, ArchiveProblem.Limit);
            }

            var buffer = new byte[64 * 1024];
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (budget.IsOutOfTime)
                {
                    return new ArchivedFile(name, null, ArchiveProblem.TimedOut);
                }

                if (!budget.Take(read))
                {
                    // The beginning alone would get a hash that nobody knows
                    return new ArchivedFile(name, null, ArchiveProblem.Limit);
                }

                content.Write(buffer, 0, read);
            }

            return new ArchivedFile(name, content.ToArray(), ArchiveProblem.None);
        }
        catch (Exception ex) when (IsDamage(ex))
        {
            // Other programs unpack a file with a wrong checksum, or as much of it as there is
            return new ArchivedFile(name, content.Length > 0 ? content.ToArray() : null, ArchiveProblem.Damaged);
        }
    }

    /// <summary>What was left out of an archive, as findings.</summary>
    public static IEnumerable<string> DescribeProblems(string archiveName, IEnumerable<ArchivedFile> files)
    {
        foreach (var group in files.Where(f => f.Problem != ArchiveProblem.None).GroupBy(f => f.Problem).OrderBy(g => g.Key))
        {
            var count = group.Count();
            var subject = count == 1 ? $"1 file in {archiveName}" : string.Create(CultureInfo.InvariantCulture, $"{count} files in {archiveName}");
            if (group.Key == ArchiveProblem.TimedOut)
            {
                var names = group.Select(f => ArchiveInspector.Printable(f.Name)).Where(n => n.Length > 0).Distinct(StringComparer.Ordinal).ToList();
                var listed = names.Count == 0
                    ? string.Empty
                    : names.Count <= 5
                        ? $" ({string.Join(", ", names)})"
                        : string.Create(CultureInfo.InvariantCulture, $" ({string.Join(", ", names.Take(5))}, and {names.Count - 5} more)");
                yield return $"{subject} could not be read because analysis ran out of time{listed}, so something in it {AnalysisGap.Marker}. Re-upload when the server is less busy, extract and upload the unread files separately, or inspect them in a sandbox.";
                continue;
            }

            yield return group.Key switch
            {
                ArchiveProblem.Limit => $"{subject} went beyond the limits for one upload, so something in it {AnalysisGap.Marker}.",
                ArchiveProblem.Password => $"{subject} cannot be read without a password, so something in it {AnalysisGap.Marker}.",
                ArchiveProblem.Damaged => $"{subject} could not be read completely, so something in it {AnalysisGap.Marker}.",
                _ => $"The archive {archiveName} is damaged or has too many files, so some of them {AnalysisGap.Marker}."
            };
        }
    }
}
