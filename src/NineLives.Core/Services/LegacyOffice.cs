using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <param name="Text">What the document says, when the file itself is not readable text. Null when it is not needed.</param>
/// <param name="Script">The source code of macros, which is compressed in the file.</param>
/// <param name="Listing">Facts in a form the detection rules can match.</param>
/// <param name="Texts">Content that cannot be found in the file as it is, because it was encrypted or is in pieces.</param>
/// <param name="Files">Files that are packed into the document, or the document that was encrypted.</param>
/// <param name="Evasion">How the document hides its content from scanners, although whoever opens it notices nothing.</param>
/// <param name="Gap">Why something may have been missed, or null.</param>
internal sealed record OfficeContents(
    string? Text, string Script, string Listing, IReadOnlyList<byte[]> Texts, IReadOnlyList<(string Name, Func<Stream>? Open)> Files, string? Evasion, string? Gap)
{
    /// <summary>Links with the text that a reader sees.</summary>
    public IReadOnlyList<HtmlLink> Links { get; init; } = [];

    /// <summary>What an analyst wants to know about it, although it says nothing about the risk.</summary>
    public IReadOnlyList<string> Notes { get; init; } = [];

    /// <summary>The texts of an old workbook, which cannot be told from what is behind them in <see cref="Texts"/>.</summary>
    public string CellText { get; init; } = string.Empty;

    /// <summary>The text without what the document hides, or null when it hides nothing.</summary>
    public string? Shown { get; init; }

    /// <summary>All parts of the file are in <see cref="Texts"/> and <see cref="CellText"/>, and searching the file itself would only find wrong ones.</summary>
    public bool ReplacesFile { get; init; }

    /// <summary>There are elements of a web page in it, which a browser shows and runs.</summary>
    public bool HoldsPage { get; init; }

    public static readonly OfficeContents None = new(null, string.Empty, string.Empty, [], [], null, null);
}

/// <summary>
/// Reads the Office formats from before 2007 and what other formats keep in the same container: encrypted documents,
/// macro projects and embedded objects.
/// </summary>
internal static partial class LegacyOffice
{
    /// <summary>The lines that the rules for macros and for the Equation Editor look for.</summary>
    public const string MacroSheet = "Excel 4.0 macro sheet";
    public const string Macros = "object class: macros";
    private const string EquationEditor = "object class: Equation.3";

    private const int MaxScript = 4 * 1024 * 1024;
    private const int MaxText = 12 * 1024 * 1024;

    // Compressed data can go on for megabytes without producing any output
    private const int MaxMacroWork = 64 * 1024 * 1024;
    private const int MaxDepth = 16;
    private const int BeginOfFile = 0x809;
    private const int EndOfFile = 0x0A;
    private const int FilePassword = 0x2F;
    private const int InterfaceHeader = 0xE1;
    private const int Sheet = 0x85;
    private const int LinkedWorkbook = 0x1AE;

    private static readonly Guid EquationEditorClass = new("0002CE02-0000-0000-C000-000000000046");
    private static readonly Guid MathTypeClass = new("0002CE03-0000-0000-C000-000000000046");

    /// <summary>Pictures that no program opens. An object without a class cannot be opened either.</summary>
    private static readonly HashSet<Guid> PictureClasses =
        [Guid.Empty, new("00000315-0000-0000-C000-000000000046"), new("00000316-0000-0000-C000-000000000046"), new("00000319-0000-0000-C000-000000000046")];

    public static OfficeContents Read(CompoundFile? file, AnalysisBudget budget) => file is null
        ? OfficeContents.None with { Gap = $"The document is damaged, so its content {AnalysisGap.Marker}." }
        : Read(file.Root, file.IsInPieces || file.Length > StaticArtifactAnalyzer.MaxBytesToCarve, file.IsIncomplete, budget);

    /// <summary>Reads an object in a container of another kind, whose content is not searched anywhere else.</summary>
    public static OfficeContents Read(CompoundFile.Storage embedded, AnalysisBudget budget) => Read(embedded, isSearchedHere: true, isIncomplete: false, budget);

    /// <param name="isSearchedHere">The text in the file as it is cannot be found, or is too far from both ends of it.</param>
    private static OfficeContents Read(CompoundFile.Storage root, bool isSearchedHere, bool isIncomplete, AnalysisBudget budget)
    {
        var script = new StringBuilder();
        var listing = new StringBuilder();
        var texts = new List<byte[]>();
        var files = new List<(string, Func<Stream>?)>();
        var cells = new StringBuilder();
        var replacesFile = HasWorkbook(root, 0);
        var isWorkbookComplete = true;
        var isLocked = false;
        var hasOpened = false;
        var unlockedWith = (string?)null;
        var isUnderstood = false;
        var hasUnknownObject = false;
        var work = MaxMacroWork;
        var textLength = 0L;
        void Visit(CompoundFile.Storage storage, int depth)
        {
            // MathType keeps its formulas in the same way, but opens them itself
            if (storage.ClassId == EquationEditorClass || (storage["Equation Native"] is not null && storage.ClassId != MathTypeClass))
            {
                listing.Append(EquationEditor).Append('\n');
            }

            foreach (var (name, content) in storage.Streams)
            {
                ReadMacros(content, script, ref work);
                var decrypted = (byte[]?)null;
                var password = (string?)null;
                var rest = (byte[]?)null;
                switch (name.ToUpperInvariant())
                {
                    case "WORKBOOK" or "BOOK":
                        isUnderstood = true;
                        (var isEncrypted, decrypted) = ReadWorkbook(content, listing, budget, out password);
                        isLocked |= isEncrypted && decrypted is null;
                        budget.NeedsPassword |= isEncrypted && decrypted is null;
                        if ((isEncrypted ? decrypted : content) is { } workbook)
                        {
                            var read = WorkbookText.Read(workbook, Records(workbook), budget);
                            cells.Append(read.Text);
                            OfficeText.AddFormula(read.Formulas, listing);
                            rest = read.Rest;
                            isWorkbookComplete &= read.IsComplete;
                            listing.Append(read.HidesSite ? OfficeText.UnknownSite : string.Empty);
                        }

                        break;
                    case "_VBA_PROJECT":
                        isUnderstood = true;
                        listing.Append(Macros).Append('\n');
                        break;
                    case "EQUATION NATIVE":
                        isUnderstood = true;
                        break;
                    case "POWERPOINT DOCUMENT":
                        isUnderstood = true;
                        files.AddRange(FindObjects(content));
                        break;
                    case "WORDDOCUMENT":
                        isUnderstood = true;
                        FindCommands(content, listing);

                        // The flag for encryption in the header of the file
                        var isProtected = content.Length > 11 && (content[11] & 1) != 0;
                        budget.HasUnusablePassword |= isProtected;
                        isLocked |= isProtected;
                        break;
                    case "CURRENT USER":
                        var isProtectedShow = content.Length >= 16 && BinaryPrimitives.ReadUInt32LittleEndian(content.AsSpan(12)) == 0xF3D1_C4DF;
                        budget.HasUnusablePassword |= isProtectedShow;
                        isLocked |= isProtectedShow;
                        break;
                    case "ENCRYPTEDPACKAGE":
                        isUnderstood = true;
                        var package = depth == 0 && storage["EncryptionInfo"] is { } info ? OfficeDecryption.DecryptPackage(info, content, budget, out password) : null;
                        hasOpened |= package is not null && password is null;
                        isLocked |= package is null;
                        budget.NeedsPassword |= package is null;
                        Add("decrypted document", package);
                        break;
                    case "\u0001OLE10NATIVE":
                        var (packedName, packed) = ReadPackedFile(content, 6, listing);
                        Add(packedName, packed);
                        hasUnknownObject |= packed is null;
                        break;
                    case "CONTENTS" when IsPicture(storage, content):
                        isUnderstood = true;
                        break;
                    case "PACKAGE" or "CONTENTS" when StaticArtifactAnalyzer.StartsLikeAFile(content):
                        Add(name, content);
                        break;
                    case "PACKAGE" or "CONTENTS" or "OCXDATA" or "\u0003OCXDATA" or "CTLS":
                        // Controls keep their settings here, and some of them can be exploited with these
                        hasUnknownObject = true;
                        break;
                    case "\u0001OLE" when FindAddress(content) is { } address:
                        OfficeText.AddTarget("oleObject", address, listing, budget);
                        break;
                }

                hasOpened |= decrypted is not null && password is null;
                if (password is not null)
                {
                    budget.NotePassword(password);
                    unlockedWith ??= password;
                }

                if (decrypted is not null || replacesFile || (isSearchedHere && name.ToUpperInvariant() is not ("PICTURES" or "DATA")))
                {
                    textLength += content.Length;

                    // Whoever unpacked the file has already paid for what is only read once more
                    var isExtra = decrypted is null && !isSearchedHere;
                    if (textLength <= MaxText && (isExtra || budget.Take(content.Length)))
                    {
                        texts.Add(rest ?? decrypted ?? content);
                    }
                    else if (isExtra)
                    {
                        // Then the file itself is searched after all
                        textLength -= content.Length;
                        replacesFile = false;
                    }
                }
            }

            foreach (var inner in storage.Storages.Values.Where(_ => depth < MaxDepth))
            {
                Visit(inner, depth + 1);
            }
        }

        void Add(string name, byte[]? content)
        {
            if (content is not null)
            {
                isUnderstood = true;
                files.Add((name.Length > 0 ? name : "embedded file", ArchiveFiles.InMemory(content)));
            }
        }

        Visit(root, 0);
        var gap = isLocked ? $"The document is protected with a password, so its content {AnalysisGap.Marker}."
            : script.Length >= MaxScript || work <= 0 || !isWorkbookComplete || textLength > MaxText || budget.BytesLeft < 0 ? $"The document is too long to be read completely, so something in it {AnalysisGap.Marker}."
            : !isUnderstood ? $"The type of the document is not known, so what it contains {AnalysisGap.Marker}."
            : isIncomplete ? $"Parts of the document are damaged, so something in it {AnalysisGap.Marker}."
            : hasUnknownObject ? $"An object in the document is of a kind that is not known, so what it does {AnalysisGap.Marker}."
            : OfficeText.GapOf(listing.ToString());
        return new OfficeContents(null, script.ToString(), listing.ToString(), texts, files, hasOpened ? OpensWithoutAsking : null, gap)
        {
            CellText = cells.ToString(),
            ReplacesFile = replacesFile,
            Notes = unlockedWith is null ? [] : [ArchivePasswords.Describe("document", [unlockedWith], budget)]
        };
    }

    private static bool HasWorkbook(CompoundFile.Storage storage, int depth) =>
        storage["Workbook"] is not null || storage["Book"] is not null || (depth < MaxDepth && storage.Storages.Values.Any(inner => HasWorkbook(inner, depth + 1)));

    private const string OpensWithoutAsking = "The document is encrypted with the password that is built into Excel, which opens it without asking. That hides its content from scanners.";

    /// <summary>True for an object that is nothing but a picture from the clipboard, without the header of a file.</summary>
    public static bool IsPicture(CompoundFile.Storage storage) =>
        storage["CONTENTS"] is { } content && IsPicture(storage, content) && storage.Storages.Count == 0 && storage.Streams.Keys.All(name => name.Equals("CONTENTS", StringComparison.OrdinalIgnoreCase) || name[0] < ' ');

    private static bool IsPicture(CompoundFile.Storage storage, ReadOnlySpan<byte> content)
    {
        const int headerLength = 40;
        const int maxSide = 0xFFFF;
        return PictureClasses.Contains(storage.ClassId) && (storage.ClassId != Guid.Empty || (content.Length >= headerLength &&
            BinaryPrimitives.ReadInt32LittleEndian(content) == headerLength &&
            BinaryPrimitives.ReadInt32LittleEndian(content[4..]) is > 0 and <= maxSide &&
            BinaryPrimitives.ReadInt32LittleEndian(content[8..]) is >= -maxSide and <= maxSide &&
            BinaryPrimitives.ReadInt16LittleEndian(content[12..]) == 1 &&
            BinaryPrimitives.ReadInt16LittleEndian(content[14..]) is 1 or 4 or 8 or 16 or 24 or 32));
    }

    /// <summary>Finds the address that a linked object is loaded from, or the share it is on.</summary>
    private static string? FindAddress(byte[] content) =>
        new[] { Encoding.Unicode.GetString(content), Encoding.Unicode.GetString(content, Math.Min(1, content.Length), Math.Max(0, content.Length - 1)), Encoding.Latin1.GetString(content) }
            .Select(text => RemoteAddress().Match(text)).FirstOrDefault(match => match.Success)?.Value;

    /// <summary>
    /// Finds the embedded objects and the macro project of a presentation, which are stored as files in its main stream,
    /// mostly compressed (MS-PPT 2.10.34). A list says where they are, but anything that looks like one counts.
    /// </summary>
    private static IEnumerable<(string Name, Func<Stream>? Open)> FindObjects(byte[] presentation)
    {
        const int headerLength = 8;
        const int sizeLength = 4;
        for (var at = 0; presentation.AsSpan(at).IndexOf((ReadOnlySpan<byte>)[0, 0x11, 0x10]) is var next and >= 0;)
        {
            at += next + 1;
            var start = at - 2;
            if (start < 0 || presentation[start] is not (0 or 0x10) || start + headerLength > presentation.Length)
            {
                continue;
            }

            var isCompressed = presentation[start] == 0x10;
            var data = start + headerLength + (isCompressed ? sizeLength : 0);
            var length = (int)Math.Min(presentation.Length - data, BinaryPrimitives.ReadUInt32LittleEndian(presentation.AsSpan(start + 4)) - (isCompressed ? sizeLength : 0L));
            if (length > 1 && (isCompressed ? presentation[data] == 0x78 : presentation[data] == 0xD0))
            {
                yield return ("embedded object", () => new MemoryStream(presentation, data, length, writable: false) is var stored && isCompressed ? new ZLibStream(stored, CompressionMode.Decompress) : stored);
            }
        }
    }

    /// <summary>Finds the fields in the text of a document that start a program. Its characters have one or two bytes.</summary>
    private static void FindCommands(ReadOnlySpan<byte> document, StringBuilder listing)
    {
        const byte fieldBegins = 0x13;
        const int maxLength = 500;
        for (var rest = document; listing.Length <= OfficeText.MaxListing && rest.IndexOf(fieldBegins) is var at and >= 0;)
        {
            rest = rest[(at + 1)..];
            var width = !rest.IsEmpty && rest[0] == 0 ? 2 : 1;
            rest = rest[(width - 1)..];
            var skipped = 0;
            while (skipped < maxLength && skipped + width < rest.Length && rest[skipped] == ' ')
            {
                skipped += width;
            }

            if (skipped + (3 * width) > rest.Length || (rest[skipped] | 0x20) != 'd' || (rest[skipped + width] | 0x20) != 'd' || (rest[skipped + (2 * width)] | 0x20) != 'e')
            {
                continue;
            }

            var bytes = rest[skipped..Math.Min(rest.Length, skipped + (maxLength * width))];
            var text = width == 2 ? Encoding.Unicode.GetString(bytes[..(bytes.Length / 2 * 2)]) : Encoding.Latin1.GetString(bytes);
            var end = text.AsSpan().IndexOfAnyInRange('\u0013', '\u0015');
            OfficeText.AddField(new StringBuilder(end < 0 ? text : text[..end]), listing, new StringBuilder());
        }
    }

    private static (bool IsEncrypted, byte[]? Decrypted) ReadWorkbook(byte[] workbook, StringBuilder listing, AnalysisBudget budget, out string? foundPassword)
    {
        foundPassword = null;
        var password = Records(workbook).TakeWhile(r => r.Type != EndOfFile).FirstOrDefault(r => r.Type == FilePassword);
        var content = password.Type == 0 ? workbook
            : OfficeDecryption.DecryptWorkbook(workbook, workbook.AsSpan(password.Start, password.Length), Records(workbook).Select(r =>
                (r.Start, r.Length, r.Type is BeginOfFile or FilePassword or InterfaceHeader ? r.Length : r.Type == Sheet ? Math.Min(4, r.Length) : 0)), budget, out foundPassword);
        if (content is not null)
        {
            const int kindOffset = 5;
            if (Records(content).Any(r => r.Type == Sheet && r.Length > kindOffset && content[r.Start + kindOffset] == 1))
            {
                listing.Append(MacroSheet).Append('\n');
            }

            foreach (var (_, start, length) in Records(content).Where(r => r.Type == LinkedWorkbook))
            {
                AddConnection(content.AsSpan(start, length), listing, budget);
            }
        }

        return (password.Type != 0, password.Type == 0 ? null : content);
    }

    /// <summary>
    /// Another program that a workbook gets data from (DDE) is stored like the name of another workbook: the program, a
    /// special character and the topic. Attackers name the command line.
    /// </summary>
    private static void AddConnection(ReadOnlySpan<byte> record, StringBuilder listing, AnalysisBudget budget)
    {
        const int header = 5;
        if (record.Length <= header)
        {
            return;
        }

        var name = (record[4] & 1) != 0 ? Encoding.Unicode.GetString(record[header..(header + ((record.Length - header) / 2 * 2))]) : Encoding.Latin1.GetString(record[header..]);
        if (name.Split('\u0003', 2) is not [var program, var topic])
        {
            return;
        }

        // A linked object has its class here, such as Word.Document.8
        if (!program.Contains('.', StringComparison.Ordinal))
        {
            OfficeText.AddField(new StringBuilder("DDE ").Append(program).Append(' ').Append(topic), listing, new StringBuilder());
        }
        else if (RtfDocument.IsRemote(topic))
        {
            OfficeText.AddTarget("oleObject", topic, listing, budget);
        }
    }

    private static IEnumerable<(int Type, int Start, int Length)> Records(byte[] workbook)
    {
        const int header = 4;
        for (var at = 0; at + header <= workbook.Length;)
        {
            var type = BinaryPrimitives.ReadUInt16LittleEndian(workbook.AsSpan(at));
            var length = Math.Min(BinaryPrimitives.ReadUInt16LittleEndian(workbook.AsSpan(at + 2)), workbook.Length - at - header);
            yield return (type, at + header, length);
            at += header + length;
        }
    }

    /// <summary>Reads what the "Object Packager" has embedded: a file of any type, which a double click opens.</summary>
    /// <param name="at">Where its name begins, behind a type and sometimes its size.</param>
    public static (string Name, byte[]? Content) ReadPackedFile(byte[] stream, int at, StringBuilder listing)
    {
        // The name and the path it had, two numbers, the path again and the file
        const int embeddedFile = 3;
        var label = ReadText();
        var source = ReadText();
        if (at + 4 <= stream.Length && BinaryPrimitives.ReadUInt16LittleEndian(stream.AsSpan(at + 2)) != embeddedFile)
        {
            // Not a file but the name of one, or a command
            at += 4;
            listing.Append("packaged command: ").Append(ArchiveInspector.Printable(ReadText())).Append('\n');
            return (string.Empty, null);
        }

        at += 8;
        var copy = ReadText();
        if (at + 4 > stream.Length)
        {
            return (string.Empty, null);
        }

        var length = BinaryPrimitives.ReadUInt32LittleEndian(stream.AsSpan(at));

        // The label is what a reader sees, but it is the name of the copy that decides about the program
        string[] names = [.. new[] { label, copy, source }.Select(n => Path.GetFileName(n.Replace('\\', '/'))).Where(n => n.Length > 0)];
        return (names.FirstOrDefault(StaticArtifactAnalyzer.IsProgramName) ?? names.FirstOrDefault() ?? string.Empty, stream[(at + 4)..(int)Math.Min(stream.Length, at + 4L + length)]);

        string ReadText()
        {
            var end = at < stream.Length ? Array.IndexOf(stream, (byte)0, at) : -1;
            var text = end < 0 ? string.Empty : Encoding.Latin1.GetString(stream, at, end - at);
            at = end < 0 ? stream.Length : end + 1;
            return text;
        }
    }

    [GeneratedRegex(@"[A-Za-z][A-Za-z0-9+.\-]{1,20}://[!-~]*|\\\\[^\\/?.\s\0-\x1F][^\0-\x1F]{0,300}", RegexOptions.CultureInvariant)]
    private static partial Regex RemoteAddress();

    /// <summary>Finds the source code of a macro module. Behind what only Office can read, it always begins with an attribute.</summary>
    private static void ReadMacros(ReadOnlySpan<byte> stream, StringBuilder script, ref int work)
    {
        const int signatureAndHeader = 3;
        for (var rest = stream; script.Length < MaxScript && work > 0;)
        {
            var at = rest.IndexOf("\0Attribut"u8);
            if (at < 0)
            {
                return;
            }

            if (at >= signatureAndHeader && rest[at - signatureAndHeader] == 1)
            {
                script.Append(Encoding.Latin1.GetString(Decompress(rest[(at - signatureAndHeader)..], MaxScript - script.Length, ref work))).Append('\n');
            }

            rest = rest[(at + 1)..];
        }
    }

    /// <summary>Undoes the compression of macros (MS-OVBA 2.4.1). Damaged data ends the result.</summary>
    internal static byte[] Decompress(ReadOnlySpan<byte> data, int limit, ref int work)
    {
        const int chunkSize = 4096;
        var output = new List<byte>();
        for (var at = 1; at + 2 <= data.Length && output.Count < limit && work > 0;)
        {
            var header = BinaryPrimitives.ReadUInt16LittleEndian(data[at..]);
            if ((header & 0x7000) != 0x3000)
            {
                break;
            }

            var end = Math.Min(data.Length, at + (header & 0x0FFF) + 3);
            work -= end - at;
            at += 2;
            var chunkStart = output.Count;
            if ((header & 0x8000) == 0)
            {
                output.AddRange(data[at..Math.Min(end, at + chunkSize)]);
                at = end;
                continue;
            }

            while (at < end && output.Count - chunkStart < chunkSize)
            {
                var flags = data[at++];
                for (var bit = 0; bit < 8 && at < end && output.Count - chunkStart < chunkSize; bit++)
                {
                    if ((flags >> bit & 1) == 0)
                    {
                        output.Add(data[at++]);
                        continue;
                    }

                    if (at + 2 > end)
                    {
                        return [.. output];
                    }

                    // The further into the chunk, the more bits are for the distance and the fewer for the length
                    var token = BinaryPrimitives.ReadUInt16LittleEndian(data[at..]);
                    at += 2;
                    var distanceBits = Math.Max(4, 32 - System.Numerics.BitOperations.LeadingZeroCount((uint)Math.Max(0, output.Count - chunkStart - 1)));
                    var length = (token & (0xFFFF >> distanceBits)) + 3;
                    var source = output.Count - (token >> (16 - distanceBits)) - 1;
                    if (source < chunkStart)
                    {
                        return [.. output];
                    }

                    for (var i = 0; i < length && output.Count - chunkStart < chunkSize; i++)
                    {
                        output.Add(output[source + i]);
                    }
                }
            }

            at = end;
        }

        return [.. output];
    }
}
