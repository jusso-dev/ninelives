using System.Buffers.Binary;
using System.Text;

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

    public static readonly OfficeContents None = new(null, string.Empty, string.Empty, [], [], null, null);
}

/// <summary>
/// Reads the Office formats from before 2007 and what other formats keep in the same container: encrypted documents,
/// macro projects and embedded objects.
/// </summary>
internal static class LegacyOffice
{
    /// <summary>The lines that the rules for macros and for the Equation Editor look for.</summary>
    public const string MacroSheet = "Excel 4.0 macro sheet";
    public const string Macros = "object class: macros";
    private const string EquationEditor = "object class: Equation.3";

    private const int MaxScript = 4 * 1024 * 1024;

    // Compressed data can go on for megabytes without producing any output
    private const int MaxMacroWork = 64 * 1024 * 1024;
    private const int MaxDepth = 16;
    private const int BeginOfFile = 0x809;
    private const int EndOfFile = 0x0A;
    private const int FilePassword = 0x2F;
    private const int InterfaceHeader = 0xE1;
    private const int Sheet = 0x85;

    private static readonly Guid EquationEditorClass = new("0002CE02-0000-0000-C000-000000000046");
    private static readonly Guid MathTypeClass = new("0002CE03-0000-0000-C000-000000000046");

    public static OfficeContents Read(CompoundFile? file, AnalysisBudget budget)
    {
        if (file is null)
        {
            return OfficeContents.None with { Gap = $"The document is damaged, so its content {AnalysisGap.Marker}." };
        }

        var script = new StringBuilder();
        var listing = new StringBuilder();
        var texts = new List<byte[]>();
        var files = new List<(string, Func<Stream>?)>();
        var isLocked = false;
        var hasOpened = false;
        var isUnderstood = false;
        var hasUnknownObject = false;
        var work = MaxMacroWork;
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
                switch (name.ToUpperInvariant())
                {
                    case "WORKBOOK" or "BOOK":
                        isUnderstood = true;
                        (var isEncrypted, decrypted) = ReadWorkbook(content, listing);
                        isLocked |= isEncrypted && decrypted is null;
                        break;
                    case "POWERPOINT DOCUMENT" or "_VBA_PROJECT" or "EQUATION NATIVE":
                        isUnderstood = true;
                        break;
                    case "WORDDOCUMENT":
                        isUnderstood = true;

                        // The flag for encryption in the header of the file
                        isLocked |= content.Length > 11 && (content[11] & 1) != 0;
                        break;
                    case "CURRENT USER":
                        isLocked |= content.Length >= 16 && BinaryPrimitives.ReadUInt32LittleEndian(content.AsSpan(12)) == 0xF3D1_C4DF;
                        break;
                    case "ENCRYPTEDPACKAGE":
                        isUnderstood = true;
                        var package = depth == 0 && storage["EncryptionInfo"] is { } info ? OfficeDecryption.DecryptPackage(info, content, budget) : null;
                        hasOpened |= package is not null;
                        isLocked |= package is null;
                        Add("decrypted document", package);
                        break;
                    case "\u0001OLE10NATIVE":
                        var (packedName, packed) = ReadPackedFile(content, 6);
                        Add(packedName, packed);
                        hasUnknownObject |= packed is null;
                        break;
                    case "PACKAGE" or "CONTENTS" when StaticArtifactAnalyzer.StartsLikeAFile(content):
                        Add(name, content);
                        break;
                    case "PACKAGE" or "CONTENTS":
                        // Controls keep their settings here, and some of them can be exploited with these
                        hasUnknownObject |= !IsPicture(content);
                        break;
                    case "\u0001OLE" when FindAddress(content) is { } address:
                        listing.Append("external oleObject: ").Append(ArchiveInspector.Printable(address)).Append('\n');
                        break;
                }

                hasOpened |= decrypted is not null;
                if ((decrypted is not null || file.IsInPieces) && budget.Take(content.Length))
                {
                    texts.Add(decrypted ?? content);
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
                files.Add((name.Length > 0 ? name : "embedded file", () => new MemoryStream(content, writable: false)));
            }
        }

        Visit(file.Root, 0);
        var gap = isLocked ? $"The document is protected with a password, so its content {AnalysisGap.Marker}."
            : script.Length >= MaxScript || work <= 0 || budget.BytesLeft < 0 ? $"The document is too long to be read completely, so something in it {AnalysisGap.Marker}."
            : file.IsIncomplete ? $"Parts of the document are damaged, so something in it {AnalysisGap.Marker}."
            : hasUnknownObject ? $"An object in the document is of a kind that is not known, so what it does {AnalysisGap.Marker}."
            : !isUnderstood ? $"The type of the document is not known, so what it contains {AnalysisGap.Marker}."
            : null;
        return new OfficeContents(null, script.ToString(), listing.ToString(), texts, files, hasOpened ? OpensWithoutAsking : null, gap);
    }

    private const string OpensWithoutAsking = "The document is encrypted with the password that is built into Excel, which opens it without asking. That hides its content from scanners.";

    /// <summary>A picture without the header of a file, as the clipboard has it, or with one.</summary>
    public static bool IsPicture(ReadOnlySpan<byte> content) => content.StartsWith((ReadOnlySpan<byte>)[40, 0, 0, 0]) || content.StartsWith("BM"u8);

    /// <summary>Finds the address that a linked object is loaded from.</summary>
    private static string? FindAddress(byte[] content)
    {
        foreach (var text in new[] { Encoding.Unicode.GetString(content), Encoding.Unicode.GetString(content, Math.Min(1, content.Length), Math.Max(0, content.Length - 1)), Encoding.Latin1.GetString(content) })
        {
            var separator = text.IndexOf("://", StringComparison.Ordinal);
            if (separator > 0)
            {
                var start = text.AsSpan(0, separator).LastIndexOfAnyExceptInRange('A', 'z') + 1;
                var end = text.AsSpan(separator).IndexOfAnyExceptInRange('!', '~');
                return text[start..(end < 0 ? text.Length : separator + end)];
            }
        }

        return null;
    }

    private static (bool IsEncrypted, byte[]? Decrypted) ReadWorkbook(byte[] workbook, StringBuilder listing)
    {
        var password = Records(workbook).TakeWhile(r => r.Type != EndOfFile).FirstOrDefault(r => r.Type == FilePassword);
        var content = password.Type == 0 ? workbook
            : OfficeDecryption.DecryptWorkbook(workbook, workbook.AsSpan(password.Start, password.Length), Records(workbook).Select(r =>
                (r.Start, r.Length, r.Type is BeginOfFile or FilePassword or InterfaceHeader ? r.Length : r.Type == Sheet ? Math.Min(4, r.Length) : 0)));
        if (content is not null)
        {
            const int kindOffset = 5;
            if (Records(content).Any(r => r.Type == Sheet && r.Length > kindOffset && content[r.Start + kindOffset] == 1))
            {
                listing.Append(MacroSheet).Append('\n');
            }
        }

        return (password.Type != 0, password.Type == 0 ? null : content);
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
    public static (string Name, byte[]? Content) ReadPackedFile(byte[] stream, int at)
    {
        // The name and the path it had, two numbers, the path again and the file
        var label = ReadText();
        var source = ReadText();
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
