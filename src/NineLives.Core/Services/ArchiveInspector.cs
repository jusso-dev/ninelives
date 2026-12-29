using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <param name="Listing">One line per fact, in a form the detection rules can match.</param>
/// <param name="ExternalTargets">Addresses an Office document links to or loads from.</param>
/// <param name="Text">Fields, formulas and paragraphs of an Office document that contain an address.</param>
/// <param name="Script">The source code of macros of LibreOffice.</param>
/// <param name="Gap">Why something may have been missed, or null.</param>
internal sealed record ArchiveContents(string Listing, string ExternalTargets, string Text, string Script, string? Gap)
{
    /// <summary>What somebody reads who opens the document.</summary>
    public string Shown { get; init; } = string.Empty;

    /// <summary>The same without what the document hides, or empty when it hides nothing.</summary>
    public string Clean { get; init; } = string.Empty;

    public static readonly ArchiveContents None = new(string.Empty, string.Empty, string.Empty, string.Empty, null);
}

/// <summary>
/// Lists a ZIP file and reads the XML parts of Office documents, up to a fixed size, so a decompression bomb has nothing
/// to expand. The other files inside are read by <see cref="ArchiveFiles"/>.
/// </summary>
internal static partial class ArchiveInspector
{
    private const int MaxEntries = 2000;
    private const int MaxNameLength = 300;
    private const long MaxDocumentBytes = 16 * 1024 * 1024;

    public static ArchiveContents Inspect(byte[] content, AnalysisBudget budget)
    {
        var listing = new StringBuilder();
        var targets = new StringBuilder();
        var text = new StringBuilder();
        var script = new StringBuilder();
        var shown = new StringBuilder();
        var clean = new StringBuilder();
        var bytesLeft = Math.Min(MaxDocumentBytes, budget.BytesLeft);
        string? gap = null;
        try
        {
            var entriesLeft = MaxEntries;
            foreach (var archive in ArchiveFiles.OpenZips(content))
            {
                var isDocument = OfficeText.IsDocument(archive);
                bool? isOpenDocument = null;
                var packed = isDocument ? PartList.Read(archive).Packed : new HashSet<string>();
                foreach (var entry in archive.Entries.Take(entriesLeft))
                {
                    listing.Append(Entry(entry.FullName));
                    if (isDocument && ScriptOfLibreOffice().IsMatch(entry.FullName) && (isOpenDocument ??= IsOpenDocument(archive)))
                    {
                        listing.Append(LegacyOffice.Macros).Append('\n');
                    }

                    if (entry.IsEncrypted)
                    {
                        listing.Append("archive entry is encrypted\n");
                    }
                    else if (isDocument && ArchiveFiles.ReadStart(entry) is not { Length: 0 } and var start && (OfficeText.IsDocumentPart(entry.FullName, start ?? []) || IsPackedPart(entry, start, packed)))
                    {
                        if (bytesLeft <= 0 || budget.IsOutOfTime)
                        {
                            gap = $"The document is too long to be read completely, so links in it {AnalysisGap.Marker}.";
                            continue;
                        }

                        var (read, isComplete) = IsPackedPart(entry, start, packed) ? ReadPackedPart(entry, bytesLeft, listing, text, shown, budget, packed.Contains(entry.FullName) || WorkbookText.IsPacked(start)) : ReadPart(entry, bytesLeft, listing, targets, text, script, budget, shown, clean);
                        bytesLeft -= read;
                        budget.Take(read);
                        gap ??= isComplete ? null
                            : bytesLeft <= 0 ? $"The document is too long to be read completely, so links in it {AnalysisGap.Marker}."
                            : $"Parts of the document are damaged, so links in it {AnalysisGap.Marker}.";
                    }
                }

                gap ??= archive.Entries.Count > entriesLeft ? $"The archive has more files than are listed, so some {AnalysisGap.Marker}." : null;
                entriesLeft = Math.Max(0, entriesLeft - archive.Entries.Count);
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException or ArgumentException)
        {
            // Damaged on purpose or by accident. What was read so far still counts.
            gap ??= $"The archive is damaged, so something in it {AnalysisGap.Marker}.";
        }

        var list = listing.ToString();
        gap ??= list.Contains(OfficeText.Control, StringComparison.Ordinal) ? $"The document contains a control (ActiveX) that starts with it, so what it does {AnalysisGap.Marker}." : null;
        gap ??= OfficeText.GapOf(list) ?? (shown.Length >= OfficeText.MaxShown ? $"The document has more text than is searched, so a request in it {AnalysisGap.Marker}." : null);
        return new ArchiveContents(list, targets.ToString(), text.ToString(), script.ToString(), gap) { Shown = shown.ToString(), Clean = shown.Equals(clean) ? string.Empty : clean.ToString() };
    }

    /// <summary>The line for one file, which the rules about names look for. Windows drops dots and spaces at the end of a name.</summary>
    public static string Entry(string name) => $"archive entry: {Printable(name).TrimEnd(' ', '.')}\n";

    private static (long Read, bool IsComplete) ReadPart(ZipArchiveEntry entry, long limit, StringBuilder listing, StringBuilder targets, StringBuilder text, StringBuilder script, AnalysisBudget budget, StringBuilder shown, StringBuilder clean)
    {
        try
        {
            using var part = new LimitedStream(entry.Open(), limit);
            var isComplete = OfficeText.Read(part, listing, targets, text, script, budget, shown, clean);

            // Pages and drawings need not be well-formed. They are analysed as files of their own.
            return (part.Count, (isComplete || ArchiveFiles.IsPage(entry)) && !part.IsCutOff);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException or RegexMatchTimeoutException)
        {
            // What the other parts say still counts
            return (0, false);
        }
    }

    /// <summary>An .xlsb file has its cells and formulas in binary parts.</summary>
    /// <param name="isCertain">False for a part that can also be something else, such as the settings of a printer.</param>
    private static (long Read, bool IsComplete) ReadPackedPart(ZipArchiveEntry entry, long limit, StringBuilder listing, StringBuilder text, StringBuilder shown, AnalysisBudget budget, bool isCertain)
    {
        LimitedStream? part = null;
        try
        {
            part = new LimitedStream(entry.Open(), limit);
            using var content = new MemoryStream();
            part.CopyTo(content);
            var facts = new StringBuilder();
            var workbook = WorkbookText.ReadPacked(content.ToArray(), facts, budget);
            if (!isCertain && !workbook.HoldsCells && !part.IsCutOff)
            {
                return (part.Count, true);
            }

            text.Append(workbook.Text).Append('\n');
            shown.Append(workbook.Text, 0, Math.Clamp(OfficeText.MaxShown - shown.Length, 0, workbook.Text.Length)).Append('\n');
            OfficeText.AddFormula(workbook.Formulas, listing);
            listing.Append(facts).Append(workbook.HidesSite ? OfficeText.UnknownSite : string.Empty);
            return (part.Count, workbook is { IsComplete: true, IsDamaged: false } && !part.IsCutOff);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException)
        {
            return (part?.Count ?? 0, false);
        }
        finally
        {
            part?.Dispose();
        }
    }

    /// <summary>LibreOffice goes by other lists than the one of the parts, so in such a workbook, every binary part is looked at.</summary>
    private static bool IsPackedPart(ZipArchiveEntry entry, byte[]? start, IReadOnlySet<string> packed) =>
        start is not (null or [0xD0, 0xCF, ..]) &&
            (packed.Contains(entry.FullName) || WorkbookText.IsPacked(start) || (packed.Count > 0 && !OfficeText.IsMarkup(start) && entry.Name.EndsWith(".bin", StringComparison.OrdinalIgnoreCase)));

    /// <summary>Packages of other programs also have a folder for scripts.</summary>
    private static bool IsOpenDocument(ZipArchive archive)
    {
        if (archive.Entries.FirstOrDefault(e => e.FullName.Equals("content.xml", StringComparison.OrdinalIgnoreCase)) is not { IsEncrypted: false } content)
        {
            return false;
        }

        using var part = new LimitedStream(content.Open(), MaxDocumentBytes);
        return OfficeText.ReadRoot(part).Namespace == OfficeText.OpenDocument;
    }

    /// <summary>A macro in Python or another language, or one in Basic that a password protects. Others are read.</summary>
    [GeneratedRegex(@"^(?:Scripts/.*[^/]|Basic/.*\.bin)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptOfLibreOffice();

    public static string Printable(string value)
    {
        var text = value.Length > MaxNameLength ? value[..MaxNameLength] : value;
        return string.Concat(text.Select(ch => char.IsControl(ch) ? ' ' : ch));
    }
}
