using System.Formats.Tar;
using System.IO.Compression;

namespace NineLives.Core.Services;

/// <summary>What one upload may cost, shared by everything inside it, so that archives in archives do not multiply it.</summary>
internal sealed class AnalysisBudget
{
    public const int MaxFiles = 100;
    public const int MaxBytes = 32 * 1024 * 1024;

    public int FilesLeft { get; set; } = MaxFiles;
    public int BytesLeft { get; set; } = MaxBytes;
}

/// <summary>Reads the files inside an archive into memory. Nothing is written to disk, so their paths do not matter.</summary>
internal static class ArchiveFiles
{
    public const string Zip = "ZIP Archive";
    public const string Gzip = "GZIP Archive";
    public const string Tar = "TAR Archive";
    public const string OfficeDocument = "Office Open XML Document (OOXML)";

    // Listing is cheap, but not free
    private const int MaxListed = 2000;

    /// <returns>The files in the archive, without content when the budget does not allow for it.</returns>
    public static IEnumerable<(string Name, byte[]? Content)> Read(string type, string archiveName, byte[] archive, AnalysisBudget budget)
    {
        using var files = Open(type, archiveName, archive).GetEnumerator();
        for (var listed = 0; listed < MaxListed; listed++)
        {
            string name;
            byte[]? content;
            try
            {
                if (!files.MoveNext())
                {
                    yield break;
                }

                name = files.Current.Name;
                content = ReadContent(files.Current.Open, budget);
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException or ArgumentException or FormatException or InvalidOperationException)
            {
                // Damaged. What was read so far still counts, and the listing says that something is wrong.
                yield break;
            }

            yield return (name, content);
        }
    }

    private static IEnumerable<(string Name, Func<Stream> Open)> Open(string type, string archiveName, byte[] archive)
    {
        var source = new MemoryStream(archive, writable: false);
        switch (type)
        {
            case Zip or OfficeDocument:
                using (var zip = new ZipArchive(source, ZipArchiveMode.Read))
                {
                    // The parts of a document are read as a whole elsewhere. Anything else in it is a file of its own.
                    var isDocument = zip.Entries.Take(MaxListed).Any(e => e.FullName is "[Content_Types].xml" or "content.xml");
                    foreach (var entry in zip.Entries.Where(e => !e.IsEncrypted && e.Name.Length > 0 && !(isDocument && IsDocumentPart(e.FullName))))
                    {
                        yield return (entry.Name, entry.Open);
                    }
                }

                break;

            case Gzip:
                var name = Path.GetFileName(archiveName);
                yield return (
                    name.EndsWith(".tgz", StringComparison.OrdinalIgnoreCase) ? Path.ChangeExtension(name, ".tar")
                        : name.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? name[..^3]
                        : $"{name} (unpacked)",
                    () => new GZipStream(source, CompressionMode.Decompress));
                break;

            case Tar:
                using (var tar = new TarReader(source))
                {
                    while (tar.GetNextEntry() is { } entry)
                    {
                        if (entry.DataStream is { } data)
                        {
                            yield return (Path.GetFileName(entry.Name), () => data);
                        }
                    }
                }

                break;
        }
    }

    private static bool IsDocumentPart(string name) =>
        !name.Contains("/embeddings/", StringComparison.OrdinalIgnoreCase) &&
        (name == "mimetype" || Path.GetExtension(name).ToLowerInvariant() is
            ".xml" or ".rels" or ".vml" or ".bin" or ".rdf" or ".png" or ".jpg" or ".jpeg" or ".gif" or ".bmp" or ".tif" or ".tiff" or ".emf" or ".wmf" or ".svm" or ".odttf" or ".fntdata" or ".ttf");

    private static byte[]? ReadContent(Func<Stream> open, AnalysisBudget budget)
    {
        if (budget.FilesLeft <= 0 || budget.BytesLeft <= 0)
        {
            return null;
        }

        budget.FilesLeft--;
        using var stream = open();
        using var content = new MemoryStream();
        var buffer = new byte[64 * 1024];
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            budget.BytesLeft -= read;
            if (budget.BytesLeft < 0)
            {
                // The beginning alone would get a hash that nobody knows
                return null;
            }

            content.Write(buffer, 0, read);
        }

        return content.ToArray();
    }
}
