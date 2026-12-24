using System.IO.Compression;
using System.Text;
using System.Xml;

namespace NineLives.Core.Services;

/// <param name="Listing">One line per fact, in a form the detection rules can match.</param>
/// <param name="ExternalTargets">Addresses an Office document links to or loads from.</param>
internal sealed record ArchiveContents(string Listing, string ExternalTargets)
{
    public static readonly ArchiveContents None = new(string.Empty, string.Empty);
}

/// <summary>
/// Lists a ZIP file, which includes Office documents, without extracting it. Only the small relationship files of
/// Office documents are decompressed, up to a fixed size, so a decompression bomb has nothing to expand.
/// </summary>
internal static class ArchiveInspector
{
    private const int MaxEntries = 2000;
    private const int MaxNameLength = 300;
    private const int MaxRelationshipFiles = 40;
    private const int MaxRelationshipFileBytes = 256 * 1024;

    public static ArchiveContents Inspect(ReadOnlySpan<byte> content)
    {
        var listing = new StringBuilder();
        var targets = new StringBuilder();
        try
        {
            using var archive = new ZipArchive(new MemoryStream(content.ToArray(), writable: false), ZipArchiveMode.Read);
            var relationshipFiles = 0;
            foreach (var entry in archive.Entries.Take(MaxEntries))
            {
                listing.Append("archive entry: ").Append(Printable(entry.FullName)).Append('\n');
                if (entry.IsEncrypted)
                {
                    listing.Append("archive entry is encrypted\n");
                }
                else if (entry.FullName.EndsWith(".rels", StringComparison.OrdinalIgnoreCase) && relationshipFiles++ < MaxRelationshipFiles)
                {
                    ReadRelationships(entry, listing, targets);
                }
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException or ArgumentException)
        {
            // Damaged on purpose or by accident. What was read so far still counts.
            listing.Append("archive is malformed\n");
        }

        return new ArchiveContents(listing.ToString(), targets.ToString());
    }

    private static void ReadRelationships(ZipArchiveEntry entry, StringBuilder listing, StringBuilder targets)
    {
        try
        {
            using var stream = entry.Open();
            var buffer = new byte[MaxRelationshipFileBytes];
            var length = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            using var reader = XmlReader.Create(
                new MemoryStream(buffer, 0, length, writable: false),
                new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            while (reader.Read())
            {
                if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "Relationship" &&
                    string.Equals(reader.GetAttribute("TargetMode"), "External", StringComparison.OrdinalIgnoreCase) &&
                    reader.GetAttribute("Target") is { Length: > 0 } target)
                {
                    var type = reader.GetAttribute("Type") ?? string.Empty;
                    listing.Append("external ").Append(Printable(type[(type.LastIndexOf('/') + 1)..])).Append(": ").Append(Printable(target)).Append('\n');
                    targets.Append(Printable(target)).Append('\n');
                }
            }
        }
        catch (Exception ex) when (ex is XmlException or InvalidDataException or IOException or NotSupportedException)
        {
            // A truncated or malformed part leaves the relationships read before it.
        }
    }

    private static string Printable(string value)
    {
        var text = value.Length > MaxNameLength ? value[..MaxNameLength] : value;
        return string.Concat(text.Select(ch => char.IsControl(ch) ? ' ' : ch));
    }
}
