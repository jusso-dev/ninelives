using System.IO.Compression;
using System.Xml;

namespace NineLives.Core.Services;

/// <summary>What an Office document says about its own parts. Office goes by this list, and not by the names of the parts.</summary>
/// <param name="Packed">The binary parts of an .xlsb file, with cells, formulas and links.</param>
/// <param name="Foreign">Pages, emails and other documents that Word shows as a part of this one.</param>
internal sealed record PartList(IReadOnlySet<string> Packed, IReadOnlySet<string> Foreign)
{
    private const long MaxBytes = 16 * 1024 * 1024;

    private const string Excel = "application/vnd.ms-excel.";

    /// <summary>Other types that begin like these are whole workbooks in another document, or toolbars of old versions.</summary>
    private static readonly HashSet<string> PackedTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "sheet.binary.macroEnabled.main", "worksheet", "chartsheet", "dialogsheet", "macrosheet", "intlmacrosheet", "sharedStrings", "comments", "externalLink",
        "connections", "queryTable", "table", "tableSingleCells", "pivotTable", "pivotCacheDefinition", "pivotCacheRecords", "styles"
    };

    private static readonly PartList Empty = new(new HashSet<string>(), new HashSet<string>());

    private static readonly XmlReaderSettings Settings = new() { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, CheckCharacters = false };

    public static PartList Read(ZipArchive archive)
    {
        if (archive.Entries.FirstOrDefault(e => e.FullName.Equals("[Content_Types].xml", StringComparison.OrdinalIgnoreCase)) is not { IsEncrypted: false } list)
        {
            return Empty;
        }

        var byExtension = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var byName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var part = new LimitedStream(list.Open(), MaxBytes);
            using var reader = XmlReader.Create(part, Settings);
            while (reader.Read())
            {
                if (reader.NodeType == XmlNodeType.Element && reader.GetAttribute("ContentType") is { } type)
                {
                    if (reader.LocalName == "Default" && reader.GetAttribute("Extension") is { } extension)
                    {
                        byExtension[$".{extension}"] = type;
                    }
                    else if (reader.LocalName == "Override" && reader.GetAttribute("PartName") is { } name)
                    {
                        byName[name.TrimStart('/')] = type;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is XmlException or InvalidDataException or IOException or NotSupportedException)
        {
            // What was read so far still counts
        }

        HashSet<string> Of(Func<string, bool> isMeant) =>
            [.. archive.Entries.Select(e => e.FullName).Where(name => (byName.GetValueOrDefault(name.TrimStart('/')) ?? byExtension.GetValueOrDefault(Path.GetExtension(name))) is { } type && isMeant(type))];

        return new PartList(
            Of(type => type.StartsWith(Excel, StringComparison.OrdinalIgnoreCase) && PackedTypes.Contains(type.Split(';')[0].TrimEnd()[Excel.Length..])),
            Of(type => (type.StartsWith("text/", StringComparison.OrdinalIgnoreCase) && !type.StartsWith("text/xml", StringComparison.OrdinalIgnoreCase)) || type.StartsWith("message/", StringComparison.OrdinalIgnoreCase) ||
                type.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) || type.Contains("html", StringComparison.OrdinalIgnoreCase) || type.Contains("rtf", StringComparison.OrdinalIgnoreCase)));
    }
}
