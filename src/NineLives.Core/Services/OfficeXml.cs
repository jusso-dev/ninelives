using System.IO.Compression;
using System.Text;
using System.Xml;

namespace NineLives.Core.Services;

/// <summary>
/// Reads Office documents that are a single XML file: the format of Word 2003, and the flat form of the current one. Their
/// macros and embedded objects are Base64 text inside.
/// </summary>
internal static class OfficeXml
{
    private const int MaxFiles = 500;
    private const int MaxLength = 16 * 1024 * 1024;

    public static bool IsOfficeXml(string beginning) =>
        beginning.Contains("<?mso-application", StringComparison.OrdinalIgnoreCase) ||
        beginning.Contains("schemas.microsoft.com/office/word/2003/wordml", StringComparison.Ordinal) ||
        beginning.Contains("schemas.microsoft.com/office/2006/xmlPackage", StringComparison.Ordinal);

    public static OfficeContents Read(byte[] content, AnalysisBudget budget)
    {
        var listing = new StringBuilder();
        var targets = new StringBuilder();
        var text = new StringBuilder();
        var files = new List<(string, Func<Stream>?)>();
        var length = Math.Min(content.Length, MaxLength);
        var isComplete = OfficeText.Read(new MemoryStream(content, 0, length, writable: false), listing, targets, text).IsComplete;
        try
        {
            using var reader = XmlReader.Create(new MemoryStream(content, 0, length, writable: false), OfficeText.Settings);
            var name = string.Empty;
            while (files.Count < MaxFiles && reader.Read())
            {
                if (reader.NodeType != XmlNodeType.Element)
                {
                    continue;
                }

                // The name is on the element itself in one format, and on the part around it in the other
                while (reader.MoveToNextAttribute())
                {
                    name = reader.LocalName == "name" ? reader.Value : name;
                }

                reader.MoveToElement();
                if (reader.LocalName is not ("binData" or "binaryData" or "docOleData" or "docSuppData") || reader.IsEmptyElement)
                {
                    continue;
                }

                if (reader.LocalName is "docOleData" or "docSuppData")
                {
                    listing.Append(LegacyOffice.Macros).Append('\n');
                    continue;
                }

                var data = new MemoryStream();
                var buffer = new byte[16 * 1024];
                int read;
                while ((read = reader.ReadElementContentAsBase64(buffer, 0, buffer.Length)) > 0)
                {
                    data.Write(buffer, 0, read);
                }

                var file = Unwrap(data.ToArray());
                files.Add((Path.GetFileName(name.Replace('\\', '/')) is { Length: > 0 } fileName ? fileName : "embedded file", ArchiveFiles.InMemory(file)));
            }

            isComplete &= files.Count < MaxFiles;
        }
        catch (Exception ex) when (ex is XmlException or FormatException or InvalidOperationException or NotSupportedException)
        {
            isComplete = false;
        }

        budget.Take(text.Length);
        return OfficeContents.None with
        {
            Text = $"{targets}\n{text}",
            Listing = listing.ToString(),
            Files = files,
            Gap = isComplete ? null : $"Parts of the document are damaged or beyond the limit of {MaxLength >> 20} MB, so something in it {AnalysisGap.Marker}."
        };
    }

    /// <summary>Takes the macro project out of the wrapper that Office puts around it outside its binary format.</summary>
    public static byte[] Unwrap(byte[] content)
    {
        const int maxLength = 16 * 1024 * 1024;
        if (!content.AsSpan().StartsWith("ActiveMime"u8))
        {
            return content;
        }

        // Behind a header whose length varies, there is compressed data
        for (var at = content.AsSpan().IndexOf((byte)0x78); at >= 0 && at < Math.Min(content.Length - 1, 2000); at++)
        {
            if (content[at] != 0x78 || (content[at] << 8 | content[at + 1]) % 31 != 0)
            {
                continue;
            }

            try
            {
                using var output = new MemoryStream();
                using var inflater = new LimitedStream(new ZLibStream(new MemoryStream(content, at, content.Length - at, writable: false), CompressionMode.Decompress), maxLength);
                inflater.CopyTo(output);
                return output.Length > 0 ? output.ToArray() : content;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException)
            {
                // Not the beginning after all
            }
        }

        return content;
    }
}
