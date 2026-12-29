using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using System.Xml;

namespace NineLives.Core.Services;

/// <summary>
/// Reads Office documents that are a single XML file: the formats of Word and Excel 2003, and the flat form of the
/// current ones and of those of LibreOffice. Their macros and embedded objects are Base64 text inside.
/// </summary>
internal static class OfficeXml
{
    private const int MaxFiles = 500;
    private const int MaxDepth = 1000;

    /// <summary>The first element decides, as it does for Office. Its namespace can be mentioned anywhere else as well.</summary>
    public static bool IsOfficeXml(string xml) => ReadRoot(xml) is
        ("wordDocument", "http://schemas.microsoft.com/office/word/2003/wordml") or
        ("package", "http://schemas.microsoft.com/office/2006/xmlPackage") or
        ("Workbook", "urn:schemas-microsoft-com:office:spreadsheet") or
        ("document", OfficeText.OpenDocument);

    private static (string Name, string Namespace) ReadRoot(string xml)
    {
        var root = (Name: string.Empty, Namespace: string.Empty);
        XmlText.ForEach(xml, reader =>
        {
            root = reader.NodeType == XmlNodeType.Element ? (reader.LocalName, reader.NamespaceURI) : root;
            return root.Name.Length > 0;
        });
        return root;
    }

    public static OfficeContents Read(XmlContents xml, AnalysisBudget budget)
    {
        var listing = new StringBuilder();
        var targets = new StringBuilder();
        var text = new StringBuilder();
        var script = new StringBuilder();
        var files = new List<(string, Func<Stream>?)>();
        bool isComplete;
        using (var reader = XmlText.Open(xml.Text))
        {
            isComplete = OfficeText.Read(reader, listing, targets, text, script, budget) && xml.IsComplete;
        }

        var holdsPage = false;
        try
        {
            using var reader = XmlText.Open(xml.Text);
            var name = string.Empty;

            // Reading the Base64 text of an element ends on the node behind it
            var isOnNext = false;
            while (files.Count < MaxFiles && (isOnNext ? !reader.EOF : reader.Read()))
            {
                isOnNext = false;
                if (reader.Depth > MaxDepth)
                {
                    break;
                }

                if (reader.NodeType != XmlNodeType.Element)
                {
                    continue;
                }

                holdsPage |= PageXml.IsPageElement(reader);

                // The name is on the element itself in one format, and on the part around it in the other
                while (reader.MoveToNextAttribute())
                {
                    name = reader.LocalName == "name" ? reader.Value : name;
                }

                reader.MoveToElement();
                if (reader.LocalName is not ("binData" or "binaryData" or "binary-data" or "docOleData" or "docSuppData") || reader.IsEmptyElement)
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

                isOnNext = true;
                files.Add((Path.GetFileName(name.Replace('\\', '/')) is { Length: > 0 } fileName ? fileName : "embedded file", ArchiveFiles.InMemory(data.ToArray())));
            }

            isComplete &= files.Count < MaxFiles;
        }
        catch (Exception ex) when (ex is XmlException or FormatException or InvalidOperationException or NotSupportedException)
        {
            isComplete = false;
        }

        budget.Take(text.Length);

        // Whatever is not an address with "https://" is only found in the text itself
        var isOpenDocument = ReadRoot(xml.Text).Namespace == OfficeText.OpenDocument;
        return OfficeContents.None with
        {
            Text = isOpenDocument ? $"{targets}\n{text}\n{ReadText(xml.Text)}" : null,
            Texts = isOpenDocument ? [] : [Encoding.UTF8.GetBytes($"{targets}\n{text}")],
            Script = script.ToString(),
            Listing = listing.ToString(),
            Files = files,
            HoldsPage = holdsPage,
            Gap = isComplete ? OfficeText.GapOf(listing.ToString()) : $"Parts of the document are damaged or beyond the limit of {XmlText.MaxLength >> 20} MB, so something in it {AnalysisGap.Marker}."
        };
    }

    /// <summary>
    /// What a reader sees. LibreOffice also writes its version into the file, which looks like an IP address and a hash.
    /// </summary>
    private static string ReadText(string xml)
    {
        var text = new StringBuilder();
        var skipped = -1;
        XmlText.ForEach(xml, reader =>
        {
            if (reader.NodeType == XmlNodeType.Element)
            {
                text.Append(reader.LocalName is "line-break" or "tab" or "s" ? "\n" : string.Empty);
                skipped = skipped < 0 && !reader.IsEmptyElement && reader.LocalName is "generator" or "binary-data" or "source-code" ? reader.Depth : skipped;
            }
            else if (reader.NodeType == XmlNodeType.EndElement)
            {
                skipped = reader.Depth == skipped ? -1 : skipped;
                text.Append(reader.LocalName is "span" or "a" ? string.Empty : "\n");
            }
            else if (skipped < 0 && reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace)
            {
                text.Append(reader.Value);
            }

            return false;
        });
        return text.ToString();
    }

    /// <summary>True for the wrapper that Office puts around a macro project outside its binary formats.</summary>
    public static bool IsWrapped(ReadOnlySpan<byte> file) => file.StartsWith("ActiveMime"u8);

    private const int PieceLength = 64 * 1024;

    /// <summary>
    /// Takes the macro project out of its wrapper. The header says where the compressed data begins, so other data in
    /// front of it is a decoy.
    /// </summary>
    /// <returns>Null when there is nothing to take out, or more than the upload has left.</returns>
    public static byte[]? Unwrap(byte[] file, AnalysisBudget budget)
    {
        const int pointer = 0x1E;
        const int pointerBase = 46;

        // The two places where versions of Office write it. They are tried when the header is damaged.
        const int early = 0x32;
        const int late = 0x22A;
        int[] places = file.Length > pointer + 2 ? [BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan(pointer)) + pointerBase, early, late] : [];
        foreach (var start in places.Where(p => p < file.Length).Distinct())
        {
            // In pieces that are used again, because a buffer that grows takes three times as much memory as what is in it
            var pieces = new List<(byte[] Buffer, int Length)>();
            var length = 0;
            var isCutOff = false;
            try
            {
                using var data = new LimitedStream(new ZLibStream(new MemoryStream(file, start, file.Length - start, writable: false), CompressionMode.Decompress), Math.Max(0, budget.BytesLeft));
                int read;
                do
                {
                    var buffer = ArrayPool<byte>.Shared.Rent(PieceLength);
                    pieces.Add((buffer, 0));
                    while (pieces[^1].Length < PieceLength && (read = data.Read(buffer, pieces[^1].Length, PieceLength - pieces[^1].Length)) > 0)
                    {
                        pieces[^1] = (buffer, pieces[^1].Length + read);
                        length += read;
                    }
                }
                while (pieces[^1].Length == PieceLength);
                isCutOff = data.IsCutOff;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException)
            {
                // A damaged end does not matter, a damaged beginning means that it begins somewhere else
            }

            budget.Take(length);
            var output = GC.AllocateUninitializedArray<byte>(isCutOff ? 0 : length);
            var at = 0;
            foreach (var (buffer, used) in pieces)
            {
                if (!isCutOff)
                {
                    buffer.AsSpan(0, used).CopyTo(output.AsSpan(at));
                    at += used;
                }

                ArrayPool<byte>.Shared.Return(buffer);
            }

            if (isCutOff)
            {
                return null;
            }

            if (length > 0)
            {
                return output;
            }
        }

        return null;
    }
}
