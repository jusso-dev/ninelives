using System.Text.RegularExpressions;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

public sealed partial class StaticArtifactAnalyzer
{
    private const int MaxCodes = 20;
    private const int MaxCodeLength = 2000;

    /// <summary>What the QR codes in a picture say, each once.</summary>
    internal static List<string> ReadCodes(byte[] picture, AnalysisBudget budget) => ReadCodes(Picture.Read(picture, budget.TakePicture), budget);

    internal static List<string> ReadCodes(IEnumerable<Picture> pictures, AnalysisBudget budget) =>
        pictures.SelectMany(p => QrCode.Read(p, () => budget.IsOutOfTime)).Select(code => code[..Math.Min(code.Length, MaxCodeLength)]).Distinct(StringComparer.Ordinal).Take(MaxCodes).ToList();

    /// <summary>A page can have its pictures in itself, encoded as text, or draw a code with letters or a table.</summary>
    private static List<string> ReadCodesInPage(string page, AnalysisBudget budget)
    {
        const int maxPictures = 100;
        const int maxShown = 200_000;
        var codes = ReadCodes(HtmlReader.ReadDrawnTables(page), budget);
        if (BlockLetter().IsMatch(page))
        {
            codes.AddRange(ReadCodes(CodeDrawing.InText(HtmlReader.ReadShown(page, maxShown)), budget));
        }

        foreach (var encoded in PictureInPage().Matches(page).Take(maxPictures).Select(m => m.Groups[1].Value))
        {
            var text = encoded.Contains('%') ? Uri.UnescapeDataString(encoded) : encoded;
            var bytes = new byte[text.Length];
            if (Convert.TryFromBase64String(text, bytes, out var length))
            {
                codes.AddRange(ReadCodes(bytes[..length], budget));
            }
        }

        return codes.Distinct(StringComparer.Ordinal).Take(MaxCodes).ToList();
    }

    private static List<string> ReadCodesInDocument(byte[] document, AnalysisBudget budget) =>
        ReadCodes(ArchiveFiles.ReadPictures(document).TakeWhile(_ => budget.PictureBytesLeft > 0).SelectMany(picture => Picture.Read(picture, budget.TakePicture)), budget);

    private IEnumerable<string> DescribeCodes(IEnumerable<string> codes) => codes.Select(code =>
        LinksOf(code) is [var link, ..] ? $"A QR code opens {_iocExtractor.Defang(ArchiveInspector.Printable(link))}." : $"A QR code says '{ArchiveInspector.Printable(code[..Math.Min(code.Length, 100)])}', which is no link.");

    /// <summary>A code can leave out the protocol, and a phone opens it all the same.</summary>
    private List<string> LinksOf(string code) => [.. _iocExtractor.Extract(code, isMessage: true).Where(i => i.Type == IocType.Url).Select(i => i.Value)];

    /// <summary>As it is, or by its number.</summary>
    [GeneratedRegex(@"[\u2580-\u259F\u25A0\u2B1B]|&#(?:96[0-3][0-9]|11035|x25[89][0-9a-f]|x25a0|x2b1b)\b|&(?:block|uhblk|lhblk);", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BlockLetter();

    [GeneratedRegex(@"\bdata:image/[\w.+-]{1,20}(?:;[\w=-]{1,40}){0,3};base64,\s{0,10}([A-Za-z0-9+/=%\s]{100,})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PictureInPage();
}
