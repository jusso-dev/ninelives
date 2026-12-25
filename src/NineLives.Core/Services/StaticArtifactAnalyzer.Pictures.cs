using System.Text;
using System.Text.RegularExpressions;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

public sealed partial class StaticArtifactAnalyzer
{
    private const int MaxCodes = 200;
    private const int MaxCodeLength = 2000;

    /// <summary>What the QR codes in a picture say, each once.</summary>
    internal static List<string> ReadCodes(byte[] picture, AnalysisBudget budget)
    {
        var pictures = Picture.Read(picture, budget.TakePicture, out var problem);
        budget.PictureProblems |= problem;
        return ReadCodes(pictures, budget);
    }

    internal static List<string> ReadCodes(IEnumerable<Picture> pictures, AnalysisBudget budget)
    {
        var codes = new List<string>();
        var parts = new List<((object Drawing, CodePlaces.Box Place) Part, bool IsUnclear)>();
        foreach (var picture in pictures)
        {
            var (texts, isUnclear) = QrCode.Read(picture, () => budget.IsOutOfTime);

            // Dots and small squares do not touch each other, and a phone does not mind
            const int mostPixels = 2;
            for (var by = 1; by <= mostPixels && texts.Count == 0 && picture.Part is not null && budget.TakeDrawing(picture.Gray.LongLength); by++)
            {
                (texts, var isStillUnclear) = QrCode.Read(picture.Thickened(by), () => budget.IsOutOfTime);
                isUnclear = texts.Count == 0 ? isUnclear || isStillUnclear : isStillUnclear;
            }

            codes.AddRange(texts.Select(code => code[..Math.Min(code.Length, MaxCodeLength)]));
            if (picture.Part is { } part && (isUnclear || texts.Count > 0))
            {
                parts.Add((part, isUnclear));
                continue;
            }

            budget.PictureProblems |= isUnclear ? PictureProblem.Parts : PictureProblem.None;
        }

        // In the wrong size, a code that was read elsewhere looks damaged
        budget.PictureProblems |= parts.Exists(p => p.IsUnclear && !parts.Exists(o => !o.IsUnclear && ReferenceEquals(o.Part.Drawing, p.Part.Drawing) && o.Part.Place.Overlaps(p.Part.Place))) ? PictureProblem.Parts : PictureProblem.None;

        budget.PictureProblems |= codes.Count > MaxCodes ? PictureProblem.Size : PictureProblem.None;
        return codes.Distinct(StringComparer.Ordinal).Take(MaxCodes).ToList();
    }

    /// <summary>A page can have its pictures in itself, encoded as text, or draw a code with letters or a table.</summary>
    private static List<string> ReadCodesInPage(string page, AnalysisBudget budget)
    {
        const int maxPictures = 1000;
        const int maxShown = 4_000_000;
        var codes = ReadCodes(HtmlReader.ReadDrawnTables(page, budget).Concat(HtmlReader.ReadDrawings(page, budget)), budget);
        if (HtmlReader.ReadVectors(page, budget) is { } shapes)
        {
            codes.AddRange(ReadCodes(PdfDrawing.Draw(shapes, budget), budget));
        }

        if (BlockLetter().IsMatch(page))
        {
            var shown = HtmlReader.ReadShown(page, maxShown);
            codes.AddRange(ReadCodes(CodeDrawing.InText(shown, budget), budget));
            budget.PictureProblems |= shown.Length >= maxShown ? PictureProblem.Size : PictureProblem.None;
        }

        var count = 0;
        foreach (var encoded in PictureInPage().Matches(page).Select(m => m.Groups[1].Value))
        {
            if (++count > maxPictures || budget.PictureBytesLeft < 0)
            {
                budget.PictureProblems |= PictureProblem.Size;
                break;
            }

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
        ArchiveFiles.ReadPictures(document).TakeWhile(_ => budget.PictureBytesLeft > 0).SelectMany(picture =>
        {
            // Presentations are full of photos. Those that are left when the allowance is used up are the largest ones.
            var problems = budget.PictureProblems;
            var codes = ReadCodes(picture, budget);
            budget.PictureProblems = budget.PictureBytesLeft < 0 ? problems : budget.PictureProblems;
            return codes;
        }).Distinct(StringComparer.Ordinal).Take(MaxCodes).ToList();

    /// <summary>RTF files write their pictures in numbers, and old Office files have them as they are in one of their parts.</summary>
    private static List<string> ReadCodesInside(byte[] file, bool isRichText, AnalysisBudget budget)
    {
        const int maxPictures = 1000;
        const int maxLength = 20 * 1024 * 1024;
        var codes = new List<string>();
        if (isRichText)
        {
            var number = 0;
            foreach (Match picture in PictureInRichText().Matches(Encoding.Latin1.GetString(file)))
            {
                if (++number > maxPictures || budget.PictureBytesLeft < 0)
                {
                    budget.PictureProblems |= PictureProblem.Size;
                    break;
                }

                codes.AddRange(ReadCodes(PdfText.DecodeHex(Encoding.Latin1.GetBytes(picture.Groups[1].Value)), budget));
            }

            return codes.Distinct(StringComparer.Ordinal).Take(MaxCodes).ToList();
        }

        for (int at = 0, count = 0; count < maxPictures && budget.PictureBytesLeft > 0; at++, count++)
        {
            var (png, jpeg) = (file.AsSpan(at).IndexOf((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A]), file.AsSpan(at).IndexOf((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]));
            if (png < 0 && jpeg < 0)
            {
                break;
            }

            at += png < 0 ? jpeg : jpeg < 0 ? png : Math.Min(png, jpeg);
            var problems = budget.PictureProblems;
            codes.AddRange(ReadCodes(file.AsSpan(at, Math.Min(maxLength, file.Length - at)).ToArray(), budget));

            // The bytes can look like a picture by accident, or go on somewhere else in the file
            budget.PictureProblems = problems;
        }

        return codes.Distinct(StringComparer.Ordinal).Take(MaxCodes).ToList();
    }

    /// <param name="where">Empty for a file that is a picture itself.</param>
    internal static IEnumerable<string> DescribeProblems(PictureProblem problems, string where)
    {
        var picture = where.Length == 0 ? "The picture" : $"A picture {where}";
        if (problems.HasFlag(PictureProblem.Kind))
        {
            yield return $"{picture} is of a kind that is not read (WebP, TIFF, HEIC and some others), so a QR code in it {AnalysisGap.Marker}.";
        }

        if (problems.HasFlag(PictureProblem.Size))
        {
            yield return $"{picture} is larger or has more frames than is read, so a QR code in it {AnalysisGap.Marker}.";
        }

        if (problems.HasFlag(PictureProblem.Parts))
        {
            yield return $"{picture} shows parts of a QR code that cannot be read, so the address in it {AnalysisGap.Marker}.";
        }
    }

    internal IEnumerable<string> DescribeCodes(IEnumerable<string> codes) => codes.Select(code =>
        Lures.FindDeviceLink(code) is { } device ? $"A QR code adds another device to an account ({_iocExtractor.Defang(ArchiveInspector.Printable(device))}). Whoever made the code can read along."
        : LinksOf(code) is [var link, ..] ? $"A QR code opens {_iocExtractor.Defang(ArchiveInspector.Printable(link))}."
        : ActionOfPhone().IsMatch(code) ? $"A QR code makes a phone do something else than open a page ('{Shorten(code)}'), so what comes of it {AnalysisGap.Marker}."
        : $"A QR code says '{Shorten(code)}', which is no link.");

    private static string Shorten(string code) => ArchiveInspector.Printable(code[..Math.Min(code.Length, 100)]);

    /// <summary>A code can leave out the protocol, or have the link between other words, and a phone opens it all the same.</summary>
    internal List<string> LinksOf(string code)
    {
        if (Intent().Match(code) is { Success: true } intent)
        {
            code = $"{intent.Groups["scheme"].Value}://{intent.Groups["place"].Value}";
        }
        else if (code.StartsWith("MEBKM:", StringComparison.OrdinalIgnoreCase) || code.StartsWith("MECARD:", StringComparison.OrdinalIgnoreCase))
        {
            code = code.Replace(";", "\n", StringComparison.Ordinal).Replace("\\", string.Empty, StringComparison.Ordinal);
        }

        return [.. _iocExtractor.Extract(code, isMessage: true).Where(i => i.Type == IocType.Url).Select(i => i.Value)];
    }

    /// <summary>Android opens an application this way, or the page when there is none.</summary>
    [GeneratedRegex(@"^\s*intent://(?<place>[^#\s]{1,1500})#Intent;(?:[^#\s]{0,1500};)?scheme=(?<scheme>https?);", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Intent();

    /// <summary>Calls, messages, networks and applications. Not contacts, places, payments and codes for a second factor.</summary>
    [GeneratedRegex(@"^\s*(?!(?:https?|mailto|geo|otpauth|otpauth-migration|begin|mecard|bcd|spc|matmsg|bitcoin|urn|isbn|https?):)(?:[a-z][a-z0-9+.-]{1,30}://|(?:tel|sms|smsto|mmsto|wifi|facetime|intent|market|skype|whatsapp):)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ActionOfPhone();

    /// <summary>From the first bytes of a PNG or JPEG picture.</summary>
    [GeneratedRegex(@"((?:8\s?9\s?5\s?0\s?4\s?[Ee]\s?4\s?7|[Ff]\s?[Ff]\s?[Dd]\s?8\s?[Ff]\s?[Ff])[0-9A-Fa-f\s]{100,})", RegexOptions.CultureInvariant)]
    private static partial Regex PictureInRichText();

    /// <summary>As it is, or by its number.</summary>
    [GeneratedRegex(@"[\u2580-\u259F\u25A0\u2B1B]|&#(?:96[0-3][0-9]|11035|x25[89][0-9a-f]|x25a0|x2b1b)\b|&(?:block|uhblk|lhblk);", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BlockLetter();

    [GeneratedRegex(@"\bdata:image/[\w.+-]{1,20}(?:;[\w=-]{1,40}){0,3};base64,\s{0,10}([A-Za-z0-9+/=%\s]{100,})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PictureInPage();
}
