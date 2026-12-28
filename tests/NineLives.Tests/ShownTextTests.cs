using System.IO.Compression;
using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>What somebody reads can be in pieces in a file. Rules about words and links need it as it is read.</summary>
public sealed class ShownTextTests
{
    private const string Link = "https://sign-in.example/a";
    private const string Charge = "Your subscription was renewed for $399.99.";
    private const string Call = "If you did not authorize this, call +1 (808) 555-0142 to cancel the payment.";
    private const string Due = "Thank you for your order. The amount of $399.99 is due on 15 January.";
    private const string Question = "For questions about your invoice, call +1 (808) 555-0142.";

    private static StaticArtifactAnalysisResult Analyze(string name, byte[] content) => new StaticArtifactAnalyzer(new IocExtractor()).Analyze(name, content);

    private static bool NamesCall(StaticArtifactAnalysisResult result) => result.Findings.Any(f => f.Contains("announces a payment ($399.99)", StringComparison.Ordinal));

    private static byte[] Zip(params (string Name, string Text)[] parts)
    {
        using var file = new MemoryStream();
        using (var zip = new ZipArchive(file, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, text) in parts)
            {
                using var part = zip.CreateEntry(name).Open();
                part.Write(Encoding.UTF8.GetBytes(text));
            }
        }

        return file.ToArray();
    }

    private static byte[] File(string kind, string[] lines) => kind switch
    {
        "docx" => Zip(("[Content_Types].xml", "<Types/>"), ("word/document.xml", $"<w:document xmlns:w='w'>{string.Concat(lines.Select(l => $"<w:p><w:r><w:t>{l[..9]}</w:t></w:r><w:r><w:t>{l[9..]}</w:t></w:r></w:p>"))}</w:document>")),
        "odt" => Zip(("mimetype", "application/vnd.oasis.opendocument.text"), ("content.xml", $"<o:document-content xmlns:o='urn:oasis:names:tc:opendocument:xmlns:office:1.0' xmlns:t='t'>{string.Concat(lines.Select(l => $"<t:p>{l}</t:p>"))}</o:document-content>")),
        "rtf" => Encoding.ASCII.GetBytes($@"{{\rtf1\ansi {string.Join(@"\par ", lines)}}}"),
        "html" => Encoding.ASCII.GetBytes($"<html><body>{string.Concat(lines.Select(l => $"<p>{l.Replace("not ", "not\r\n    ", StringComparison.Ordinal)}</p>"))}</body></html>"),
        "txt" => Encoding.ASCII.GetBytes(string.Join("\r\n", lines)),
        _ => Pdf($"BT /F1 12 Tf 50 700 Td {string.Join(" 0 -14 Td ", lines.Select(l => $"[{string.Join(" -20 ", l.Chunk(3).Select(c => $"({new string(c).Replace("(", "\\(", StringComparison.Ordinal).Replace(")", "\\)", StringComparison.Ordinal)})"))}] TJ"))} ET")
    };

    private static byte[] Pdf(string page, params string[] objects)
    {
        var text = new StringBuilder("%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> >> endobj\n");
        text.Append($"4 0 obj << /Length {page.Length} >>\nstream\n{page}\nendstream endobj\n5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n");
        return Encoding.Latin1.GetBytes(text.AppendJoin('\n', objects).Append("\ntrailer << /Root 1 0 R >>\n%%EOF").ToString());
    }

    /// <summary>The rule for the body of an email. Without a sender, only words that no bill has are enough.</summary>
    [Theory]
    [InlineData("docx")]
    [InlineData("odt")]
    [InlineData("rtf")]
    [InlineData("html")]
    [InlineData("txt")]
    [InlineData("pdf")]
    public void FileThatWantsACallAboutAPayment_IsNoAllClear(string kind)
    {
        var (lure, bill) = (Analyze($"a.{kind}", File(kind, [Charge, Call])), Analyze($"a.{kind}", File(kind, [Due, Question])));

        Assert.Equal((ThreatVerdict.Unknown, true), (lure.Verdict, NamesCall(lure)));
        Assert.Equal((ThreatVerdict.Benign, false), (bill.Verdict, NamesCall(bill)));
    }

    /// <summary>Mail programs break the lines of a page somewhere, which its reader does not see.</summary>
    [Theory]
    [InlineData("\r\n", true)]
    [InlineData("\r\n\t  ", true)]
    [InlineData(" ", true)]
    [InlineData("<br>", false)]
    public void WordsOnTwoLinesOfAnHtmlEmail_AreOneSentence(string lineBreak, bool isOne)
    {
        var email = $"From: billing@garden.example\r\nTo: tom@contoso.com\r\nSubject: Invoice\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n<p>{Charge}</p><p>{Call.Replace("not ", $"not{lineBreak}", StringComparison.Ordinal)}</p>";

        Assert.Equal(isOne, NamesCall(Analyze("a.eml", Encoding.ASCII.GetBytes(email))));
    }

    [Fact]
    public void PreformattedText_KeepsItsLines()
    {
        Assert.Equal("a b", HtmlReader.Read("<p>a\r\n   b</p>").Text.Trim());
        Assert.Equal("a\r\n  b\nc d", HtmlReader.Read("<pre>a\r\n  b</pre>c\nd").Text.Trim());
    }

    public static TheoryData<string, byte[]> PiecesOfALink => new()
    {
        { "each letter for itself", Pdf($"BT /F1 12 Tf 50 700 Td [{string.Join(" -20 ", Link.Select(c => $"({c})"))}] TJ ET") },
        { "hexadecimal", Pdf($"BT /F1 12 Tf 50 700 Td [<{Convert.ToHexString(Encoding.ASCII.GetBytes(Link[..9]))}> 5 ({Link[9..]})]TJ ET") },
        { "numbers with a range", Pdf($"BT /F2 12 Tf 50 700 Td <{string.Concat(Link.Select(c => (c - 31).ToString("X4", null)))}> Tj ET", "6 0 obj << /Type /Font /ToUnicode 7 0 R >> endobj", Table("1 begincodespacerange <0000> <FFFF> endcodespacerange 1 beginbfrange <0001> <005F> <0020> endbfrange")) },
        { "numbers with a list", Pdf($"BT /F2 12 Tf 50 700 Td <{string.Concat(Link.Select(c => (c - 31).ToString("X2", null)))}> Tj ET", "6 0 obj << /Type /Font /ToUnicode 7 0 R >> endobj", Table($"1 begincodespacerange <00> <FF> endcodespacerange 1 beginbfrange <01> <5F> [{string.Concat(Enumerable.Range(32, 95).Select(c => $"<{c:x4}>"))}] endbfrange")) },
        { "numbers one by one, font in a packed object", Pdf($"BT /F2 12 Tf 50 700 Td <{string.Concat(Link.Select(c => (c - 31).ToString("X2", null)))}> Tj ET", Packed("6 0 ", "<< /Type /Font /ToUnicode 7 0 R >>"), Table($"1 begincodespacerange <00> <FF> endcodespacerange 95 beginbfchar {string.Concat(Enumerable.Range(32, 95).Select(c => $"<{c - 31:X2}> <{c:X4}>\n"))} endbfchar")) }
    };

    private static string Table(string content) => $"7 0 obj << /Length {content.Length + 10} >>\nstream\nbegincmap {content}\nendstream endobj";

    private static string Packed(string numbers, string content) => $"8 0 obj << /Type /ObjStm /N 1 /First {numbers.Length} /Length {numbers.Length + content.Length} >>\nstream\n{numbers}{content}\nendstream endobj";

    [Theory]
    [MemberData(nameof(PiecesOfALink))]
    public void LinkInPiecesOnAPageOfAPdf_IsFound(string how, byte[] file)
    {
        Assert.NotEmpty(how);
        Assert.Equal([Link], Analyze("a.pdf", file).CarvedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value));
    }

    /// <summary>What stands next to a link does not belong to it, and neither does the next line.</summary>
    [Theory]
    [InlineData("BT /F1 12 Tf 50 700 Td (See) Tj 30 0 Td (https://sign-in.example/a) Tj 150 0 Td (today) Tj ET")]
    [InlineData("BT /F1 12 Tf 50 700 Td (https://sign-in.example/a) Tj 0 -14 Td (today) Tj ET")]
    [InlineData("BT /F1 12 Tf 1 0 0 1 50 700 Tm (https://sign-in.example/a) Tj 1 0 0 1 250 700 Tm (today) Tj ET")]
    [InlineData("BT /F1 12 Tf 50 700 Td [(https://sign-in.example/a) -300 (today)] TJ ET")]
    [InlineData("BT /F1 12 Tf (https://sign-in.example/a) Tj ET BT (today) Tj ET")]
    [InlineData("BT /F1 12 Tf (https://sign-in.example/a) Tj T* (today) Tj ET")]
    public void LinkOnAPageOfAPdf_EndsWhereItEnds(string page) =>
        Assert.Equal([Link], Analyze("a.pdf", Pdf(page)).CarvedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value));

    [Fact]
    public void DamagedPageOrTable_IsReadWithoutAnError()
    {
        var elapsed = TimeLimit.Start();
        var random = new Random(1);
        string[] words = ["BT", "ET", "Tf", "Tj", "TJ", "Td", "Tm", "T*", "'", "[", "]", "(", ")", "<", ">", "<41", "(a)", "/F1", "/F2", "/", "%", "\n", "1", "-300", "1e999", "beginbfrange", "beginbfchar", "endbfrange", "endbfchar", "<01>", "<FFFFFFFF>", "<0041>", "begincodespacerange", "<00>", "begincmap", "7 0 obj", "/ToUnicode 7 0 R", "/F1 6 0 R"];
        string Some() => string.Join(' ', Enumerable.Range(0, random.Next(40)).Select(_ => words[random.Next(words.Length)]));
        for (var i = 0; i < 20_000; i++)
        {
            var shown = new PdfShownText();
            shown.Add(Encoding.Latin1.GetBytes($"begincmap {Some()}"), 7);
            shown.AddObjects(Encoding.Latin1.GetBytes($"6 0 9 {random.Next(30)} {Some()}"), $"/First {random.Next(40)}");
            shown.Add(Encoding.Latin1.GetBytes($"BT /F1 1 Tf (a) Tj {Some()}"), 4);
            shown.Read($"6 0 obj /ToUnicode 7 0 R /F1 6 0 R {Some()}");
        }

        TimeLimit.Check(elapsed, seconds: 15);
    }

    [Fact]
    public void PagesAndTablesThatAreALotOfWork_HaveAnEnd()
    {
        var elapsed = TimeLimit.Start();
        foreach (var piece in new[] { "(a) Tj ", "/F1 1 Tf ", "[<41> -300 ", "(", "<", "1 1 Td (a) Tj ", "\\", "%" })
        {
            var shown = new PdfShownText();
            for (var i = 0; i < 500; i++)
            {
                shown.Add(Encoding.Latin1.GetBytes("begincmap 1 beginbfrange <0000> <FFFF> <0000> endbfrange"), i);
            }

            shown.Add(Encoding.Latin1.GetBytes($"begincmap {string.Concat(Enumerable.Repeat("beginbfchar <41> ", 200_000))}"), 501);
            shown.Add(Encoding.Latin1.GetBytes($"BT /F1 1 Tf (a) Tj {string.Concat(Enumerable.Repeat(piece, 4_000_000 / piece.Length))}"), 1_000);
            shown.Read(string.Concat(Enumerable.Range(0, 5_000).Select(i => $"{i} 0 obj /F1 {i} 0 R /ToUnicode {i % 500} 0 R ")));
        }

        TimeLimit.Check(elapsed, seconds: 25);
    }
}
