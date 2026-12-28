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

        // In a text field, other elements are only written
        Assert.EndsWith("a b", HtmlReader.Read("<textarea hidden><pre></textarea><p>a\r\n   b</p>").Text.Trim());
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

    /// <summary>Chromium gives each letter that is set closer a place of its own, and others do that with all of them.</summary>
    [Fact]
    public void LettersWithAPlaceOfTheirOwn_AreOneWord()
    {
        const string narrow = "ijl'|";
        const string half = " ft.,:/";
        double WidthOf(char c) => narrow.Contains(c, StringComparison.Ordinal) ? 2.7 : half.Contains(c, StringComparison.Ordinal) ? 3.3 : c == '-' ? 4 : 6.7;
        var page = $"BT /F1 12 Tf 50 700 Td {string.Concat($"See {Link} now".Select(c => string.Create(System.Globalization.CultureInfo.InvariantCulture, $"({c}) Tj {WidthOf(c):F1} 0 Td ")))}ET";

        Assert.Equal([Link], Analyze("a.pdf", Pdf(page)).CarvedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value));
    }

    /// <summary>Joined documents have the same names for different fonts, and only the page says which one is meant.</summary>
    [Fact]
    public void FontsWithTheSameNameOnTwoPages_AreNotMixedUp()
    {
        static string Codes(string text, string letters) => string.Concat(text.Select(c => (letters.IndexOf(c, StringComparison.Ordinal) + 1).ToString("X2", null)));
        static string Cmap(int number, string letters)
        {
            var table = $"begincmap 1 begincodespacerange <00> <FF> endcodespacerange {letters.Length} beginbfchar {string.Concat(letters.Select((c, i) => $"<{i + 1:X2}> <{(int)c:X4}>\n"))} endbfchar";
            return $"{number} 0 obj << /Length1 {table.Length} /Length {table.Length} >>\nstream\n{table}\nendstream endobj\n";
        }

        var (one, two) = ("Helo Tm,thprsnay.w", new string([.. Link.Distinct()]));
        string Page(int number, string codes) => $"{number} 0 obj << /Type /Page /Parent 2 0 R /Contents [{number + 1} 0 R {number + 2} 0 R] /Resources {number + 3} 0 R >> endobj\n{number + 1} 0 obj << /Length 40 >>\nstream\n%begincmap\nBT /F1 12 Tf 50 700 Td\nendstream endobj\n" +
            $"{number + 2} 0 obj << /Length {codes.Length} >>\nstream\n<{codes}> Tj ET\nendstream endobj\n{number + 3} 0 obj << /Font << /F1 {number + 4} 0 R >> >> endobj\n{number + 4} 0 obj << /Type /Font /ToUnicode {number + 5} 0 R >> endobj\n";
        var file = $"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [10 0 R 20 0 R] /Count 2 >> endobj\n{Page(10, Codes("Hello Tom, the plan", one))}{Cmap(15, one)}{Page(20, Codes(Link, two))}{Cmap(25, two)}trailer << /Root 1 0 R >>\n%%EOF";

        var shown = PdfText.Read(Encoding.Latin1.GetBytes(file), new AnalysisBudget()).Shown;

        Assert.Equal(["Hello Tom, the plan", Link], shown.Split('\n', StringSplitOptions.RemoveEmptyEntries));
    }

    [Theory]
    [InlineData("txt")]
    [InlineData("pdf")]
    [InlineData("docx")]
    public void CallBehindALotOfText_IsFound(string kind) =>
        Assert.True(NamesCall(Analyze($"a.{kind}", File(kind, [.. Enumerable.Repeat("We meet in the garden on Tuesday and look at the roses.", 12_000), Charge, Call]))));

    /// <summary>Narrow boxes have short lines.</summary>
    [Fact]
    public void CallOnShortLines_IsFound() =>
        Assert.True(NamesCall(Analyze("a.pdf", Pdf($"BT /F1 12 Tf 50 700 Td ({Charge}) Tj {string.Concat(new[] { "If you did not", "authorize this, call", "+1 \\(808\\) 555-0142 to cancel." }.Select(l => $"0 -14 Td ({l}) Tj "))}ET"))));

    [Fact]
    public void CallInANoteOnAPage_IsFound() =>
        Assert.True(NamesCall(Analyze("a.pdf", Pdf("BT /F1 12 Tf 50 700 Td (Invoice) Tj ET", $"9 0 obj << /Type /Annot /Subtype /FreeText /Contents ({(Charge + " " + Call).Replace("(", "\\(", StringComparison.Ordinal).Replace(")", "\\)", StringComparison.Ordinal)}) >> endobj"))));

    /// <summary>A few thousand bytes can stand for gigabytes.</summary>
    [Fact]
    public void TableThatMakesALotOfAFewBytes_IsLimited()
    {
        var before = GC.GetAllocatedBytesForCurrentThread();
        var shown = new PdfShownText();
        shown.Add(Encoding.Latin1.GetBytes($"begincmap 1 beginbfchar <41> <{string.Concat(Enumerable.Repeat("0061", 8))}> endbfchar"), 7, string.Empty);
        shown.Add(Encoding.Latin1.GetBytes($"begincmap beginbfchar {new string('[', 4_000_000)} endbfchar"), 8, string.Empty);
        shown.Add(Encoding.Latin1.GetBytes($"BT /F1 1 Tf <{string.Concat(Enumerable.Repeat("41", 2_000_000))}> Tj /F2 1 Tf (a) Tj ET"), 4, "/Resources << /Font << /F1 5 0 R /F2 6 0 R >> >>");

        var text = shown.Read("5 0 obj << /ToUnicode 7 0 R >> endobj 6 0 obj << /ToUnicode 8 0 R >> endobj");

        Assert.InRange(text.Length, 1, 3_000_000);
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 700_000_000);
        Assert.False(shown.IsComplete);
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
            shown.Add(Encoding.Latin1.GetBytes($"begincmap {Some()}"), 7, string.Empty);
            shown.AddObjects(Encoding.Latin1.GetBytes($"6 0 9 {random.Next(30)} {Some()}"), $"/First {random.Next(40)}");
            shown.Add(Encoding.Latin1.GetBytes($"BT /F1 1 Tf (a) Tj {Some()}"), 4, "/Resources << /Font << /F1 6 0 R >> >>");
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
                shown.Add(Encoding.Latin1.GetBytes("begincmap 1 beginbfrange <0000> <FFFF> <0000> endbfrange"), i, string.Empty);
            }

            shown.Add(Encoding.Latin1.GetBytes($"begincmap {string.Concat(Enumerable.Repeat("beginbfchar <41> ", 200_000))}"), 501, string.Empty);
            shown.Add(Encoding.Latin1.GetBytes($"BT /F1 1 Tf (a) Tj {string.Concat(Enumerable.Repeat(piece, 2_000_000 / piece.Length))}"), 1_000, "/Resources << /Font << /F1 501 0 R >> >>");
            shown.Read(string.Concat(Enumerable.Range(0, 5_000).Select(i => $"{i} 0 obj /F1 {i} 0 R /ToUnicode {i % 500} 0 R ")));
        }

        TimeLimit.Check(elapsed, seconds: 25);
    }
}
