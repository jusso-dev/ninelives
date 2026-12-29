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

    private const string Access = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=11111111-2222-3333-4444-555555555555&amp;response_type=code&amp;scope=Mail.Read&amp;redirect_uri=https%3A%2F%2Fapp.example.net";

    /// <summary>What makes an email suspicious must not get an all-clear because it is in an attached letter.</summary>
    [Theory]
    [InlineData("Our bank details have changed.", "BSB 062-000, account number 1234 5678", "says that one is new")]
    [InlineData("Unsere Bankverbindung hat sich ge&#228;ndert.", "IBAN: DE89 3704 0044 0532 0130 00", "says that one is new")]
    [InlineData("The plan is ready.", "Open https://microsoft.com/devicelogin and enter the code F7QKX2M9P.", "signs in another device")]
    [InlineData("The plan is ready.", $"Agree here: {Access}", "gives an application access")]
    [InlineData("Our bank details have not changed.", "BSB 062-000, account number 1234 5678", null)]
    [InlineData("Invoice 4711 is due on 15 January.", "BSB 062-000, account number 1234 5678", null)]
    [InlineData("To see the document, press Windows + R,", "then Ctrl + V and Enter.", "into the window for commands")]
    [InlineData("Open PowerShell as administrator.", "Paste the line that was copied.", "into the window for commands")]
    [InlineData("To keep your mailbox, reply to this message", "with your user name and password.", "to send a password or a code")]
    [InlineData("To install the tool, open a terminal", "and run: brew install garden", null)]
    [InlineData("Press Command + Space, type Terminal and press Return.", "Then press Command + V and Return.", "into the window for commands")]
    [InlineData("Your payment could not be verified.", "Open Terminal, press Command + V and then Return.", "into the window for commands")]
    [InlineData("Start the terminal, insert the card", "and paste the receipt into the book.", null)]
    [InlineData("Your payment could not be verified.", "Start the Terminal, press Command + V and then Return.", "into the window for commands")]
    [InlineData("Attackers send messages that ask you to paste a command", "into PowerShell. Report them.", null)]
    [InlineData("Open Terminal and run the tests.", "If they fail, paste the output into the channel.", null)]
    [InlineData("Open PowerShell as administrator.", "Now you can paste the line that was copied.", "into the window for commands")]
    [InlineData("Your payment could not be verified. Open Terminal,", "insert the command with Command + V and press Return.", "into the window for commands")]
    [InlineData("Press Windows + R. In the box that asks what to open", "press Ctrl + V and Enter.", "into the window for commands")]
    [InlineData("Click Copy, open PowerShell", "and paste the result there.", "into the window for commands")]
    [InlineData("Scammers ask people to paste a command", "into PowerShell.", null)]
    [InlineData("With PowerShell 8", "you can paste several lines at once.", null)]
    [InlineData("Open PowerShell as administrator.", "Now you can paste our command and press Enter.", "into the window for commands")]
    [InlineData("Open PowerShell and run the tests.", "If they fail, you can paste the output into the ticket.", null)]
    [InlineData("Open Terminal and run the tests.", "If they fail, paste the error message in the chat.", null)]
    [InlineData("Click Copy, open PowerShell,", "paste the result and press Enter.", "into the window for commands")]
    [InlineData("Press Windows + R", "and paste the result into the Run box.", "into the window for commands")]
    [InlineData("With PowerShell 8", "you can paste text with a right click.", null)]
    [InlineData("PowerShell 8 can paste several lines at once.", "The new terminal has tabs.", null)]
    [InlineData("The document could not be shown. Press Windows + R", "and paste the text.", "into the window for commands")]
    [InlineData("Copy and paste this link into your browser.", "Your flight leaves from Terminal 2.", null)]
    [InlineData("Paste the form into your report,", "and press Enter in the field.", null)]
    [InlineData("We will never send you new bank details by email.", "BSB 062-000, account number 1234 5678", null)]
    [InlineData("The new bank details are in the annex.", "Please ask us.", null)]
    public void RequestInAnAttachedLetter_IsNoAllClear(string first, string second, string? reason)
    {
        var letter = Analyze("a.docx", File("docx", [first, second]));
        var email = Analyze("a.eml", Encoding.ASCII.GetBytes($"From: Garden <a@garden.example>\r\nTo: tom@contoso.com\r\nSubject: Letter\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nPlease see the letter.\r\n" +
            $"--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"a.docx\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{Convert.ToBase64String(File("docx", [first, second]))}\r\n--b--\r\n"));

        Assert.Equal(reason is null ? ThreatVerdict.Benign : ThreatVerdict.Unknown, letter.Verdict);
        Assert.Equal(letter.Verdict, email.Verdict);
        Assert.Equal(reason is not null, letter.Findings.Any(f => f.Contains(reason ?? "may have been missed", StringComparison.Ordinal)));
    }

    /// <summary>What Word itself writes: a link in the middle of a sentence, and a theme as a small archive behind an old document.</summary>
    [Fact]
    public void RequestInWhatWordWrites_IsFound()
    {
        const string sentence = "<w:p><w:r><w:t>Our bank details </w:t></w:r><w:r><w:instrText> HYPERLINK \"https://garden.example/notice\" </w:instrText></w:r><w:r><w:t>have changed.</w:t></w:r></w:p>";
        var theme = Zip(("[Content_Types].xml", "<Types/>"), ("theme/theme/theme1.xml", "<a:theme xmlns:a='a'><a:themeElements/></a:theme>"));
        byte[] old = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, .. new byte[1_000], .. Encoding.Unicode.GetBytes($"Our bank details have changed.\r{Account}\r"), .. new byte[100], .. theme];

        Assert.All([Analyze("a.docx", Word(sentence)), Analyze("a.doc", old)], result => Assert.Contains(result.Findings, f => f.Contains("says that one is new", StringComparison.Ordinal)));
    }

    /// <summary>The first half of the sentence is in another paragraph, and the text is long and has tabs.</summary>
    [Fact]
    public void LongDocumentWithHiddenWords_IsReadToItsEnd()
    {
        const string sentence = "<w:p><w:r><w:t>Our bank details</w:t></w:r></w:p><w:p><w:r><w:t>have cha</w:t></w:r><w:r><w:rPr><w:vanish/></w:rPr><w:t>xq</w:t></w:r><w:r><w:t>nged.</w:t></w:r></w:p>";
        var lines = string.Concat(Enumerable.Repeat($"<w:p><w:r><w:t>{new string('a', 50_000)}</w:t><w:tab/><w:t>b</w:t></w:r></w:p>", 50));

        Assert.Contains(Analyze("a.docx", Word(sentence)).Findings, f => f.Contains("says that one is new", StringComparison.Ordinal));
        Assert.Equal(ThreatVerdict.Benign, Analyze("a.docx", Word(lines)).Verdict);
    }

    /// <summary>Nobody reads the properties of a file or its formulas, and a text that is there twice is not next to itself.</summary>
    [Fact]
    public void WordsThatNobodyReads_AreNoRequest()
    {
        var letter = $"<w:document xmlns:w='w'><w:p><w:r><w:t>{Account}</w:t></w:r></w:p></w:document>";
        var properties = Zip(("[Content_Types].xml", "<Types/>"), ("word/document.xml", letter), ("docProps/core.xml", "<cp:coreProperties xmlns:cp='c'><cp:keywords>new bank details</cp:keywords></cp:coreProperties>"));
        var formula = Zip(("[Content_Types].xml", "<Types/>"), ("xl/workbook.xml", "<workbook/>"), ("xl/worksheets/sheet1.xml", $"<worksheet><sheetData><row><c><f>IF(B2=1,\"Our bank details have changed\",\"\")</f><v></v></c><c t='inlineStr'><is><t>{Account}</t></is></c></row></sheetData></worksheet>"));
        var contract = Encoding.ASCII.GetBytes($@"{{\rtf1\ansi Our bank details have changed.\par {string.Concat(Enumerable.Repeat(@"The garden is open from March to October.\par ", 100))}{{\v x}}{Account}}}");

        Assert.All([Analyze("a.docx", properties), Analyze("a.xlsx", formula), Analyze("a.rtf", contract)], result => Assert.Equal(ThreatVerdict.Benign, result.Verdict));
    }

    private const string Account = "BSB 062-000, account number 1234 5678";

    private static byte[] Word(string body) => Zip(("[Content_Types].xml", "<Types/>"), ("word/document.xml", $"<w:document xmlns:w='w'>{body}<w:p><w:r><w:t>{Account}</w:t></w:r></w:p></w:document>"));

    /// <summary>The same letter in other formats, some of them with something in the middle of a word that nobody sees.</summary>
    [Theory]
    [InlineData("vanish.docx")]
    [InlineData("deleted.docx")]
    [InlineData("hidden.rtf")]
    [InlineData("deleted.rtf")]
    [InlineData("blanks.odt")]
    [InlineData("a.csv")]
    [InlineData("a.vsdx")]
    [InlineData("field.pdf")]
    [InlineData("form.pdf")]
    public void ChangedBankDetailsInOtherFiles_AreNoAllClear(string kind)
    {
        byte[] Letter(string words)
        {
            var (start, end) = (words[..12], words[12..]);
            return kind switch
            {
                "vanish.docx" => Word($"<w:p><w:r><w:t>{start}</w:t></w:r><w:r><w:rPr><w:vanish/></w:rPr><w:t>xq</w:t></w:r><w:r><w:rPr><w:vanish w:val='0'/></w:rPr><w:t>{end}</w:t></w:r></w:p>"),
                "deleted.docx" => Word($"<w:p><w:r><w:t>{start}</w:t></w:r><w:del><w:r><w:delText>xq</w:delText></w:r></w:del><w:r><w:t>{end}</w:t></w:r></w:p>"),
                "hidden.rtf" => Encoding.ASCII.GetBytes($@"{{\rtf1\ansi {start}{{\v xq}}{end}\par \v no \v0 {Account}}}"),
                "deleted.rtf" => Encoding.ASCII.GetBytes($@"{{\rtf1\ansi {start}\deleted xq\plain {end}\par {Account}}}"),
                "blanks.odt" => Zip(("mimetype", "application/vnd.oasis.opendocument.text"), ("content.xml", $"<o:document-content xmlns:o='urn:oasis:names:tc:opendocument:xmlns:office:1.0' xmlns:t='t'><t:p>{words.Replace(" ", "<t:s/>", StringComparison.Ordinal)}</t:p><t:p>{Account}</t:p></o:document-content>")),
                "a.csv" => Encoding.ASCII.GetBytes($"Info,{words}\r\nPay to,\"{Account}\"\r\n"),
                "a.vsdx" => Zip(("[Content_Types].xml", "<Types/>"), ("visio/document.xml", "<VisioDocument/>"), ("visio/pages/page1.xml", $"<PageContents><Shape><Text>{start}<cp IX='0'/>{end}</Text></Shape><Shape><Text>{Account}</Text></Shape></PageContents>")),
                "field.pdf" => Pdf("q Q", $"8 0 obj << /Type /Annot /Subtype /Widget /FT /Tx /V ({words} {Account}) >> endobj"),
                _ => Pdf("q Q", $"8 0 obj << /XFA 9 0 R >> endobj 9 0 obj << /Length 9 >>\nstream\n<template><draw><text>{words}</text></draw><draw><text>{Account}</text></draw></template>\nendstream endobj")
            };
        }

        var (changed, same) = (Analyze(kind, Letter("Our bank details have changed.")), Analyze(kind, Letter("Our bank details have not changed.")));

        Assert.Equal((ThreatVerdict.Unknown, true), (changed.Verdict, changed.Findings.Any(f => f.Contains("says that one is new", StringComparison.Ordinal))));
        Assert.Equal(ThreatVerdict.Benign, same.Verdict);
    }

    /// <summary>A long contract has a bank account on one page, and says on another that something can change.</summary>
    [Fact]
    public void BankAccountFarFromTheWords_IsNoRequest()
    {
        var pages = Enumerable.Repeat("The garden is open from March to October.", 100);

        Assert.Equal(ThreatVerdict.Benign, Analyze("a.docx", File("docx", ["Our bank details have changed.", .. pages, "BSB 062-000, account number 1234 5678"])).Verdict);
    }

    private const string Curly = "If you didn\u2019t authorize this, call +1 (808) 555-0142 to cancel the payment.";

    /// <summary>Letters outside of ASCII, in each way that a file has them.</summary>
    [Theory]
    [InlineData("a.txt", "utf-8")]
    [InlineData("a.txt", "windows-1252")]
    [InlineData("a.txt", "utf-16")]
    [InlineData("a.doc", "utf-16")]
    [InlineData("a.doc", "windows-1252")]
    [InlineData("a.doc", "utf-16", "\u043E")]
    [InlineData("a.doc", "utf-16", "\u200Bo\u200B")]
    public void CallWithATypographicApostrophe_IsFound(string name, string charset, string letter = "o")
    {
        byte[] Bytes(string text) => (charset == "utf-8" ? Encoding.UTF8 : charset == "utf-16" ? Encoding.Unicode : CodePagesEncodingProvider.Instance.GetEncoding(charset)!).GetBytes(text);
        var isWord = name == "a.doc";
        byte[] start = isWord ? [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, .. new byte[1_000]] : charset == "utf-16" ? [0xFF, 0xFE] : [];
        var (lure, bill) = ($"{Charge}\r{Curly.Replace("autho", $"auth{letter}", StringComparison.Ordinal)}\r", $"{Due}\r{Question}\r");

        Assert.True(NamesCall(Analyze(name, [.. start, .. Bytes(isWord ? lure : lure.Replace("\r", "\r\n", StringComparison.Ordinal))])));
        Assert.False(NamesCall(Analyze(name, [.. start, .. Bytes(bill)])));
    }

    /// <summary>In a page, the number can be the text of a link, or only where it leads.</summary>
    [Theory]
    [InlineData("call <a href=\"tel:+18085550142\">+1 (808) 555-0142</a>")]
    [InlineData("<a class=b href='TEL:+1%20808%20555%200142'><b>call us</b></a>")]
    [InlineData("call <span style=\"display:none\">Monday.</span>+1 (808)<!-- x --> 555-0142")]
    [InlineData("<table><tr><td>call</td><td>+1 (808) 555-0142</td></tr></table>")]
    public void NumberInAPage_IsFound(string call)
    {
        var page = $"<html><body><p>{Charge}</p><p>If you did not authorize this, {call} to cancel the payment.</p></body></html>";

        Assert.True(NamesCall(Analyze("a.html", Encoding.ASCII.GetBytes(page))));
        Assert.True(NamesCall(Analyze("a.eml", Encoding.ASCII.GetBytes($"From: Garden <billing@garden.example>\r\nTo: tom@contoso.com\r\nSubject: Invoice\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n{page}"))));
    }

    /// <summary>A document can say "call us", and have the number only in the link.</summary>
    [Theory]
    [InlineData("tel:+18085550142")]
    [InlineData("tel:%2B18085550142")]
    [InlineData("tel:+1 808 555 0142")]
    [InlineData("tel:+61255501234")]
    public void NumberInALinkOfADocument_IsFound(string target)
    {
        const string call = "If you did not authorize this, call us to cancel the payment.";
        var pdf = Pdf($"BT /F1 12 Tf 50 700 Td ({Charge}) Tj 0 -14 Td ({call}) Tj ET", $"8 0 obj << /Type /Annot /A << /S /URI /URI ({target}) >> >> endobj");
        var word = Zip(("[Content_Types].xml", "<Types/>"), ("word/document.xml", $"<w:document xmlns:w='w'><w:p><w:r><w:t>{Charge}</w:t></w:r></w:p><w:p><w:r><w:t>{call}</w:t></w:r></w:p></w:document>"),
            ("word/_rels/document.xml.rels", $"<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'><Relationship Id='a' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink' Target='{target}' TargetMode='External'/></Relationships>"));

        Assert.True(NamesCall(Analyze("a.pdf", pdf)));
        Assert.True(NamesCall(Analyze("a.docx", word)));
    }

    /// <summary>Whoever puts a book in front of the request must not get an all-clear.</summary>
    [Fact]
    public void WordFileWithMoreTextThanIsSearched_LeavesAGap()
    {
        var paragraphs = string.Concat(Enumerable.Repeat($"<w:p><w:r><w:t>{new string('a', 60_000)}</w:t></w:r></w:p>", 71));
        var result = Analyze("a.docx", Zip(("[Content_Types].xml", "<Types/>"), ("word/document.xml", $"<w:document xmlns:w='w'>{paragraphs}</w:document>")));

        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
        Assert.Contains(result.Findings, f => f.Contains("more text than is searched", StringComparison.Ordinal));
    }

    /// <summary>Mail programs break the lines of a page somewhere, which its reader does not see.</summary>
    [Theory]
    [InlineData("\r\n")]
    [InlineData("\r\n\t  ")]
    [InlineData(" ")]
    [InlineData("<br>")]
    public void WordsOnTwoLinesOfAnHtmlEmail_AreOneSentence(string lineBreak)
    {
        var email = $"From: billing@garden.example\r\nTo: tom@contoso.com\r\nSubject: Invoice\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n<p>{Charge}</p><p>{Call.Replace("not ", $"not{lineBreak}", StringComparison.Ordinal)}</p>";

        Assert.True(NamesCall(Analyze("a.eml", Encoding.ASCII.GetBytes(email))));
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
        { "numbers with a range", Pdf($"BT /F2 12 Tf 50 700 Td <{string.Concat(Link.Select(c => (c - 31).ToString("X4", null)))}> Tj ET", "6 0 obj << /Type /Font /Subtype /Type0 /ToUnicode 7 0 R >> endobj", Table("1 begincodespacerange <0000> <FFFF> endcodespacerange 1 beginbfrange <0001> <005F> <0020> endbfrange")) },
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

    /// <summary>Word has a piece of its own for each hyphen, and on a turned page, the lines go another way.</summary>
    [Theory]
    [InlineData("BT /F1 12 Tf 1 0 0 1 50 700 Tm [(https://sign)] TJ ET BT 1 0 0 1 108 700 Tm [(-)] TJ ET BT 1 0 0 1 112 700 Tm [(in.example/a)] TJ ET BT 1 0 0 1 50 680 Tm (now) Tj ET")]
    [InlineData("BT /F1 12 Tf 0 1 -1 0 100 50 Tm (https://sign-in.example/a) Tj 0 1 -1 0 114 50 Tm (now) Tj ET")]
    [InlineData("q 1 0 0 1 50 700 cm BT /F1 12 Tf (https://sign-in.example/a) Tj ET Q q 1 0 0 1 50 680 cm BT /F1 12 Tf (now) Tj ET Q")]
    [InlineData("q .75 0 0 .75 0 800 cm 1 0 0 -1 0 0 cm BT /F1 16 Tf 1 0 0 -1 50 100 Tm (https://sign-in.example/a) Tj 1 0 0 -1 50 120 Tm (now) Tj ET Q")]
    [InlineData("BI /W 1 /H 1 ID (( \u0001EI( EI BT /F1 12 Tf 50 700 Td (https://sign-in.example/a) Tj ET BT 50 600 Td (\\)) Tj ET")]
    public void PiecesOfALine_AreFoundByTheirPlace(string page) =>
        Assert.Equal([Link], Analyze("a.pdf", Pdf(page)).CarvedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value));

    /// <summary>A link of its own can be the beginning of one on the page.</summary>
    [Fact]
    public void ShorterLinkOfItsOwn_IsKept()
    {
        var file = Pdf("BT /F1 12 Tf 50 700 Td [(https://sign-in.exam) (ple/a)] TJ ET", "9 0 obj << /Type /Annot /Subtype /Link /A << /S /URI /URI (https://sign-in.example/) >> >> endobj");

        Assert.Equal(["https://sign-in.example/", Link], Analyze("a.pdf", file).CarvedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value).Order(StringComparer.Ordinal));

        // Nor does the beginning of a name become a site of its own
        var inPieces = Analyze("a.pdf", Pdf("BT /F1 12 Tf 50 700 Td [(https://late.co) (llect-payload.sbs/a)] TJ ET")).CarvedIocs;
        Assert.Equal(["https://late.collect-payload.sbs/a"], inPieces.Where(i => i.Type == IocType.Url).Select(i => i.Value));
        Assert.Equal(["late.collect-payload.sbs"], inPieces.Where(i => i.Type == IocType.Domain).Select(i => i.Value));
    }

    /// <summary>Whoever prints a longer link next to the real one must not hide it.</summary>
    [Theory]
    [InlineData("/OpenAction << /S /JavaScript /JS (app.launchURL\\(\"https://portal.collect-payload.sbs/a\"\\)) >>")]
    [InlineData("/A << /S /URI /URI (https://portal.collect-payload.sbs/a ) >>")]
    [InlineData("/JS 9 0 R >> endobj 9 0 obj << /Length 80 >>\nstream\n// BT Tj\napp.launchURL('https://portal.collect-payload.sbs/a');\nendstream endobj 10 0 obj << /A 1")]
    public void LinkBehindALongerOne_IsKept(string action)
    {
        var found = Analyze("a.pdf", Pdf("BT /F1 12 Tf 50 700 Td [(https://portal.collect-payload.sbs/a) (bc)] TJ ET", $"8 0 obj << /Type /Annot {action} >> endobj")).CarvedIocs;

        Assert.Contains(found, i => i.Value == "https://portal.collect-payload.sbs/a");
        Assert.Contains(found, i => i.Value == "https://portal.collect-payload.sbs/abc");
    }

    /// <summary>Character sets that a file only names, and a table for two bytes with numbers of one.</summary>
    [Theory]
    [InlineData("/Subtype /Type0 /Encoding /UniJIS-UCS2-H", true)]
    [InlineData("/Subtype /TrueType /ToUnicode 7 0 R", false)]
    public void OtherWaysToWriteLetters_AreRead(string font, bool isWide)
    {
        var codes = Convert.ToHexString((isWide ? Encoding.BigEndianUnicode : Encoding.ASCII).GetBytes(Link));
        var file = Pdf($"BT /F2 12 Tf 50 700 Td <{codes}> Tj ET", $"6 0 obj << /Type /Font {font} >> endobj", Table("1 begincodespacerange <0000> <FFFF> endcodespacerange 1 beginbfrange <0020> <007E> <0020> endbfrange"));

        Assert.Equal([Link], Analyze("a.pdf", file).CarvedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value));
    }

    [Fact]
    public void LettersOfOtherAlphabets_AreNoGap()
    {
        var japanese = Pdf($"BT /F2 12 Tf 50 700 Td <{string.Concat(Enumerable.Repeat("82B1", 200))}> Tj ET", "6 0 obj << /Type /Font /Subtype /Type0 /Encoding /90ms-RKSJ-H >> endobj");
        var russian = Pdf($"BT /F2 12 Tf 50 700 Td ({string.Concat(Enumerable.Repeat("ab", 100))}) Tj ET", "6 0 obj << /Type /Font /Subtype /Type1 /Encoding << /Differences [97 /afii10065 /afii10097] >> >> endobj");

        Assert.Equal((ThreatVerdict.Benign, ThreatVerdict.Benign), (Analyze("a.pdf", japanese).Verdict, Analyze("a.pdf", russian).Verdict));
        Assert.StartsWith("\u0430\u044F", PdfText.Read(russian, new AnalysisBudget()).Shown, StringComparison.Ordinal);
    }

    /// <summary>A font without a table has the letters of Windows, or says their names.</summary>
    [Theory]
    [InlineData("didn\\222t", "")]
    [InlineData("d\\201dn\\202t", "/Encoding << /Type /Encoding /Differences [129 /i /quoteright 36 /dollar] >>")]
    [InlineData("didn\\325t", "/Encoding /MacRomanEncoding")]
    [InlineData("didn\\325t", "/Encoding << /BaseEncoding /MacRomanEncoding /Differences [36 /dollar] >>")]
    public void LettersWithoutATable_AreRead(string did, string encoding)
    {
        var page = $"BT /F2 12 Tf 50 700 Td ({Charge}) Tj 0 -14 Td (If you {did} authorize this, call +1 \\(808\\) 555-0142 to cancel the payment.) Tj ET";

        Assert.True(NamesCall(Analyze("a.pdf", Pdf(page, $"6 0 obj << /Type /Font /Subtype /TrueType {encoding} >> endobj"))));
    }

    [Fact]
    public void NamesOfLettersWithAccents_AreRead()
    {
        const string text = "Votre abonnement est renouvel\\351 pour 399,99 EUR. Si vous n'avez pas autoris\\351 ce paiement, appelez le +33 1 55 50 12 34 pour annuler.";
        var file = Pdf($"BT /F2 12 Tf 50 700 Td ({text}) Tj ET", "6 0 obj << /Type /Font /Subtype /Type1 /Encoding << /Differences [233 /eacute /oslash /AE] >> >> endobj");

        Assert.Contains("autoris\u00E9 ce", PdfText.Read(file, new AnalysisBudget()).Shown, StringComparison.Ordinal);
        Assert.Equal(ThreatVerdict.Unknown, Analyze("a.pdf", file).Verdict);
    }

    private static string Stream(int number, string content, string dictionary = "") => $"{number} 0 obj << {dictionary} /Length {content.Length} >>\nstream\n{content}\nendstream endobj\n";

    private static string ShownIn(params string[] objects) => PdfText.Read(Encoding.Latin1.GetBytes($"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n{string.Concat(objects)}\ntrailer << /Root 1 0 R >>\n%%EOF"), new AnalysisBudget()).Shown;

    /// <summary>A page can be cut between any two words, and two pages can have an end in common.</summary>
    [Fact]
    public void PageInSeveralStreams_IsReadAsOne()
    {
        var shown = ShownIn("3 0 obj << /Type /Page /Contents [4 0 R 5 0 R 6 0 R] >> endobj\n7 0 obj << /Type /Page /Contents [4 0 R 8 0 R 6 0 R] >> endobj\n",
            Stream(4, "BT /F1 12 Tf 50 700 Td ["), Stream(5, "(One)"), Stream(6, "] TJ ET"), Stream(8, "(Two)", "/Subtype /Image"));

        Assert.Equal(["One", "Two"], shown.Split('\n', StringSplitOptions.RemoveEmptyEntries));
    }

    [Fact]
    public void PartOfAPageThatIsNotRead_LeavesAGap()
    {
        var shown = new PdfShownText();
        shown.Add("BT /F1 12 Tf [ (a) ] TJ ["u8.ToArray(), 4, string.Empty);
        shown.Add("(b\0c)"u8.ToArray(), 5, string.Empty);
        shown.Add("(pic\0ture)"u8.ToArray(), 6, string.Empty);
        shown.Read("3 0 obj << /Type /Page /Contents [4 0 R] >> endobj", string.Empty);
        Assert.True(shown.IsComplete);

        shown.Read("3 0 obj << /Type /Page /Contents [4 0 R 5 0 R] >> endobj", string.Empty);
        Assert.False(shown.IsComplete);
    }

    /// <summary>The page is in a stream with others at first, and was changed and saved behind it.</summary>
    [Theory]
    [InlineData(true, "New")]
    [InlineData(false, "Old")]
    public void LastVersionOfAPage_Counts(bool isBehind, string expected)
    {
        const string old = "<< /Type /Page /Contents 4 0 R /Resources << /Font << /F1 9 0 R >> >> >>";
        const string changed = "3 0 obj << /Type /Page /Contents 4 0 R /Resources << /Font << /F1 8 0 R >> >> >> endobj\n";
        static string Font(string letters) => $"<< /Type /Font /Encoding << /Differences [1 {string.Concat(letters.Select(l => $"/{l} "))}] >> >>";
        var pack = Stream(10, $"3 0 {old}", "/Type /ObjStm /N 1 /First 4");
        var rest = $"8 0 obj {Font("New")} endobj\n9 0 obj {Font("Old")} endobj\n{Stream(4, "BT /F1 12 Tf <010203> Tj ET")}";

        Assert.Equal(expected, ShownIn(isBehind ? pack + changed + rest : changed + pack + rest).Trim());
    }

    /// <summary>Objects cannot be packed twice, and the number in front of these has two blanks behind it.</summary>
    [Fact]
    public void PackThatNamesItself_IsReadOnce()
    {
        var pack = Stream(10, "10 0 << /ObjStm 1 >>", "/Type /ObjStm /N 1 /First 5").Replace("10 0 obj", "10  0 obj", StringComparison.Ordinal);

        Assert.Equal("One", ShownIn(pack, "3 0 obj << /Type /Page /Contents 4 0 R >> endobj\n", Stream(4, "BT /F1 12 Tf 50 700 Td (One) Tj ET")).Trim());
    }

    /// <summary>A bracket in a name does not begin anything, and neither does one in a comment.</summary>
    [Theory]
    [InlineData("/A#28 1", false)]
    [InlineData("/A#28 1", true)]
    [InlineData("% (\n", true)]
    public void BracketInAName_HidesNothing(string trick, bool isPacked)
    {
        var page = $"<< /Type /Page {trick} /Contents 4 0 R /Resources << /Font << /F1 8 0 R >> >> >>";
        var shown = ShownIn(isPacked ? Stream(10, $"3 0 {page}", "/Type /ObjStm /N 1 /First 4") : $"3 0 obj {page} endobj\n",
            "8 0 obj << /Type /Font /Encoding << /Differences [97 /O /n /e] >> >> endobj\n", Stream(4, "BT /F1 12 Tf (abc) Tj ET"));

        Assert.Equal("One", shown.Trim());
    }

    /// <summary>The data of a small picture has any signs in it, and is no text that is left out.</summary>
    [Fact]
    public void PageWithASmallPicture_IsNoGap()
    {
        var shown = new PdfShownText();
        shown.Add("BT /F1 12 Tf (One) Tj ET"u8.ToArray(), 4, string.Empty);
        shown.Add("/P /MCID 0 BDC q BI /W 4 /H 1 /BPC 8 /CS /G ID \0(\0< EI Q"u8.ToArray(), 5, string.Empty);

        Assert.Equal("One", shown.Read("3 0 obj << /Type /Page /Contents [4 0 R 5 0 R] >> endobj", string.Empty).Trim());
        Assert.True(shown.IsComplete);
    }

    /// <summary>The text of a note has the same name as the text of the page.</summary>
    [Theory]
    [InlineData("/Annots [<< /Type /Annot /Contents (Note /Contents 7 0 R \\) >>) >>]")]
    [InlineData("/Annots [<< /Type /Annot /Resources << /Font << /F1 7 0 R >> >> /Contents (Note) >>]")]
    public void NamesInsideOfANote_AreNotThoseOfThePage(string notes)
    {
        var shown = ShownIn($"3 0 obj << /Type /Page {notes} /Contents 4 0 R /Resources << /Font << /F1 8 0 R >> >> >> endobj\n8 0 obj << /Type /Font /Encoding << /Differences [1 /O /n /e] >> >> endobj\n", Stream(4, "BT /F1 12 Tf <010203> Tj ET"));

        Assert.StartsWith("One", shown, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("q BT /F1 20 Tf 5 Tc 50 740 Td (INVOICE) Tj ET Q BT /F1 12 Tf 1 0 0 1 50 700 Tm (https://sign) Tj 1 0 0 1 108 700 Tm (-in.example/a) Tj ET", "")]
    [InlineData("BT /F2 12 Tf 50 700 Td (https://sign) Tj 72 0 Td (-in.example/a) Tj ET", "6 0 obj << /Type /Font /Subtype /Type3 /FontMatrix [0.01 0 0 0.01 0 0] /FirstChar 32 /Widths 7 0 R >> endobj 7 0 obj [WIDTHS] endobj")]
    public void SettingsOfOtherText_DoNotCutALink(string page, string fonts)
    {
        var found = Analyze("a.pdf", Pdf(page, fonts.Replace("WIDTHS", string.Join(' ', Enumerable.Repeat("50", 95)), StringComparison.Ordinal))).CarvedIocs;

        Assert.Contains(found, i => i.Value == Link);
    }

    [Fact]
    public void LettersThatNobodyCanTell_LeaveAGap()
    {
        var result = Analyze("a.pdf", Pdf($"BT /F2 12 Tf 50 700 Td <{string.Concat(Enumerable.Range(1, 200).Select(i => i.ToString("X4", null)))}> Tj ET", "6 0 obj << /Type /Font /Subtype /Type0 >> endobj"));

        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
        Assert.Contains(result.Findings, f => f.Contains("does not say which letters", StringComparison.Ordinal));
    }

    /// <summary>The first page has its fonts from the group that it is in, and all of it is packed into one stream.</summary>
    [Fact]
    public void PackedPages_HaveTheirOwnFonts()
    {
        const string letters = "htps:/ign-.examl";
        var codes = string.Concat(Link.Select(c => (letters.IndexOf(c, StringComparison.Ordinal) + 1).ToString("X2", null)));
        string[] objects = ["<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>", "<< /Type /Page /Parent 2 0 R /Contents 5 0 R /Resources << /Font << /F1 7 0 R >> >> >>", "<< /Type /Pages /Kids [3 0 R 8 0 R] /Count 2 /Resources << /Font << /F1 6 0 R >> >> >>", "<< /Type /Font /ToUnicode 9 0 R >>", "<< /Type /Font >>"];
        int[] numbers = [3, 8, 2, 6, 7];
        var places = objects.Select((_, i) => objects.Take(i).Sum(o => o.Length + 1)).ToList();
        var index = string.Join(' ', numbers.Zip(places, (n, p) => $"{n} {p}")) + " ";
        static string Stream(int number, string dictionary, string content) => $"{number} 0 obj << {dictionary} /Length {content.Length} >>\nstream\n{content}\nendstream endobj\n";
        var table = $"begincmap 1 begincodespacerange <00> <FF> endcodespacerange {letters.Length} beginbfchar {string.Concat(letters.Select((c, i) => $"<{i + 1:X2}> <{(int)c:X4}>\n"))} endbfchar";
        var file = $"%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n{Stream(10, $"/Type /ObjStm /N 5 /First {index.Length}", index + string.Join(' ', objects))}{Stream(4, "", $"BT /F1 12 Tf 50 700 Td <{codes}> Tj ET")}{Stream(5, "", "BT /F1 12 Tf 50 700 Td (Hello) Tj ET")}{Stream(9, "", table)}trailer << /Root 1 0 R >>\n%%EOF";

        Assert.Equal([Link, "Hello"], PdfText.Read(Encoding.Latin1.GetBytes(file), new AnalysisBudget()).Shown.Split('\n', StringSplitOptions.RemoveEmptyEntries));
    }

    /// <summary>The same lists again and again, for many fonts and pages.</summary>
    [Fact]
    public void ListsThatAreUsedAgainAndAgain_HaveAnEnd()
    {
        var elapsed = TimeLimit.Start();
        var before = GC.GetAllocatedBytesForCurrentThread();
        var shown = new PdfShownText();
        shown.Add(Encoding.Latin1.GetBytes(string.Concat(Enumerable.Range(0, 4_000).Select(i => $"BT /F{i} 1 Tf (a) Tj "))), 4, "/Resources 5 0 R");
        var fonts = string.Concat(Enumerable.Range(0, 4_000).Select(i => $"/F{i} {100 + (i % 2_000)} 0 R "));
        var objects = new StringBuilder($"5 0 obj << /Font << {fonts} >> >> endobj 6 0 obj << /W [{string.Concat(Enumerable.Repeat("0 65534 1 ", 20_000))}] >> endobj 7 0 obj [{string.Concat(Enumerable.Repeat("4 0 R ", 10_000))}] endobj ");
        for (var i = 0; i < 2_000; i++)
        {
            objects.Append(System.Globalization.CultureInfo.InvariantCulture, $"{100 + i} 0 obj << /Type /Font /Subtype /Type0 /DescendantFonts [6 0 R] >> endobj ");
        }

        for (var i = 0; i < 20_000; i++)
        {
            objects.Append(System.Globalization.CultureInfo.InvariantCulture, $"{10_000 + i} 0 obj << /Type /Page /Parent {10_000 + i} 0 R /Contents 7 0 R >> endobj ");
        }

        shown.Read(objects.ToString(), string.Empty);

        Assert.False(shown.IsComplete);
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 4_000_000_000);
        TimeLimit.Check(elapsed, seconds: 10);
    }

    [Theory]
    [InlineData("/Subtype /Type1 /Encoding << /Differences 6 0 R >>", "/a ")]
    [InlineData("/Subtype /Type1 /FirstChar 0 /Widths 6 0 R", "500 ")]
    [InlineData("/Subtype /Type0 /DescendantFonts [7 0 R]", "1 [1] ")]
    public void ListThatManyFontsShare_IsNotReadInFullEachTime(string font, string item)
    {
        var elapsed = TimeLimit.Start();
        var before = GC.GetAllocatedBytesForCurrentThread();
        var shown = new PdfShownText();
        shown.Add(Encoding.Latin1.GetBytes(string.Concat(Enumerable.Range(0, 5_000).Select(i => $"BT /F{i} 1 Tf (a) Tj "))), 4, "/Resources 5 0 R");
        var objects = new StringBuilder($"5 0 obj << /Font << {string.Concat(Enumerable.Range(0, 5_000).Select(i => $"/F{i} {100 + i} 0 R "))} >> >> endobj 6 0 obj [{string.Concat(Enumerable.Repeat(item, 250_000 / item.Length))}] endobj 7 0 obj << /W 6 0 R >> endobj ");
        for (var i = 0; i < 5_000; i++)
        {
            objects.Append(System.Globalization.CultureInfo.InvariantCulture, $"{100 + i} 0 obj << /Type /Font {font} >> endobj ");
        }

        shown.Read(objects.ToString(), string.Empty);

        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 5_000_000_000);
        TimeLimit.Check(elapsed, seconds: 10);
    }

    /// <summary>A few thousand bytes can stand for gigabytes.</summary>
    [Fact]
    public void TableThatMakesALotOfAFewBytes_IsLimited()
    {
        var before = GC.GetAllocatedBytesForCurrentThread();
        var shown = new PdfShownText();
        shown.Add(Encoding.Latin1.GetBytes($"begincmap 1 beginbfchar <41> <{string.Concat(Enumerable.Repeat("0061", 8))}> endbfchar"), 7, string.Empty);
        shown.Add(Encoding.Latin1.GetBytes($"begincmap beginbfchar {new string('[', 4_000_000)} endbfchar"), 8, string.Empty);
        shown.Add(Encoding.Latin1.GetBytes($"BT /F1 1 Tf <{string.Concat(Enumerable.Repeat("41", 2_000_000))}> Tj /F2 1 Tf (a) Tj ET"), 4, "/Resources << /Font << /F1 5 0 R /F2 6 0 R >> >>");

        var text = shown.Read("5 0 obj << /ToUnicode 7 0 R >> endobj 6 0 obj << /ToUnicode 8 0 R >> endobj", string.Empty);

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
            shown.AddObjects(Encoding.Latin1.GetBytes($"6 0 9 {random.Next(30)} {Some()}"), random.Next(5) == 0 ? null : 6, $"/First {random.Next(40)}");
            shown.Add(Encoding.Latin1.GetBytes($"BT /F1 1 Tf (a) Tj {Some()}"), 4, "/Resources << /Font << /F1 6 0 R >> >>");
            shown.Read($"6 0 obj /ToUnicode 7 0 R /F1 6 0 R {Some()}", Some());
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
            shown.Read(string.Concat(Enumerable.Range(0, 5_000).Select(i => $"{i} 0 obj /F1 {i} 0 R /ToUnicode {i % 500} 0 R ")), string.Empty);
        }

        TimeLimit.Check(elapsed, seconds: 25);
    }
}
