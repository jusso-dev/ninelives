using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>What a rich text document does when Word opens it, however it is written down.</summary>
public sealed class RtfDocumentTests
{
    private const string Link = "https://portal-login.phish-test.sbs/verify?id=1";

    private static readonly StaticArtifactAnalyzer Analyzer = new(new IocExtractor());

    /// <summary>An empty group must not cost the findings in the rest of the file.</summary>
    [Fact]
    public void EmptyGroupsAroundTheTextOfALink_CostNothing()
    {
        const string rtf = @"{\rtf1\ansi{\field{\*\fldinst DDEAUTO cmd ""/c calc""}{\fldrslt a}}{\field{\*\fldinst HYPERLINK ""https://garden.example/a""}{\footnote\fldrslt}}}";

        Assert.Contains(new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.rtf", System.Text.Encoding.ASCII.GetBytes(rtf)).MatchedRules, r => r.RuleId == "NL-YARA-020");
    }

    /// <summary>What the author of a document writes into its properties does not go on in its text.</summary>
    [Theory]
    [InlineData(@"{\*\userprops{\propname Portal}\proptype30{\staticval https://sign-in.example/a}}Open")]
    [InlineData(@"{\info{\title https://sign-in.example/a}{\author Ana}}")]
    [InlineData(@"Read{\footnote https://sign-in.example/a}this")]
    [InlineData(@"https://sign-{\b in.exam}ple/a")]
    [InlineData(@"https://sign-{\*\comment}in.example/a")]
    [InlineData(@"https://sign-{\*\comment a note}in.example/a")]
    [InlineData(@"https://sign-{\footnote}in.example/a")]
    [InlineData(@"https://sign-in.example/a{\*\bkmkend Link1} next")]
    [InlineData(@"{\field{\*\fldinst HYPERLINK ""https://sign-{\title}in.example/a""}{\fldrslt Open}}")]
    public void LinkInAnotherPlace_EndsThere(string content) =>
        Assert.Equal("https://sign-in.example/a", Assert.Single(new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.rtf", System.Text.Encoding.ASCII.GetBytes($@"{{\rtf1\ansi {content}}}")).CarvedIocs, i => i.Type == IocType.Url).Value);

    [Theory]
    [InlineData(@"{\field{\*\fldinst{HYPERLINK ""https://portal-login.phish-test.sbs/verify?id=1""}}{\fldrslt Open}}")]
    [InlineData(@"{\field{\*\fldinst{HYPERLINK ""\u104 ?ttps\'3a//portal-login.{\b phish-test}.sb" + "\r\n" + @"s/verify?id=1""}}{\fldrslt Open}}")]
    [InlineData(@"See https://portal-login.phish-test.sbs/verify?id=1\'a1\'43 or call us")]
    [InlineData(@"{\*\unknown https://portal-login.phish-test.sbs/verify?id=1 }")]
    [InlineData(@"{\pict {\field{\*\fldinst HYPERLINK ""https://portal-login.phish-test.sbs/verify?id=1""}}}")]
    public void Link_IsFound(string body)
    {
        var result = Analyze(body);

        Assert.Equal("Rich Text Document (RTF)", result.DetectedFileType);
        Assert.Contains(result.CarvedIocs, i => i.Value == Link);
        Assert.Equal(ThreatVerdict.Benign, result.Verdict);
    }

    [Theory]
    [InlineData(@"{\field{\*\fldinst DDEAUTO cmd.exe ""/c calc""}}", "NL-YARA-020")]
    [InlineData(@"{\field{\*\fldinst DDE{\objclass }AU{\*\x }TO cmd.exe ""/c calc""}}", "NL-YARA-020")]
    [InlineData(@"{\field{\*\fldinst D\'44\u69 ?AUTO cmd.exe", "NL-YARA-020")]
    [InlineData(@"{\*\template https://portal-login.phish-test.sbs/t.dotm}", "NL-YARA-016")]
    [InlineData(@"{\*\template \\\\203.0.113.5\\share\\t.dotm}", "NL-YARA-016")]
    [InlineData(@"{\*\template http:\\\\portal-login.phish-test.sbs\\t.dotm}", "NL-YARA-016")]
    [InlineData(@"{\*\template //203.0.113.5/share/t.dotm}", "NL-YARA-016")]
    [InlineData(@"{\object\objemb{\*\objclass Equation.3}}", "NL-YARA-015")]
    [InlineData(@"{\field{\*\fldinst IF 1 = 1 {\field{\*\fldinst DDEAUTO cmd.exe ""/c calc""}{\fldrslt x}} }{\fldrslt x}}", "NL-YARA-020")]
    [InlineData(@"{\field{\*\fldinst IF 1 = 1 {\field{\*\fldinst DDEAUTO cmd.exe ""/c calc""", "NL-YARA-020")]
    public void ActiveContent_IsFound(string body, string rule) => Assert.Contains(Analyze(body).MatchedRules, r => r.RuleId == rule);

    /// <summary>The text belongs to the field around it, and not to a link further up or inside another field.</summary>
    [Theory]
    [InlineData(@"{\field{\*\fldinst HYPERLINK ""ADDRESS""}{\fldrslt https://login.microsoftonline.com/}}", true)]
    [InlineData(@"{\field{\*\fldinst HYPERLINK \\o ""a tip"" ""ADDRESS""}{\fldrslt https://login.microsoftonline.com/}}", true)]
    [InlineData(@"{\field{\*\fldinst HYPERLINK ""ADDRESS""}{\fldrslt {\field{\*\fldinst PAGE}{\fldrslt }}https://login.microsoftonline.com/}}", true)]
    [InlineData(@"{\field{\*\fldinst HYPERLINK ""ADDRESS""}{\fldrslt {\fldrslt https://login.microsoftonline.com/}}}", true)]
    [InlineData(@"{\field{\*\fldinst HYPERLINK ""ADDRESS""}{\fldrslt here}} {\field{\*\fldinst DOCPROPERTY Company}{\fldrslt www.microsoft.com}}", false)]
    [InlineData(@"{\field{\*\fldinst HYPERLINK ""ADDRESS""}{\fldrslt here}} {\field{\fldrslt www.microsoft.com}}", false)]
    [InlineData(@"{\field{\*\fldinst HYPERLINK \\l ""bookmark""}{\fldrslt www.microsoft.com}}", false)]
    public void TextOfALink_IsComparedWithItsOwnAddress(string body, bool isDeceptive)
    {
        var result = Analyze(body.Replace("ADDRESS", Link, StringComparison.Ordinal));

        Assert.Equal(isDeceptive, result.MatchedRules.Any(r => r.RuleId == "NL-MAIL-003"));
    }

    [Fact]
    public void OrdinaryDocument_IsBenign()
    {
        var picture = string.Concat(Enumerable.Repeat("89504e470d0a1a0a\r\n", 400_000));
        var result = Analyze($@"{{\fonttbl{{\f0 Arial;}}}}{{\*\template C:\\Templates\\Normal.dotm}}{{\pict\pngblip {picture}}}{{\pict\bin5 {{{{{{{{{{}}Our garden opens in March.\par");

        Assert.Equal(ThreatVerdict.Benign, result.Verdict);
        Assert.Empty(result.CarvedIocs);
    }

    /// <summary>Word skips almost anything between two digits, which is how exploits keep their object from being found.</summary>
    [Theory]
    [InlineData(@"{\object\objemb{\*\objclass Package}{\*\objdata OBJECT}}")]
    [InlineData(@"{\object\objupdate{\objdata{\*\objdata HALF1{\*\junk 12345}" + "\r\n \t" + @"\par\'41 HALF2}}}")]
    [InlineData(@"{\object\objocx{\*\objdata HALF1\bin2 BYTESHALF3}}")]
    public void EmbeddedProgram_IsAnalysedOnItsOwn(string body)
    {
        var program = new byte[2000];
        "MZ"u8.CopyTo(program);
        program[60] = 0x80;
        "PE\0\0"u8.CopyTo(program.AsSpan(0x80));
        var data = Convert.ToHexString(Container("Package", [2, 0, .. "Invoice.exe\0C:\\a\0"u8, 0, 0, 3, 0, 4, 0, 0, 0, .. "C:\\\0"u8, .. BitConverter.GetBytes(program.Length), .. program]));
        var half = (data.Length / 4 * 2) + 1;
        var bytes = data[(half - 1)..(half + 3)];

        var result = Analyze(body
            .Replace("OBJECT", data, StringComparison.Ordinal)
            .Replace("HALF1\\bin2 BYTES", $"{data[..(half - 1)]}\\bin2 {Encoding.Latin1.GetString(Convert.FromHexString(bytes))}", StringComparison.Ordinal)
            .Replace("HALF1", data[..half], StringComparison.Ordinal)
            .Replace("HALF2", data[half..].ToLowerInvariant(), StringComparison.Ordinal)
            .Replace("HALF3", data[(half + 3)..], StringComparison.Ordinal));

        // With what is in the way, it is a second file, because other programs than Word might read it like that
        var hash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(program));
        var file = Assert.Single(result.Attachments!, a => a.Sha256 == hash);
        Assert.Equal(("Invoice.exe", "Windows PE Executable (MZ/PE)", 2000L), (file.FileName, file.DetectedFileType, file.SizeBytes));
        Assert.Equal(body.Contains("junk", StringComparison.Ordinal) ? 2 : 1, result.Attachments!.Count);
    }

    /// <summary>Word forgets the first half of a byte when a character in hexadecimal follows, and takes what is announced for raw data.</summary>
    [Fact]
    public void HalfBytesAndRawData_AreReadLikeWordReadsThem()
    {
        var data = Convert.ToHexString(Container("Package", [2, 0, .. "note.txt\0C:\\a\0"u8, 0, 0, 3, 0, 1, 0, 0, 0, 0, 5, 0, 0, 0, .. "hello"u8]));

        var halved = Analyze($@"{{\object{{\*\objdata {data[..40]}F\'41{data[40..]}}}}}");
        Assert.Contains(halved.Attachments!, a => a.FileName == "note.txt" && a.Sha256 == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");

        Assert.Equal(ThreatVerdict.Benign, Analyze($@"{{\object{{\*\objdata {data}}}}}").Verdict);
        Assert.Equal(ThreatVerdict.Unknown, Analyze($@"{{\object{{\*\objdata {data}\bin9999 ab}}}}").Verdict);
    }

    /// <summary>Programs disagree about what counts in between, and Office never writes any of it.</summary>
    [Theory]
    [InlineData(@"{\object{\*\objdata {\fonttbl DECOY}SCRIPT}}")]
    [InlineData(@"{\object{\*\objdata {\*\x SCRIPT}DECOY}}")]
    [InlineData(@"{\object{\*\objdata \uc100\u63 SCRIPT}}")]
    [InlineData(@"{\object{\*\objdata DECOY}}\bin9 {\objdata {\object{\*\objdata SCRIPT}}")]
    [InlineData(@"{\object{\*\objdata DECOYSCRIPT}}")]
    public void ObjectBehindADecoy_IsFoundOrLeavesAGap(string body)
    {
        static string Package(string name) => Convert.ToHexString(Container("Package", [2, 0, .. Encoding.ASCII.GetBytes($"note.txt\0C:\\{name}\0"), 0, 0, 3, 0, 1, 0, 0, 0, 0, 2, 0, 0, 0, .. "x="u8])[..^4]);

        var result = Analyze(body.Replace("DECOY", Package("note.txt"), StringComparison.Ordinal).Replace("SCRIPT", Package("run.js"), StringComparison.Ordinal));

        Assert.Equal(ThreatVerdict.Suspicious, result.Verdict);
        Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-YARA-017");
    }

    /// <summary>Windows goes by the name of a file, whatever it begins with.</summary>
    [Fact]
    public void BeginningOfARichText_DoesNotHideAnotherFile()
    {
        static StaticArtifactAnalysisResult Behind(string name, string content) => Analyzer.Analyze(name, Encoding.Latin1.GetBytes(content));

        Assert.Contains(Behind("a.bat", "{\\rtf1{\\pict\r\nvssadmin delete shadows /all /quiet\r\n").MatchedRules, r => r.RuleId == "NL-YARA-006");
        Assert.Contains(Behind("a.rtf", "{\\rtf1{\\pict\r\nvssadmin delete shadows /all /quiet\r\n").MatchedRules, r => r.RuleId == "NL-YARA-006");
        Assert.Equal("PDF Document", Behind("a.pdf", "{\\rtf1}%PDF-1.7\n1 0 obj\n<< >>\nendobj").DetectedFileType);
    }

    [Fact]
    public void EmbeddedDocument_IsFoundBehindADamagedHeader()
    {
        var document = CompoundFileWriter.Write([new("\u0001Ole", Encoding.Unicode.GetBytes(Link)), new("Something", new byte[5000])]);
        byte[] damaged = [9, 9, 9, 9, 7, 7, 7, 7, 0xFF, 0xFF, 0xFF, 0xFF, .. document];

        Assert.All([Container("Word.Document.8", document), Container("OLE2Link", [1, 2, 3, .. document]), damaged], data =>
        {
            var result = Analyze($@"{{\object{{\*\objdata {Convert.ToHexString(data)}}}}}");
            Assert.Single(result.Attachments!, a => a.DetectedFileType == "OLE2 Compound Document / MSI");
            Assert.Contains(result.CarvedIocs, i => i.Value == Link);
        });
    }

    [Fact]
    public void ObjectThatCannotBeRead_IsNotCalledBenign()
    {
        Assert.Equal(ThreatVerdict.Unknown, Analyze(@"{\object{\*\objdata 0105000002}}").Verdict);
        Assert.Equal(ThreatVerdict.Unknown, Analyze(@"{\object{\*\objdata }}").Verdict);
        static StaticArtifactAnalysisResult With(params byte[][] objects) => Analyze($@"{{\object{{\*\objdata {Convert.ToHexString([.. objects.SelectMany(o => o)])}}}}}");
        static byte[] LinkTo(string address, string network) => [1, 5, 0, 0, 1, 0, 0, 0, .. Name("htmlfile"), .. Name(address), .. Name(""), .. Name(network), .. new byte[8]];
        Assert.Contains(With(LinkTo(Link, "")).MatchedRules, r => r.RuleId == "NL-YARA-016");
        Assert.Contains(With(LinkTo(@"Z:\a.doc", @"\\files.phish-test.sbs\share")).MatchedRules, r => r.RuleId == "NL-YARA-016");
        Assert.DoesNotContain(With(LinkTo(@"Z:\a.doc", "")).MatchedRules, r => r.RuleId == "NL-YARA-016");

        // Neither what is behind a link, nor a second file with the same name and size, nor what is in front of a document
        byte[] Package(string content) => Container("Package", [2, 0, .. "note.txt\0C:\\a\0"u8, 0, 0, 3, 0, 1, 0, 0, 0, 0, .. BitConverter.GetBytes(content.Length), .. Encoding.ASCII.GetBytes(content)])[..^4];
        Assert.Contains(With(LinkTo("a.doc", ""), Package("vssadmin delete shadows")).Attachments!, a => a.FileName == "note.txt");
        Assert.Equal(2, With(Package("a harmless little note "), Package("vssadmin delete shadows")).Attachments!.Count);
        Assert.Equal(ThreatVerdict.Unknown, With(Container("Equation.2", [28, 0, 0, 0, 2, 0, .. new byte[200], .. CompoundFileWriter.Write([new("WordDocument", new byte[5000])])])).Verdict);
        Assert.Equal(ThreatVerdict.Unknown, With(Container("Package", [2, 0, .. "note.txt\0C:\\a\0"u8, 0, 0, 1, 0, .. "cmd.exe /c calc\0"u8, .. new byte[8]])).Verdict);
    }

    /// <summary>What is kept of a link must not grow with the number of links around it.</summary>
    [Fact]
    public void NestedLinks_TakeLittleMemory()
    {
        var results = string.Concat(Enumerable.Repeat("{\\fldrslt ", 5000)) + new string('A', 2_000_000) + new string('}', 5000);
        var fields = string.Concat(Enumerable.Repeat($"{{\\field{{\\*\\fldinst HYPERLINK \"{Link}\"}}{{\\fldrslt a}}}}", 5000));
        var before = GC.GetAllocatedBytesForCurrentThread();

        Analyze($"{{\\field{{\\*\\fldinst HYPERLINK \"{Link}\"}}{results}}}");
        var many = RtfDocument.Read(Encoding.ASCII.GetBytes($"{{\\rtf1 {fields}}}"), new AnalysisBudget());

        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 200_000_000);
        Assert.Equal(2000, many.Links.Count);
        Assert.Contains(AnalysisGap.Marker, many.Gap);
    }

    /// <summary>What the analysis keeps of a file must not depend on how the text in it is written.</summary>
    [Fact]
    public void ManyFields_AreCutOffLikeAnyOtherText()
    {
        var many = OfficeContentsOf(string.Concat(Enumerable.Repeat($"{{\\fldinst {Link}}}", 200_000)));

        Assert.InRange(many.Text!.Length, 4_000_000, 4_400_000);
        Assert.Contains(AnalysisGap.Marker, many.Gap);

        static OfficeContents OfficeContentsOf(string body) => RtfDocument.Read(Encoding.ASCII.GetBytes($"{{\\rtf1 {body}}}"), new AnalysisBudget());
    }

    [Theory]
    [InlineData("{", 3_000_000)]
    [InlineData("\\a", 3_000_000)]
    [InlineData("{\\objdata 0", 500_000)]
    [InlineData("{\\fldinst ", 500_000)]
    [InlineData("\\bin99999999 ", 500_000)]
    [InlineData("\\u-1 ", 1_000_000)]
    [InlineData("}", 3_000_000)]
    public void HostileFiles_TakeLittleTime(string part, int count)
    {
        var clock = TimeLimit.Start();
        Analyze($@"{{\field{{\*\fldinst HYPERLINK ""{Link}""}}}}{string.Concat(Enumerable.Repeat(part, count))}");
        TimeLimit.Check(clock, seconds: 5);
    }

    private static StaticArtifactAnalysisResult Analyze(string body) => Analyzer.Analyze("a.doc", Encoding.Latin1.GetBytes($@"{{\rtf1\ansi {body}}}"));

    private static byte[] Container(string className, byte[] data) => [1, 5, 0, 0, 2, 0, 0, 0, .. Name(className), .. Name(""), .. Name(""), .. BitConverter.GetBytes(data.Length), .. data, 1, 5, 0, 0];

    private static byte[] Name(string value) => value.Length == 0 ? [0, 0, 0, 0] : [.. BitConverter.GetBytes(value.Length + 1), .. Encoding.Latin1.GetBytes(value), 0];
}
