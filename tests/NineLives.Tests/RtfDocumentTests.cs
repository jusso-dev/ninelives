using System.Diagnostics;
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
    [InlineData(@"{\object\objemb{\*\objclass Equation.3}}", "NL-YARA-015")]
    public void ActiveContent_IsFound(string body, string rule) => Assert.Contains(Analyze(body).MatchedRules, r => r.RuleId == rule);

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

        var file = Assert.Single(result.Attachments!);
        Assert.Equal(("Invoice.exe", "Windows PE Executable (MZ/PE)", 2000L), (file.FileName, file.DetectedFileType, file.SizeBytes));
        Assert.Equal(Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(program)), file.Sha256);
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
            Assert.Equal("OLE2 Compound Document / MSI", Assert.Single(result.Attachments!).DetectedFileType);
            Assert.Contains(result.CarvedIocs, i => i.Value == Link);
        });
    }

    [Fact]
    public void ObjectThatCannotBeRead_IsNotCalledBenign()
    {
        Assert.Equal(ThreatVerdict.Unknown, Analyze(@"{\object{\*\objdata 0105000002}}").Verdict);
        Assert.Equal(ThreatVerdict.Unknown, Analyze(@"{\object{\*\objdata }}").Verdict);
        Assert.Contains(Analyze($@"{{\object{{\*\objdata {Convert.ToHexString([1, 5, 0, 0, 1, 0, 0, 0, .. Name("htmlfile"), .. Name(Link), .. Name("")])}}}}}").MatchedRules, r => r.RuleId == "NL-YARA-016");
    }

    /// <summary>What the analysis keeps of a file must not depend on how the text in it is written.</summary>
    [Fact]
    public void ManyFields_AreCutOffLikeAnyOtherText()
    {
        var many = OfficeContentsOf(string.Concat(Enumerable.Repeat($"{{\\fldinst {Link}}}", 200_000)));

        Assert.InRange(many.Text!.Length, 4_000_000, 4_200_000);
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
        var clock = Stopwatch.StartNew();
        Analyze($@"{{\field{{\*\fldinst HYPERLINK ""{Link}""}}}}{string.Concat(Enumerable.Repeat(part, count))}");
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), $"took {clock.Elapsed}");
    }

    private static StaticArtifactAnalysisResult Analyze(string body) => Analyzer.Analyze("a.doc", Encoding.Latin1.GetBytes($@"{{\rtf1\ansi {body}}}"));

    private static byte[] Container(string className, byte[] data) => [1, 5, 0, 0, 2, 0, 0, 0, .. Name(className), .. Name(""), .. Name(""), .. BitConverter.GetBytes(data.Length), .. data, 1, 5, 0, 0];

    private static byte[] Name(string value) => value.Length == 0 ? [0, 0, 0, 0] : [.. BitConverter.GetBytes(value.Length + 1), .. Encoding.Latin1.GetBytes(value), 0];
}
