using System.IO.Compression;
using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>What a PDF does when someone opens it, however it is written down in the file.</summary>
public sealed class PdfAnalysisTests
{
    private const string Link = "https://portal-login.phish-test.sbs/verify?id=1";

    private readonly StaticArtifactAnalyzer _analyzer = new(new IocExtractor());

    [Theory]
    [InlineData($"/URI ({Link})")]
    [InlineData(@"/URI (https\072\057\057portal-login.phish-test.sbs\057verify?id=1)")]
    [InlineData("/URI (https://portal-login.phish\\\n-test.sbs/verify?id=1)")]
    [InlineData("/URI <68747470733a2f2f706f7274616c2d6c6f67696e2e70686973682d746573742e7362732f7665726966793f69643d31>")]
    [InlineData("/URI <FEFF00680074007400700073003a002f002f0070006f007200740061006c002d006c006f00670069006e002e00700068006900730068002d0074006500730074002e007300620073002f007600650072006900660079003f00690064003d0031>")]
    public void Link_IsFound_InPlainAndCompressedObjects(string action)
    {
        var annotation = $"<< /Type /Annot /Subtype /Link /A << /S /URI {action} >> >>";

        foreach (var file in new[]
                 {
                     Pdf($"4 0 obj\n{annotation}\nendobj\n"),
                     Pdf(Stream("/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode", Deflate($"4 0 {annotation}"))),
                     Pdf(Stream("/Type /Obj#53tm /N 1 /First 4 /Filter [/ASCIIHexDecode /Fl#61teDecode]", Encoding.ASCII.GetBytes(Convert.ToHexString(Deflate($"4 0 {annotation}")) + ">")))
                 })
        {
            var result = _analyzer.Analyze("invoice.pdf", file);

            Assert.Equal("PDF Document", result.DetectedFileType);
            Assert.Contains(result.CarvedIocs, i => i.Type == IocType.Url && i.Value == Link);
            Assert.DoesNotContain(result.Findings, f => f.Contains("may have been missed"));
        }
    }

    [Theory]
    [InlineData("<< /S /JavaScript /JS (app.alert\\(1\\)) >>")]
    [InlineData("<< /S /J#61v#61Script /J#53 (app.alert\\(1\\)) >>")]
    [InlineData("<< /S /L#61unch /F (cmd.exe) >>")]
    public void ActiveContent_IsFound_InPlainAndCompressedObjects(string action)
    {
        Assert.All(
            [Pdf($"4 0 obj\n{action}\nendobj\n"), Pdf(Stream("/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode", Deflate($"4 0 {action}")))],
            file => Assert.Contains(_analyzer.Analyze("a.pdf", file).MatchedRules, r => r.RuleId == "NL-YARA-013"));
    }

    [Fact]
    public void Script_InAStreamOfItsOwn_IsReadAsProgramCode()
    {
        var result = _analyzer.Analyze("a.pdf", Pdf(Stream(
            "/Filter /FlateDecode", Deflate($"var target = event.target.name; app.launchURL('{Link}', true);"))));

        Assert.Contains(result.CarvedIocs, i => i.Value == Link);
        Assert.DoesNotContain(result.CarvedIocs, i => i.Value.Contains("target.name", StringComparison.Ordinal));

        var history = _analyzer.Analyze("a.pdf", Pdf(Stream("/Type /Metadata /Filter /FlateDecode", Deflate("<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"> http://ns.adobe.com/xap/1.0/ xmp.did:5D3185B2262368118083C36307ADE51B </x:xmpmeta>"))));
        Assert.Empty(history.CarvedIocs);
    }

    /// <summary>Legal ways to write a stream that a simple search for it does not expect.</summary>
    [Theory]
    [InlineData("/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode >> % comment >> x\nstream\n")]
    [InlineData("/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode >>\nstream \t\r\n")]
    [InlineData("/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /obj 0 >>\nstream\n")]
    [InlineData("/Type /ObjStm /N 1 /First 4 /Filter 9 0 R >>\nstream\n")]
    [InlineData("/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Note (%PADDING%) >>\nstream\n")]
    public void ObjectStream_IsReadHoweverItIsDeclared(string declaration)
    {
        var data = Deflate($"4 0 << /S /URI /URI ({Link}) >>");
        byte[] file = Pdf([.. Encoding.ASCII.GetBytes($"7 0 obj\n<< {declaration.Replace("%PADDING%", new string('a', 9000))}"), .. data, .. "\nendstream\nendobj\n"u8]);

        Assert.Contains(_analyzer.Analyze("a.pdf", file).CarvedIocs, i => i.Value == Link);
        Assert.Contains(_analyzer.Analyze("a.pdf", [.. "\r\n junk "u8, .. file]).CarvedIocs, i => i.Value == Link);
    }

    [Fact]
    public void Tricks_WithCommentsAndPictures_HideNothing()
    {
        var hex = Convert.ToHexString(Encoding.ASCII.GetBytes(Link));
        var comments = _analyzer.Analyze("a.pdf", Pdf($"%(\n4 0 obj\n<< /S /J#61vaScript /URI <{hex}> >>\nendobj\n%)\n"));
        Assert.Contains(comments.CarvedIocs, i => i.Value == Link);
        Assert.Contains(comments.MatchedRules, r => r.RuleId == "NL-YARA-013");

        var picture = _analyzer.Analyze("a.pdf", Pdf(Stream("/Image 1 /Filter /FlateDecode", Deflate($"app.launchURL('{Link}')"))));
        Assert.Contains(picture.CarvedIocs, i => i.Value == Link);
    }

    [Fact]
    public void WhatCannotBeRead_IsSaid()
    {
        string GapOf(byte[] file)
        {
            var result = _analyzer.Analyze("a.pdf", file);
            Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
            return Assert.Single(result.Findings, f => f.Contains("may have been missed"));
        }

        Assert.StartsWith("The PDF is encrypted", GapOf(Pdf("trailer\n<< /Root 1 0 R /Encrypt 9 0 R >>\n")));
        Assert.StartsWith("Parts of the PDF", GapOf(Pdf(Stream("/Type /ObjStm /Filter /LZWDecode", [1, 2, 3, 4]))));
        Assert.StartsWith("Parts of the PDF", GapOf(Pdf(Stream("/Type /ObjStm /Filter /FlateDecode", [1, 2, 3, 4]))));
        Assert.StartsWith("The PDF consists of pictures", GapOf(Pdf([.. "%/Font\n"u8, .. Stream("/Type /XObject /Subtype /Image /Filter /DCTDecode", [1, 2, 3, 4])])));
        Assert.StartsWith("Parts of the PDF", GapOf(Pdf("7 0 obj\nstrea#6d data\nendstream\nendobj\n")));
    }

    [Fact]
    public void HostileFiles_TakeLittleTimeAndHideNothing()
    {
        var link = $"4 0 obj\n<< /URI ({Link}) >>\nendobj\n";
        var emptyBlocks = new byte[] { 0x78, 0x9C }.Concat(Enumerable.Repeat(new byte[] { 0, 0, 0, 0xFF, 0xFF }, 200_000).SelectMany(b => b)).ToArray();
        var streams = Enumerable.Repeat(Stream("/Type /ObjStm /Filter /FlateDecode", Deflate(new string('a', 4_000_000))), 200).SelectMany(s => s);
        byte[][] files =
        [
            Pdf(link + new string('(', 3_000_000)),
            Pdf(link + string.Concat(Enumerable.Repeat("<a", 1_500_000))),
            Pdf(link + string.Concat(Enumerable.Repeat("<<>>stream\n", 300_000))),
            Pdf(link + string.Concat(Enumerable.Repeat("stream\n", 500_000))),
            Pdf(link + string.Concat(Enumerable.Repeat("obj ", 700_000)) + "stream\n"),
            Pdf([.. Encoding.ASCII.GetBytes(link), .. Enumerable.Repeat(Stream("/Filter [/FlateDecode /ASCIIHexDecode /ASCII85Decode]", Deflate(new string('~', 4_000_000))), 500).SelectMany(s => s)]),
            Pdf([.. Encoding.ASCII.GetBytes(link), .. streams]),
            Pdf([.. Encoding.ASCII.GetBytes(link), .. Enumerable.Repeat(Encoding.ASCII.GetBytes("<</Type/ObjStm/Filter/Fl>>stream\n"), 3000).SelectMany(s => s), .. emptyBlocks])
        ];

        foreach (var file in files)
        {
            var started = Environment.TickCount64;
            var result = _analyzer.Analyze("a.pdf", file);
            Assert.InRange(Environment.TickCount64 - started, 0, 10_000);
            Assert.Contains(result.CarvedIocs, i => i.Value == Link);
        }
    }

    private static byte[] Pdf(string body) => Pdf(Encoding.Latin1.GetBytes(body));

    private static byte[] Pdf(byte[] body) => [.. "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"u8, .. body, .. "\n%%EOF\n"u8];

    private static byte[] Stream(string dictionary, byte[] data) =>
        [.. Encoding.ASCII.GetBytes($"7 0 obj\n<< {dictionary} /Length {data.Length} >>\nstream\n"), .. data, .. "\nendstream\nendobj\n"u8];

    private static byte[] Deflate(string text)
    {
        using var output = new MemoryStream();
        using (var zlib = new ZLibStream(output, CompressionLevel.Optimal))
        {
            zlib.Write(Encoding.Latin1.GetBytes(text));
        }

        return output.ToArray();
    }
}
