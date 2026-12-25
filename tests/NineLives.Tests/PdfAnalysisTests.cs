using System.IO.Compression;
using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>What a PDF does when someone opens it, however it is written down in the file.</summary>
public sealed class PdfAnalysisTests
{
    /// <summary>Readers warn before they start something, but the warning can say anything. Old catalogues open documents this way.</summary>
    [Theory]
    [InlineData("/S /Launch /Win << /F (cmd.exe) /P (/c calc) >>", true)]
    [InlineData("/S /Launch /F (garden.exe)", true)]
    [InlineData("/S /L#61unch /F << /Type /Filespec /F (tools\\\\garden.js) >>", true)]
    [InlineData("/S /Launch /F (garden.pdf)", false)]
    [InlineData("/S /GoToR /F (garden.exe.pdf)", false)]
    public void PdfThatStartsAProgram_IsSuspicious(string action, bool startsProgram)
    {
        var pdf = $"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction << {action} >> >>\nendobj\n2 0 obj\n(setup.exe)\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n";
        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.pdf", System.Text.Encoding.ASCII.GetBytes(pdf));

        Assert.Equal(startsProgram, result.MatchedRules.Any(r => r.RuleId == "NL-YARA-028"));
        Assert.Equal(startsProgram, result.Verdict == ThreatVerdict.Suspicious);
    }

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

    /// <summary>
    /// The samples come from qpdf: one document with a link and a script, encrypted in each way there is with an owner
    /// password only ("--encrypt '' owner 128 --use-aes=y --"). Such a file opens without asking for anything.
    /// </summary>
    [Theory]
    [InlineData("rc4-40")]
    [InlineData("rc4-128")]
    [InlineData("rc4-v4")]
    [InlineData("aes-128")]
    [InlineData("aes-meta")]
    [InlineData("aes-r5")]
    [InlineData("aes-256")]
    [InlineData("objstm-128")]
    [InlineData("objstm-256")]
    public void EncryptedFile_ThatOpensWithoutAPassword_IsReadLikeAnyOther(string sample)
    {
        var result = _analyzer.Analyze("a.pdf", Sample(sample));

        Assert.Equal(ThreatVerdict.Suspicious, result.Verdict);
        Assert.Contains(result.CarvedIocs, i => i.Value == Link);
        Assert.Contains(result.CarvedIocs, i => i.Value == "https://script.phish-test.sbs/a");
        Assert.DoesNotContain(result.Findings, AnalysisGap.IsIn);
    }

    /// <summary>Readers can disagree about settings that are there twice, so nothing is certain then.</summary>
    [Fact]
    public void EncryptedFile_WithAPasswordOrUnclearSettings_IsNotCalledRead()
    {
        var sample = Encoding.Latin1.GetString(Sample("aes-128"));
        string[] files =
        [
            Encoding.Latin1.GetString(Sample("locked")),
            $"{sample}trailer << /Root 1 0 R /Encrypt 9 0 R >>\n",
            $"{sample}trailer << /Root 1 0 R /#45ncrypt 9 0 R >>\n",
            $"{sample}8 0 obj\n<< /Filter /Standard >>\nendobj\n",
            $"{sample}8  0  obj\n<< /Filter /Standard >>\nendobj\n",
            sample.Replace("/StmF /StdCF", "/StmF /Identity /Stm#46 /StdCF", StringComparison.Ordinal),
            sample.Replace("/CFM /AESV2", "/CFM /Other", StringComparison.Ordinal),
            sample.Replace("/StrF /StdCF", "/StrF /StdCF /EFF /Other", StringComparison.Ordinal),
            sample.Replace("/P -4", "/P -8", StringComparison.Ordinal),
            sample.Replace("/R 4", "/R 2", StringComparison.Ordinal),
            sample.Replace("/O <", "/O #285) /X <", StringComparison.Ordinal),
            sample.Replace("/O <", "/O (abc /X <", StringComparison.Ordinal),
            sample.Replace("/Encrypt 8 0 R", "/Encrypt%x\n8 0 R", StringComparison.Ordinal),
            sample.Replace("/ID [<", "/ID [<00", StringComparison.Ordinal)
        ];

        Assert.All(files, file => Assert.Contains(_analyzer.Analyze("a.pdf", Encoding.Latin1.GetBytes(file)).Findings, f => f.StartsWith("The PDF is encrypted", StringComparison.Ordinal)));

        // Without the number of an object, its strings cannot be decrypted
        Assert.Contains(_analyzer.Analyze("a.pdf", Encoding.Latin1.GetBytes(sample.Replace("6 0 obj", "6 0%\nobj", StringComparison.Ordinal))).Findings, AnalysisGap.IsIn);

        // Settings in a comment are none
        Assert.DoesNotContain(_analyzer.Analyze("a.pdf", Encoding.Latin1.GetBytes(sample.Replace("/StmF /StdCF", "%/StmF /Identity\n/StmF /StdCF", StringComparison.Ordinal))).Findings, AnalysisGap.IsIn);
    }

    [Fact]
    public void ObjectsBehindAStreamWithoutAnEnd_AreStillRead()
    {
        var result = _analyzer.Analyze("a.pdf", Pdf($"4 0 obj\n<< /Length 3 >>\nstream\nabc\nendobj\n5 0 obj\n<< /S /URI /URI ({Link.Replace("/", @"\057", StringComparison.Ordinal)}) >>\nendobj\n"));

        Assert.Contains(result.CarvedIocs, i => i.Value == Link);
        Assert.Contains(result.Findings, AnalysisGap.IsIn);
    }

    /// <summary>What a filter needs can be in another object, or behind a comment.</summary>
    [Theory]
    [InlineData("/DecodeParms 11 0 R", true)]
    [InlineData("/DecodeParms [11 0 R]", true)]
    [InlineData("/DecodeParms%x\n<< /Predictor%x\n12 /Columns 4 >>", true)]
    [InlineData("/Note (100% sure) /Predictor 1", false)]
    public void FilterWithUnclearParameters_IsNotCalledRead(string parameters, bool isUnclear) =>
        Assert.Equal(isUnclear, _analyzer.Analyze("a.pdf", Pdf(Stream($"/Type /ObjStm /Filter /FlateDecode {parameters}", Deflate("4 0 << /S /URI >>")))).Findings.Any(AnalysisGap.IsIn));

    [Fact]
    public void StreamLeftOutOfTheEncryption_IsReadAsItIs()
    {
        var script = Encoding.ASCII.GetBytes($"app.launchURL('{Link}', true);");
        var left = _analyzer.Analyze("a.pdf", Pdf(Stream("/Filter [/Crypt] /DecodeParms [<< /Name /Identity >>]", script)));
        Assert.Contains(left.CarvedIocs, i => i.Value == Link);
        Assert.DoesNotContain(left.Findings, AnalysisGap.IsIn);

        // Another filter, or something that is no text although it claims not to be encrypted
        Assert.Contains(_analyzer.Analyze("a.pdf", Pdf(Stream("/Filter /Crypt /DecodeParms << /Name /StdCF >>", script))).Findings, AnalysisGap.IsIn);
        Assert.Contains(_analyzer.Analyze("a.pdf", Pdf(Stream("/Filter /Crypt", [.. Enumerable.Range(0, 200).Select(i => (byte)(i * 7))]))).Findings, AnalysisGap.IsIn);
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
            Pdf($"{link}{string.Concat(Enumerable.Repeat("/#41", 16_000))}{string.Concat(Enumerable.Repeat("stream\n", 5000))}"),
            [.. Sample("rc4-128"), .. Encoding.ASCII.GetBytes($"9 0 obj\n[{string.Concat(Enumerable.Repeat("(A)", 3_000_000))}]\nendobj\n")],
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

    private static byte[] Sample(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Samples", $"encrypted-{name}.pdf"));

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
