using System.Buffers.Binary;
using System.IO.Compression;
using System.Net;
using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>Files that look like a text or a picture and have compressed content, in which nobody finds a link who searches the file.</summary>
public sealed class DiagramTextTests
{
    private const string Link = "https://sign-in.example/a?b=1&c=2";
    private const string Model = "<mxGraphModel><root><UserObject label=\"Open\" link=\"https://sign-in.example/a?b=1&amp;c=2\" id=\"1\"/></root></mxGraphModel>";

    private static string Page(string model) => Convert.ToBase64String(Deflate(model));

    private static byte[] Deflate(string model)
    {
        using var output = new MemoryStream();
        using (var deflate = new DeflateStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(Encoding.UTF8.GetBytes(Uri.EscapeDataString(model)));
        }

        return output.ToArray();
    }

    private static string Diagram(string page) => $"<mxfile host=\"app\"><diagram id=\"1\" name=\"Page-1\">{page}</diagram></mxfile>";

    private static byte[] Chunk(string type, params byte[][] content)
    {
        byte[] all = [.. content.SelectMany(c => c)];
        var length = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(length, all.Length);

        // Behind it are four bytes that can be anything, also letters
        return [.. length, .. Encoding.ASCII.GetBytes(type), .. all, .. "ab67"u8];
    }

    private static byte[] Png(params byte[][] notes) => [0x89, .. "PNG\r\n\u001a\n"u8, .. Chunk("IHDR", [0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]), .. notes.SelectMany(n => n), .. Chunk("IDAT", Pack([0, 255])), .. Chunk("IEND")];

    private static byte[] Pack(byte[] content)
    {
        using var output = new MemoryStream();
        using (var zlib = new ZLibStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            zlib.Write(content);
        }

        return output.ToArray();
    }

    private static StaticArtifactAnalysisResult Analyze(string name, byte[] content) => new StaticArtifactAnalyzer(new IocExtractor()).Analyze(name, content);

    private static string[] Links(StaticArtifactAnalysisResult result) => [.. result.CarvedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value)];

    public static TheoryData<string, byte[]> Diagrams => new()
    {
        { "a.drawio", Encoding.UTF8.GetBytes(Diagram(Page(Model))) },
        { "a.xml", Encoding.UTF8.GetBytes(Diagram(Page(Model))) },
        { "a.drawio", Encoding.UTF8.GetBytes(Diagram(Model)) },
        { "a.svg", Encoding.UTF8.GetBytes($"<svg xmlns=\"http://www.w3.org/2000/svg\" content=\"{WebUtility.HtmlEncode(Diagram(Page(Model)))}\"><rect/></svg>") },
        { "a.png", Png(Chunk("tEXt", "mxfile\0"u8.ToArray(), Encoding.ASCII.GetBytes(Uri.EscapeDataString(Diagram(Page(Model)))))) },
        { "a.png", Png(Chunk("zTXt", "mxGraphModel\0\0"u8.ToArray(), Pack(Encoding.UTF8.GetBytes(Model)))) },
        { "a.png", Png(Chunk("zTXt", "mxGraphModel\0\0"u8.ToArray(), Deflate(Model))) },
        { "a.png", Png(Chunk("tEXt", "mxfile\0"u8.ToArray(), Encoding.ASCII.GetBytes(Uri.EscapeDataString(Diagram(Model))))) },
        { "a.png", Png(Chunk("tEXt", "Comment\0%3Cmxfile%3E"u8.ToArray()), Chunk("tEXt", "mxfile\0"u8.ToArray(), Encoding.ASCII.GetBytes(Uri.EscapeDataString(Diagram(Page(Model)).Replace("Page-1", "Tom's page", StringComparison.Ordinal)).Replace("%27", "'", StringComparison.Ordinal)))) },
        { "a.svg", Encoding.UTF8.GetBytes($"<svg xmlns=\"http://www.w3.org/2000/svg\" content=\"{WebUtility.HtmlEncode(Diagram(Page(Model))).Replace("&lt;", "&#60;", StringComparison.Ordinal).Replace("&gt;", "&#62;", StringComparison.Ordinal)}\"><rect/></svg>") },
        { "a.drawio", Encoding.UTF8.GetBytes(Diagram(Page(Model)).Replace("Page-1", "Step 1 &gt; Step 2 > 3", StringComparison.Ordinal)) },
        { "a.drawio", Encoding.UTF8.GetBytes(Diagram(Page(Model)).Replace("Page-1", new string('a', 3_000), StringComparison.Ordinal)) },
        { "a.drawio", Encoding.UTF8.GetBytes(Diagram($"<!-- a --><![CDATA[{Page(Model)}]]>")) },
        { "a.drawio", Encoding.UTF8.GetBytes(Diagram($"&#{(int)Page(Model)[0]};{Page(Model)[1..]}")) },
        { "a.drawio", Encoding.UTF8.GetBytes($"<mxfile><diagram/><diagram id=\"1\">{Page(Model)}</diagram></mxfile>") },
        { "a.drawio", Encoding.UTF8.GetBytes($"<mxfile><!-- <diagram> --><diagram><!-- </diagram> --><?a b?>{Page(Model)}</diagram></mxfile>") },
        { "a.drawio", Encoding.UTF8.GetBytes(Diagram($"\n   {Page(Model)[..20]}\n   {Page(Model)[20..31]} {Page(Model)[31..]}\n")) },
        { "a.svg", Encoding.UTF8.GetBytes($"<svg xmlns=\"http://www.w3.org/2000/svg\" content=\"{WebUtility.HtmlEncode(Diagram(Page(Model)))}\"><!-- <mxfile> --><rect/></svg>") },
        { "a.svg", Encoding.UTF8.GetBytes($"<svg xmlns=\"http://www.w3.org/2000/svg\" content=\"{WebUtility.HtmlEncode(Diagram(Page(Model))).Replace("mxfile", "&#109;xfile", StringComparison.Ordinal)}\"><rect/></svg>") },
        { "a.svg", Encoding.UTF8.GetBytes($"<svg xmlns=\"http://www.w3.org/2000/svg\" content=\"{Uri.EscapeDataString(Diagram(Page(Model))).Replace("mxfile", "%6Dxfile", StringComparison.Ordinal)}\"><rect/></svg>") },
        { "a.drawio", Encoding.UTF8.GetBytes(Diagram(Page(Model.Replace("https:", "&#104;ttps&#x3a;", StringComparison.Ordinal)))) },
        { "a.drawio", Encoding.UTF8.GetBytes(Diagram(Page($"\uFEFF\n {Model}"))) },
        { "a.drawio", Encoding.UTF8.GetBytes(Diagram(Page($"<?a?><!-- > --><!DOCTYPE mxGraphModel>{Model}"))) },
        { "a.drawio", Encoding.UTF8.GetBytes(Diagram(Page($"{new string(' ', 5_000)}{Model}"))) },
        { "a.drawio", Encoding.UTF8.GetBytes($"<mxfile><note><![CDATA[<!--]]></note><diagram>{Page(Model)}</diagram><!-- --></mxfile>") },
        { "a.xml", Encoding.UTF8.GetBytes($"<mxlibrary>[{{\"xml\":\"{Page(Model)}\",\"w\":9}}]</mxlibrary>") }
    };

    [Theory]
    [MemberData(nameof(Diagrams))]
    public void LinkInADiagram_IsFound(string name, byte[] file) => Assert.Equal([Link], Links(Analyze(name, file)));

    /// <summary>Neither an indented page nor a text about such files is a damaged one.</summary>
    [Theory]
    [InlineData("<mxfile><diagram>\n                    <mxGraphModel/>\n                    </diagram></mxfile>")]
    [InlineData("The mxfile element <mxfile> holds pages: <diagram>compressed data goes here</diagram>")]
    [InlineData("<mxfile><diagram/><diagram id='a'></diagram></mxfile>")]
    [InlineData("Inside <mxfile> is <diagram>[compressed-content]</diagram>, or '<diagram>'+encodeURIComponent(data)+'</diagram>'")]
    [InlineData("A <mxfile has one <diagram for each page, and that's all. AnIdentifierOfSixteen")]
    public void OrdinaryText_IsNotDamaged(string text) => Assert.Equal(ThreatVerdict.Benign, Analyze("a.drawio", Encoding.UTF8.GetBytes(text)).Verdict);

    /// <summary>Words and numbers unpack to something now and then, and that is no diagram.</summary>
    [Fact]
    public void PageWithTheWordDiagramAndManyWords_IsOrdinary()
    {
        var random = new Random(1);
        string Word(int length) => string.Concat(Enumerable.Range(0, length).Select(_ => (char)('a' + random.Next(26))));
        var cells = string.Concat(Enumerable.Range(0, 20_000).Select(_ => $"<td>{string.Join(' ', Enumerable.Range(0, 9).Select(_ => Word(8)))}</td>"));

        Assert.Null(DiagramText.Read($"<h1>Diagram</h1><table>{cells}</table>"));
    }

    [Fact]
    public void NoteInAPicture_EndsWhereItEnds()
    {
        var link = Encoding.UTF8.GetBytes(Link);
        byte[][] notes =
        [
            Chunk("tEXt", "Comment\0"u8.ToArray(), link),
            Chunk("zTXt", "Comment\0\0"u8.ToArray(), Pack(link)),
            Chunk("iTXt", "Comment\0\0\0de\0Notiz\0"u8.ToArray(), link),
            Chunk("iTXt", [.. "Comment\0"u8, 1, 0, .. "\0\0"u8], Pack(link))
        ];

        Assert.All(notes, note => Assert.Equal([Link], Links(Analyze("a.png", Png(note)))));
    }

    /// <summary>A few thousand bytes can stand for gigabytes.</summary>
    [Fact]
    public void WhatIsDamagedOrTooLong_LeavesAGap()
    {
        var elapsed = TimeLimit.Start();
        var bomb = Page($"<mxGraphModel>{new string('a', 30_000_000)}</mxGraphModel>");
        StaticArtifactAnalysisResult[] results =
        [
            Analyze("a.drawio", Encoding.UTF8.GetBytes(Diagram(Page(Model)[..60]))),
            Analyze("a.drawio", Encoding.UTF8.GetBytes(Diagram(bomb))),
            Analyze("a.png", Png(Chunk("tEXt", "Comment\0"u8.ToArray(), new byte[5_000_000]))),
            Analyze("a.png", Png(Chunk("zTXt", "Comment\0\0"u8.ToArray(), Pack(new byte[30_000_000]))))
        ];

        // Tags that never end, in the largest file that is accepted
        foreach (var piece in new[] { "&lt;diagram ", "<diagram ", "<diagram \"", "<diagram>", "<!-", "<!--", "<diagram><!--", "<diagram><!-- --", "<?", "<!-- -->", "QUJDREVGR0hJSktMTU5P<", "%3Cmxfile", "\"xml\":" })
        {
            DiagramText.Read($"<mxfile><mxlibrary><diagram>{string.Concat(Enumerable.Repeat(piece, 4_000_000 / piece.Length))}");
        }

        Analyze("a.png", Png(Chunk("tEXt", "a\0"u8.ToArray(), Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("https://a.example/ ", 1_000_000))))));

        Assert.All(results, r => Assert.Contains(r.Findings, f => f.Contains("could not be read completely", StringComparison.Ordinal)));
        TimeLimit.Check(elapsed, seconds: 25);
    }

    /// <summary>Notebooks and web services have pages as texts in JSON, with a sign in front of each quotation mark.</summary>
    [Theory]
    [InlineData("""{"text/html":"<a href=\"https://sign-in.example/a?b=1&c=2\">Open</a>"}""")]
    [InlineData("""{"a":"{\"b\":\"<a href=\\\"https://sign-in.example/a?b=1&c=2\\\">\"}"}""")]
    [InlineData("""x = 'see \'https://sign-in.example/a?b=1&c=2.\' now'""")]
    public void LinkInFrontOfAnEscapedQuotationMark_HasNoSlashBehindIt(string text) =>
        Assert.Equal(Link, Assert.Single(new IocExtractor().Extract(text), i => i.Type == IocType.Url).Value);

    /// <summary>What is in a document next to its text belongs to it as well.</summary>
    [Fact]
    public void LinkInATextFileInADocument_IsFound()
    {
        using var file = new MemoryStream();
        using (var zip = new ZipArchive(file, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in new (string, string)[] { ("[Content_Types].xml", "<Types/>"), ("word/document.xml", "<w/>"), ("word/note.txt", $"See {Link} today"), ("word/other.txt", "Hello Tom") })
            {
                using var part = zip.CreateEntry(name).Open();
                part.Write(Encoding.UTF8.GetBytes(content));
            }
        }

        var note = Assert.Single(Analyze("a.docx", file.ToArray()).Attachments!);
        Assert.Equal(("note.txt", Link), (note.FileName, Assert.Single(note.CarvedIocs, i => i.Type == IocType.Url).Value));
    }

    [Theory]
    [InlineData("")]
    [InlineData("\uFEFF")]
    [InlineData("{\"\u00FC\":1},")]
    public void ReportOfPowerBi_IsRead(string front)
    {
        var layout = Encoding.Unicode.GetBytes($$"""{{front}}{"config":"{{Link}}"}""");
        using var file = new MemoryStream();
        using (var zip = new ZipArchive(file, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in new (string, byte[])[] { ("[Content_Types].xml", [.. "<Types/>"u8]), ("Report/Layout", layout), ("DataModel", [1, 2, 3, 0, 200, 201, 202, 203]) })
            {
                using var part = zip.CreateEntry(name).Open();
                part.Write(content);
            }
        }

        Assert.Contains(Analyze("a.pbix", file.ToArray()).WithAttachments().SelectMany(r => r.CarvedIocs), i => i.Value == Link);
    }
}
