using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Whatever is left out is reported, because an analyst closes a case that is called benign. Each limit and each kind of
/// damage has a test of its own here.
/// </summary>
public sealed class AnalysisGapTests
{
    private static readonly Node Document = new("WordDocument", new byte[5000]);

    private static readonly StaticArtifactAnalyzer Analyzer = new(new IocExtractor());

    /// <summary>The length of a stream in the directory, and how many bytes there are.</summary>
    [Theory]
    [InlineData("Long", 5000)]
    [InlineData("Short", 300)]
    public void StreamThatIsShorterThanItSays_IsReported(string name, int length)
    {
        var file = CompoundFileWriter.Write([Document, new(name, new byte[length])]);
        Assert.False(CompoundFile.Open(file)!.IsIncomplete);

        BitConverter.GetBytes(length * 2).CopyTo(file, EntryOf(file, name) + 120);

        Assert.True(CompoundFile.Open(file)!.IsIncomplete);
        AssertGap("a.doc", file, "damaged");
    }

    [Fact]
    public void EntryOfAnUnknownKind_IsReported()
    {
        var file = CompoundFileWriter.Write([Document, new("Other", Children: [new("Inner", new byte[10])])]);
        file[EntryOf(file, "Other") + 66] = 5;

        AssertGap("a.doc", file, "damaged");
    }

    [Fact]
    public void StoragesInStorages_AreReadUpToALimit()
    {
        static Node Nested(int depth) => new("a", Children: depth == 0 ? [new("x", [1])] : [Nested(depth - 1)]);

        Assert.False(CompoundFile.Open(CompoundFileWriter.Write([Document, Nested(10)]))!.IsIncomplete);
        Assert.True(CompoundFile.Open(CompoundFileWriter.Write([Document, Nested(20)]))!.IsIncomplete);
    }

    [Fact]
    public void DamageInAnOutlookMessage_IsReported()
    {
        Node[] message = [new("__properties_version1.0", new byte[32]), Text("001A", "IPM.Note"), Text("1000", new string('a', 3000))];
        var file = CompoundFileWriter.Write(message);
        Assert.Equal(ThreatVerdict.Benign, Analyzer.Analyze("a.msg", file).Verdict);

        BitConverter.GetBytes(200_000).CopyTo(file, EntryOf(file, "__substg1.0_1000001F") + 120);

        AssertGap("a.msg", file, "a damaged part of the file");
    }

    /// <summary>In compressed text, two bytes repeat the last 17 letters, so a small message can have a large one.</summary>
    [Fact]
    public void LongTextOfAMessage_IsReportedWhenItIsCutOff()
    {
        const int dictionaryLength = 4096;
        const int repeated = 17;
        var end = 207;
        var data = new List<byte>();
        foreach (var part in Encoding.ASCII.GetBytes("{\\rtf1 " + new string('a', repeated)).Chunk(8))
        {
            data.AddRange([0, .. part]);
            end += part.Length;
        }

        for (var length = 0; length < RtfText.MaxOutput; length += 8 * repeated)
        {
            data.Add(0xFF);
            for (var i = 0; i < 8; i++)
            {
                var reference = ((end + dictionaryLength - repeated) % dictionaryLength << 4) | (repeated - 2);
                data.AddRange([(byte)(reference >> 8), (byte)reference]);
                end = (end + repeated) % dictionaryLength;
            }
        }

        byte[] body = [.. BitConverter.GetBytes(data.Count + 12), .. BitConverter.GetBytes(RtfText.MaxOutput), .. "LZFu"u8, 0, 0, 0, 0, .. data];
        byte[] Message(byte[] text) => CompoundFileWriter.Write([new("__properties_version1.0", new byte[32]), Text("001A", "IPM.Note"), new("__substg1.0_10090102", text)]);

        AssertGap("a.msg", Message(body), "text of the message is too long");
        Assert.Equal(ThreatVerdict.Benign, Analyzer.Analyze("a.msg", Message(body[..2000])).Verdict);
    }

    [Fact]
    public void LongTextOfADocument_IsReportedWhenItIsNotSearched()
    {
        var budget = new AnalysisBudget();
        var storage = new CompoundFile.Storage(new Dictionary<string, byte[]> { ["WordDocument"] = new byte[13 * 1024 * 1024] }, new Dictionary<string, CompoundFile.Storage>(), Guid.Empty);

        Assert.Contains("too long", LegacyOffice.Read(storage, budget).Gap);
        Assert.Null(LegacyOffice.Read(storage with { Streams = new Dictionary<string, byte[]> { ["WordDocument"] = new byte[5000] } }, new AnalysisBudget()).Gap);
    }

    [Theory]
    [InlineData("DEEP", "too long")]
    [InlineData("\\bin99 abc", "unusual way")]
    [InlineData("OBJECTS", "too long")]
    public void RichText_ReportsWhatIsNotRead(string body, string reason)
    {
        body = body.Replace("DEEP", new string('{', 10_100), StringComparison.Ordinal)
            .Replace("OBJECTS", string.Concat(Enumerable.Repeat($"{{\\object{{\\*\\objdata {Convert.ToHexString(CompoundFileWriter.Write([Document]).AsSpan(0, 600))}}}}}", 201)), StringComparison.Ordinal);

        AssertGap("a.rtf", Encoding.ASCII.GetBytes($"{{\\rtf1 {body}}}"), reason);
    }

    [Fact]
    public void OfficeXml_ReportsWhatIsNotRead()
    {
        static byte[] Package(string content) => Encoding.ASCII.GetBytes($"<p:package xmlns:p='http://schemas.microsoft.com/office/2006/xmlPackage'>{content}</p:package>");

        AssertGap("a.xml", Package(string.Concat(Enumerable.Repeat("<p:binaryData>AAAA</p:binaryData>", 600))), "beyond the limit");
        AssertGap("a.xml", Package($"{string.Concat(Enumerable.Repeat("<a>", 1100))}{string.Concat(Enumerable.Repeat("</a>", 1100))}"), "damaged or beyond");
        Assert.Equal(ThreatVerdict.Benign, Analyzer.Analyze("a.xml", Package("<a><b/></a>")).Verdict);
    }

    /// <summary>A few lines can stand for gigabytes when abbreviations contain each other.</summary>
    [Fact]
    public void AbbreviationsInAbbreviations_AreNotAllReplaced()
    {
        var entities = string.Concat(Enumerable.Range(1, 9).Select(i => $"<!ENTITY a{i} '{string.Concat(Enumerable.Repeat($"&a{i - 1};", 10))}'>"));
        var before = GC.GetAllocatedBytesForCurrentThread();

        Assert.InRange(PageXml.Expand(Encoding.ASCII.GetBytes($"<!DOCTYPE svg [<!ENTITY a0 'aaaaaaaaaa'>{entities}]><svg>&a9;</svg>")).Length, 0, 2_000_000);

        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 100_000_000);
    }

    /// <summary>LibreOffice describes the document in a part that is neither a page nor a file of its own.</summary>
    [Fact]
    public void DescriptionOfADocument_IsNotAFileInIt()
    {
        static byte[] Zip(params (string Name, string Content)[] parts)
        {
            using var output = new MemoryStream();
            using (var zip = new System.IO.Compression.ZipArchive(output, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var (name, content) in parts)
                {
                    using var writer = new StreamWriter(zip.CreateEntry(name).Open());
                    writer.Write(content);
                }
            }

            return output.ToArray();
        }

        const string description = "<rdf:RDF xmlns:rdf='http://www.w3.org/1999/02/22-rdf-syntax-ns#'/>";
        Assert.Null(Analyzer.Analyze("a.odt", Zip(("mimetype", "application/vnd.oasis.opendocument.text"), ("content.xml", "<a/>"), ("manifest.rdf", description))).Attachments);
        Assert.NotNull(Analyzer.Analyze("a.odt", Zip(("content.xml", "<a/>"), ("manifest.rdf", "<html><p>x<br></html>"))).Attachments);
    }

    /// <summary>What one file needs in memory is free again when its analysis has failed, so the others need not fail with it.</summary>
    [Fact]
    public void LackOfMemory_CostsTheResultOfOneFile()
    {
        var errors = new List<Exception>();
        var analyzer = new StaticArtifactAnalyzer(new ExtractorWithoutMemory(), errors.Add);

        var result = analyzer.Analyze("a.txt", "Our garden opens in March."u8);

        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
        Assert.Equal(64, result.Sha256.Length);
        Assert.Contains(result.Findings, f => f.Contains("OutOfMemoryException") && AnalysisGap.IsIn(f));
        Assert.IsType<OutOfMemoryException>(Assert.Single(errors));
    }

    private sealed class ExtractorWithoutMemory : NineLives.Core.Interfaces.IIocExtractor
    {
        public string Refang(string indicator) => throw new OutOfMemoryException();
        public string Defang(string indicator) => throw new OutOfMemoryException();
        public IReadOnlyList<ExtractedIoc> Extract(string? rawText, bool isProgramCode = false) => throw new OutOfMemoryException();
    }

    private static void AssertGap(string name, byte[] file, string? reason)
    {
        var result = Analyzer.Analyze(name, file);

        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
        Assert.Contains(result.Findings, f => AnalysisGap.IsIn(f) && (reason is null || f.Contains(reason)));
    }

    private static Node Text(string property, string value) => new($"__substg1.0_{property}001F", Encoding.Unicode.GetBytes(value));

    private static int EntryOf(byte[] file, string name) => file.AsSpan().IndexOf((ReadOnlySpan<byte>)[.. Encoding.Unicode.GetBytes(name), .. new byte[64 - (name.Length * 2)], (byte)((name.Length * 2) + 2), 0]);
}
