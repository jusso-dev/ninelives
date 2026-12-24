using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

public sealed class OutlookMessageTests
{
    private const string Dropper = "s.Run('powershell -enc AAAA')";

    private static readonly StaticArtifactAnalyzer Analyzer = new(new IocExtractor());

    // The body of an HTML email as Outlook writes it: tags in \htmltag groups, and RTF-only parts between \htmlrtf commands
    private const string RichBody =
        """{\rtf1\ansi\ansicpg1252\fromhtml1 {\fonttbl{\f0 Arial;}}{\*\htmltag84 <a href="https://paypal-login.invalid/verify?a=1&amp;b=2">}\htmlrtf {\field{\*\fldinst{HYPERLINK "https://ignored.invalid/"}}\htmlrtf0 https://www.paypal.com/{\*\htmltag92 </a>}\htmlrtf }\htmlrtf0 \par Gr\'fc\u223 ?e \{x\}}""";

    private static readonly Node[] Phish =
    [
        Text("001A", "IPM.Note"),
        Text("0037", "Your account is limited"),
        Text("007D", "Authentication-Results: spf=fail (sender IP is 203.0.113.9); dmarc=fail\r\nFrom: \"PayPal Support\" <support@paypal.com>\r\nTo: ana@contoso.com\r\n"),
        new("__substg1.0_10090102", Compress(RichBody)),
        new("__attach_version1.0_#00000000", Children: [Text("3707", "invoice.pdf.js"), new("__substg1.0_37010102", Encoding.UTF8.GetBytes(Dropper))])
    ];

    [Fact]
    public void OutlookMessage_IsReadLikeAnyOtherEmail()
    {
        var result = Analyzer.Analyze("report.msg", Write(Phish));

        Assert.Equal(("Outlook Email Message", ThreatVerdict.Malicious), (result.DetectedFileType, result.Verdict));
        Assert.Equal(new EmailSummary("\"PayPal Support\" <support@paypal.com>", null, "Your account is limited", "spf=fail dmarc=fail"), result.Email);
        Assert.Equal(["NL-MAIL-001", "NL-MAIL-003", "NL-MAIL-005"], result.MatchedRules.Select(r => r.RuleId));
        Assert.Contains(result.CarvedIocs, i => i.Value == "https://paypal-login.invalid/verify?a=1&b=2");
        Assert.DoesNotContain(result.CarvedIocs, i => i.Value.Contains("ignored") || i.Value.Contains("contoso"));
        var attachment = Assert.Single(result.Attachments!);
        Assert.Equal("invoice.pdf.js", attachment.FileName);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Dropper))), attachment.Sha256);
    }

    [Fact]
    public void MessageForwardedInsideAnOutlookMessage_IsAnalysedToo()
    {
        var report = Write([
            Text("001A", "IPM.Note"), Text("0037", "Is this real?"), Text("0C1A", "Ana"), Text("0C1F", "/O=CONTOSO/CN=ANA"), Text("5D01", "ana@contoso.com"),
            Text("1000", "Please check. " + new string('x', 6000)), // long enough for sectors of its own
            new("__attach_version1.0_#00000000", Children: [new("__substg1.0_3701000D", Children: Phish)])
        ]);

        var result = Analyzer.Analyze("ticket.msg", report);

        Assert.Equal("\"Ana\" <ana@contoso.com>", result.Email!.From);
        Assert.Equal(["ticket.msg", "forwarded-message.msg", "invoice.pdf.js"], result.WithAttachments().Select(a => a.FileName));
        Assert.Equal(ThreatVerdict.Malicious, result.Verdict);
        Assert.Contains(result.CarvedIocs, i => i.Value.StartsWith("https://paypal-login.invalid/", StringComparison.Ordinal));
    }

    /// <summary>An attachment can be a link to the cloud or an object, neither of which has data of its own.</summary>
    [Fact]
    public void AttachmentWithoutContent_IsNotLeftOut()
    {
        Node[] Mail(params Node[] attachment) => [Text("001A", "IPM.Note"), Text("0037", "Hello"), Text("1000", "See attachment"), new("__attach_version1.0_#00000000", Children: attachment)];

        var cloud = Analyzer.Analyze("a.msg", Write(Mail(Text("3707", "Invoice.pdf"), Text("370D", "https://files.phish-test.sbs/invoice"))));
        Assert.Equal(ThreatVerdict.Unknown, cloud.Verdict);
        Assert.Contains(cloud.CarvedIocs, i => i.Value == "https://files.phish-test.sbs/invoice");
        Assert.Contains(cloud.Findings, f => f.Contains("Invoice.pdf") && AnalysisGap.IsIn(f));

        byte[] packed = [0, 0, 0, 0, 2, 0, .. "run.ps1\0C:\\a\0"u8, 0, 0, 3, 0, 1, 0, 0, 0, 0, .. BitConverter.GetBytes(Dropper.Length), .. Encoding.ASCII.GetBytes(Dropper)];
        var program = Analyzer.Analyze("a.msg", Write(Mail(new Node("__substg1.0_3701000D", Children: [new("\u0001Ole10Native", packed)]))));
        Assert.Equal("run.ps1", Assert.Single(program.Attachments!).FileName);
        Assert.NotEqual(ThreatVerdict.Benign, program.Verdict);

        Assert.Equal(ThreatVerdict.Unknown, Analyzer.Analyze("a.msg", Write(Mail(new Node("__substg1.0_3701000D", Children: [new("Something", [1])])))).Verdict);
    }

    /// <summary>Outlook decides which body and which form of an attachment it shows, so all of them count.</summary>
    [Fact]
    public void EveryFormOfAMessage_IsRead()
    {
        const string rich = @"{\rtf1\ansi {\field{\*\fldinst{HYPERLINK ""https://collect.phish-test.sbs/a""}}{\fldrslt https://login.microsoftonline.com/}}}";
        foreach (var other in new[] { new Node("empty", []), Text("1000", "Hello Ana"), Text("1013", "<p>Hello Ana</p>") })
        {
            var result = Analyzer.Analyze("a.msg", Write([Text("001A", "IPM.Note"), Text("0037", "Hello"), other, new("__substg1.0_10090102", Compress(rich))]));
            Assert.Contains(result.CarvedIocs, i => i.Value == "https://collect.phish-test.sbs/a");
            Assert.Equal(ThreatVerdict.Suspicious, result.Verdict);
        }

        byte[] packed = [0, 0, 0, 0, 2, 0, .. "run.js\0C:\\a\0"u8, 0, 0, 3, 0, 1, 0, 0, 0, 0, .. BitConverter.GetBytes(Dropper.Length), .. Encoding.ASCII.GetBytes(Dropper)];
        var both = Analyzer.Analyze("a.msg", Write([Text("001A", "IPM.Note"), Text("1000", "Hello"), new("__ATTACH_version1.0_#00000000", Children:
            [Text("3707", "note.txt"), new("__substg1.0_37010102", [65]), new("__substg1.0_3701000D", Children: [new("\u0001Ole10Native", packed)])])]));
        Assert.Equal(["note.txt", "run.js"], both.Attachments!.Select(a => a.FileName).Order(StringComparer.Ordinal));

        // An empty file and a picture from the clipboard are nothing unusual
        var text = Text("1000", string.Concat(Enumerable.Repeat("Our garden opens in March. ", 80)));
        Assert.Equal(ThreatVerdict.Benign, Analyzer.Analyze("a.msg", Write([Text("001A", "IPM.Note"), text, new("__attach_version1.0_#00000000", Children: [Text("3707", "a.txt"), new("__substg1.0_37010102", [])]),
            new("__attach_version1.0_#00000001", Children: [new("__substg1.0_3701000D", Children: [new("CONTENTS", [40, 0, 0, 0, .. new byte[100]])])])])).Verdict);
    }

    [Fact]
    public void OtherCompoundFiles_AreNotMistakenForMessages()
    {
        var result = Analyzer.Analyze("old.doc", Write([new("WordDocument", new byte[5000]), new("_VBA_PROJECT", new byte[100])]));

        Assert.Equal("OLE2 Compound Document / MSI", result.DetectedFileType);
        Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-YARA-014");
    }

    [Theory] // The examples of the specification, MS-OXRTFCP section 3
    [InlineData("2d0000002b0000004c5a4675f1c5c7a703000a007263706731323542320af32068656c090020627705b06c647d0a800fa0", "{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n")]
    [InlineData("1a0000001c0000004c5a4675e2d44b51410004205758595a0d6e7d010eb0", "{\\rtf1 WXYZWXYZWXYZWXYZWXYZ}")]
    public void CompressedRichText_IsDecompressed(string compressed, string expected) =>
        Assert.Equal(expected, RtfText.Decompress(Convert.FromHexString(compressed)));

    [Fact]
    public void RichText_GivesTheHtmlItWasMadeFrom()
    {
        var (text, isHtml) = RtfText.Read(RichBody);

        Assert.True(isHtml);
        Assert.Equal("<a href=\"https://paypal-login.invalid/verify?a=1&amp;b=2\">https://www.paypal.com/</a>\nGrüße {x}", text.Trim());
    }

    [Fact]
    public void DamagedMessages_AreReadQuicklyAndWithoutFailing()
    {
        var message = Write(Phish);
        var random = new Random(1);
        var clock = Stopwatch.StartNew();
        for (var round = 0; round < 1500; round++)
        {
            var damaged = (byte[])message.Clone();
            for (var i = 0; i < 1 + (round % 40); i++)
            {
                // Mostly in the header and the tables, where damage does the most
                damaged[random.Next(8, random.Next(3) == 0 ? damaged.Length : 2048)] = (byte)(random.Next(4) == 0 ? 0xFF : random.Next(256));
            }

            Analyzer.Analyze("a.msg", round % 5 == 0 ? damaged.AsSpan(0, random.Next(damaged.Length)) : damaged);
        }

        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"took {clock.Elapsed}");
    }

    private static Node Text(string property, string value) => new($"__substg1.0_{property}001F", Encoding.Unicode.GetBytes(value));

    /// <summary>Valid compressed RTF that uses no references: a zero byte announces eight plain bytes.</summary>
    private static byte[] Compress(string rtf)
    {
        var bytes = Encoding.Latin1.GetBytes(rtf).Chunk(8).SelectMany(chunk => chunk.Prepend((byte)0)).ToArray();
        var header = new byte[16];
        BinaryPrimitives.WriteInt32LittleEndian(header, bytes.Length + 12);
        BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(4), rtf.Length);
        "LZFu"u8.CopyTo(header.AsSpan(8));
        return [.. header, .. bytes];
    }

    private static byte[] Write(Node[] nodes) => CompoundFileWriter.Write([.. nodes, .. nodes[0].Name.StartsWith("__", StringComparison.Ordinal) ? [new Node("__properties_version1.0", new byte[32])] : Array.Empty<Node>()]);
}
