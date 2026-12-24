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

    private sealed record Node(string Name, byte[]? Data = null, Node[]? Children = null);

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

    /// <summary>Writes a compound file with 512-byte sectors, and streams below 4 KiB in the mini stream.</summary>
    private static byte[] Write(Node[] nodes)
    {
        const uint end = 0xFFFFFFFE, free = 0xFFFFFFFF;
        var fat = new List<uint> { 0xFFFFFFFD };
        var sectors = new List<byte[]> { new byte[512] };
        var miniFat = new List<uint>();
        var mini = new MemoryStream();
        var directory = new List<byte[]>();

        uint Store(byte[] data)
        {
            var first = (uint)sectors.Count;
            foreach (var chunk in data.Chunk(512))
            {
                var sector = new byte[512];
                chunk.CopyTo(sector, 0);
                sectors.Add(sector);
                fat.Add((uint)sectors.Count);
            }

            if (sectors.Count == first)
            {
                return end;
            }

            fat[^1] = end;
            return first;
        }

        uint StoreMini(byte[] data)
        {
            var first = (uint)miniFat.Count;
            foreach (var chunk in data.Chunk(64))
            {
                var sector = new byte[64];
                chunk.CopyTo(sector, 0);
                mini.Write(sector);
                miniFat.Add((uint)miniFat.Count + 1);
            }

            if (miniFat.Count == first)
            {
                return end;
            }

            miniFat[^1] = end;
            return first;
        }

        byte[] Entry(string name, byte type, uint start, int size)
        {
            var entry = new byte[128];
            Encoding.Unicode.GetBytes(name).CopyTo(entry, 0);
            BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(64), (ushort)((name.Length * 2) + 2));
            entry[66] = type;
            foreach (var link in new[] { 68, 72, 76 })
            {
                BinaryPrimitives.WriteUInt32LittleEndian(entry.AsSpan(link), free);
            }

            BinaryPrimitives.WriteUInt32LittleEndian(entry.AsSpan(116), start);
            BinaryPrimitives.WriteInt32LittleEndian(entry.AsSpan(120), size);
            directory.Add(entry);
            return entry;
        }

        void Add(byte[] parent, IEnumerable<Node> children)
        {
            var (link, owner) = (76, parent);
            foreach (var node in children)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(owner.AsSpan(link), (uint)directory.Count);
                var data = node.Data ?? [];
                var entry = Entry(node.Name, (byte)(node.Children is null ? 2 : 1), data.Length >= 4096 ? Store(data) : StoreMini(data), data.Length);
                Add(entry, node.Children ?? []);
                (link, owner) = (72, entry);
            }
        }

        var root = Entry("Root Entry", 5, 0, 0);
        Add(root, nodes.Append(new Node("__properties_version1.0", new byte[32])).Where(n => nodes[0].Name.StartsWith("__", StringComparison.Ordinal) || n.Name[0] != '_' || n.Name == "_VBA_PROJECT"));
        BinaryPrimitives.WriteUInt32LittleEndian(root.AsSpan(116), Store(mini.ToArray()));
        BinaryPrimitives.WriteInt32LittleEndian(root.AsSpan(120), (int)mini.Length);
        var directoryStart = Store([.. directory.SelectMany(e => e)]);
        var miniFatStart = Store([.. miniFat.SelectMany(BitConverter.GetBytes)]);
        Assert.InRange(fat.Count, 1, 128);
        fat.AddRange(Enumerable.Repeat(free, 128 - fat.Count));
        sectors[0] = [.. fat.SelectMany(BitConverter.GetBytes)];

        var header = Enumerable.Repeat((byte)0xFF, 512).ToArray();
        Array.Clear(header, 0, 80);
        ((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]).CopyTo(header);
        void Number(int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(offset), value);
        Number(24, 0x0003003E);
        Number(28, 0x0009FFFE);
        Number(32, 6);
        Number(44, 1);
        Number(48, directoryStart);
        Number(56, 4096);
        Number(60, miniFatStart);
        Number(64, 1);
        Number(68, end);
        return [.. header, .. sectors.SelectMany(s => s)];
    }
}
