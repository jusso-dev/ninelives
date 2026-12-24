using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Office files from before 2007, and what newer ones keep in the same container. The samples come from LibreOffice, or
/// were opened with it, which tries the password that is built into Excel just as Excel does.
/// </summary>
public sealed class LegacyOfficeTests
{
    private const string Link = "https://portal-login.phish-test.sbs/verify?id=1";

    private static readonly StaticArtifactAnalyzer Analyzer = new(new IocExtractor());

    [Theory]
    [InlineData("locked.doc")]
    [InlineData("locked.xls")]
    [InlineData("locked.xlsx")]
    public void DocumentWithAPassword_IsNotCalledBenign(string sample)
    {
        var result = Analyze(sample, Sample(sample));

        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
        Assert.Contains(result.Findings, f => f.StartsWith("The document is protected with a password", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("builtin-password.xls")]
    [InlineData("builtin-password-2002.xls")]
    [InlineData("builtin-password-2007.xlsx")]
    [InlineData("builtin-password-2010.xlsx")]
    public void WorkbookWithThePasswordOfExcel_IsReadAndSuspicious(string sample)
    {
        var result = Analyze(sample, Sample(sample));

        Assert.Equal(ThreatVerdict.Suspicious, result.Verdict);
        Assert.Contains(result.CarvedIocs, i => i.Value == Link);
        Assert.Contains(result.Findings, f => f.Contains("built into Excel"));
        Assert.DoesNotContain(result.Findings, AnalysisGap.IsIn);
    }

    /// <summary>Whoever writes the file decides how often the password is hashed.</summary>
    [Fact]
    public void PasswordThatTakesForever_IsNotTried()
    {
        var file = Encoding.Latin1.GetString(Sample("builtin-password-2010.xlsx")).Replace("spinCount=\"100000\"", "spinCount=\"999999\"", StringComparison.Ordinal);
        var clock = Stopwatch.StartNew();

        Assert.Equal(ThreatVerdict.Unknown, Analyze("a.xlsx", Encoding.Latin1.GetBytes(file)).Verdict);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(1), $"took {clock.Elapsed}");
    }

    [Theory] // The examples of the specification, MS-OVBA section 3.2
    [InlineData("0119B000616263646566676800696A6B6C6D6E6F70007172737475762E", "abcdefghijklmnopqrstuv.")]
    [InlineData("012FB00023616161626364658266007061676869 6A0138086 16B6C00306D6E6F7006710270041072737475761077 78797A003C", "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa")]
    [InlineData("0103B002614500", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public void CompressedMacros_AreDecompressed(string compressed, string expected)
    {
        var work = 1000;
        Assert.Equal(expected, Encoding.Latin1.GetString(LegacyOffice.Decompress(Convert.FromHexString(compressed.Replace(" ", string.Empty, StringComparison.Ordinal)), 5000, ref work)));
    }

    [Fact]
    public void MacroSource_IsReadAsProgramCode()
    {
        var code = $"Attribute VB_Name = \"ThisDocument\"\r\nSub Document_Open()\r\n  CreateObject(\"WScript.Shell\").Run \"cmd /c start {Link}\"\r\nEnd Sub\r\n";
        var module = new Node("ThisDocument", [.. new byte[70], .. Compress(code)]);
        var file = CompoundFileWriter.Write([new("WordDocument", new byte[5000]), new("Macros", Children: [new("VBA", Children: [module, new("_VBA_PROJECT", new byte[100])])])]);
        Assert.DoesNotContain(Link, Encoding.Latin1.GetString(file));

        var result = Analyze("a.doc", file);

        Assert.Contains(result.CarvedIocs, i => i.Value == Link);
        Assert.DoesNotContain(result.CarvedIocs, i => i.Value.Contains("shell", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-YARA-003" && r.MatchedIndicators.Contains("Document_Open"));
        Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-YARA-014");
    }

    [Fact]
    public void MacroSheetOfExcel4_IsFound()
    {
        static byte[] Workbook(byte kind) => [.. Record(0x809, new byte[16]), .. Record(0x85, [0, 0, 0, 0, 0, kind, 5, 0, .. "Sheet"u8]), .. Record(0x0A, [])];

        Assert.Contains(Analyze("a.xls", CompoundFileWriter.Write([new("Workbook", Workbook(1))])).MatchedRules, r => r.RuleId == "NL-YARA-014");
        Assert.Equal(ThreatVerdict.Benign, Analyze("a.xls", CompoundFileWriter.Write([new("Workbook", Workbook(0))])).Verdict);
    }

    [Fact]
    public void FilePackedIntoADocument_IsAnalysedOnItsOwn()
    {
        var program = new byte[2000];
        "MZ"u8.CopyTo(program);
        program[60] = 0x80;
        "PE\0\0"u8.CopyTo(program.AsSpan(0x80));
        byte[] packed = [0, 0, 0, 0, 2, 0, .. "Invoice\0C:\\a\\invoice.exe\0"u8, 0, 0, 3, 0, 4, 0, 0, 0, .. "C:\\\0"u8, .. BitConverter.GetBytes(program.Length), .. program, 9, 9, 9];

        var result = Analyze("a.doc", CompoundFileWriter.Write([new("WordDocument", new byte[5000]), new("ObjectPool", Children: [new("_1", Children: [new("\u0001Ole10Native", packed)])])]));

        var file = Assert.Single(result.Attachments!);
        Assert.Equal(("Invoice", "Windows PE Executable (MZ/PE)", program.Length, "a.doc"), (file.FileName, file.DetectedFileType, (int)file.SizeBytes, file.ContainedIn));
        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
    }

    [Fact]
    public void TextInPieces_IsPutTogether()
    {
        // The address crosses the border between two sectors
        var text = new byte[6000];
        Encoding.ASCII.GetBytes(Link).CopyTo(text, 1010);
        var scattered = CompoundFileWriter.Write([new("WordDocument", text)], isScattered: true);
        Assert.DoesNotContain(Link, Encoding.Latin1.GetString(scattered));

        Assert.All([scattered, CompoundFileWriter.Write([new("WordDocument", text)])], file => Assert.Contains(Analyze("a.doc", file).CarvedIocs, i => i.Value == Link));
    }

    [Fact]
    public void DocumentOfAnotherKind_IsNotCalledBenign()
    {
        Assert.Equal(ThreatVerdict.Unknown, Analyze("a.dat", CompoundFileWriter.Write([new("Something", new byte[5000])])).Verdict);
        Assert.Equal(ThreatVerdict.Unknown, Analyze("a.doc", Sample("locked.doc")[..600]).Verdict);
        Assert.Equal(ThreatVerdict.Benign, Analyze("a.doc", CompoundFileWriter.Write([new("WordDocument", new byte[5000])])).Verdict);
    }

    [Fact]
    public void HostileFiles_TakeLittleTime()
    {
        // Parts that announce data and hold none, behind many beginnings of a macro
        var empty = Enumerable.Repeat<byte[]>([0, 0xB0, 0], 9000).SelectMany(c => c);
        var beginnings = Enumerable.Repeat<byte[]>([1, 8, 0xB0, 0, .. "Attribut"u8], 2000).SelectMany(c => c);
        var sheets = Enumerable.Repeat(Record(0x85, [0, 0, 0, 0, 0, 1]), 5000).SelectMany(c => c);
        var clock = Stopwatch.StartNew();

        Analyze("a.doc", CompoundFileWriter.Write([new("WordDocument", [.. beginnings, .. empty])]));
        Analyze("a.xls", CompoundFileWriter.Write([new("Workbook", [.. sheets])]));

        var random = new Random(1);
        foreach (var sample in new[] { "builtin-password.xls", "builtin-password-2002.xls", "builtin-password-2007.xlsx", "locked.doc" })
        {
            var file = Sample(sample);
            for (var round = 0; round < 100; round++)
            {
                var damaged = (byte[])file.Clone();
                for (var i = 0; i < 1 + (round % 20); i++)
                {
                    damaged[random.Next(8, random.Next(2) == 0 ? damaged.Length : 2048)] = (byte)random.Next(256);
                }

                Analyze(sample, damaged);
            }
        }

        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(15), $"took {clock.Elapsed}");
    }

    private static StaticArtifactAnalysisResult Analyze(string name, byte[] content) => Analyzer.Analyze(name, content);

    private static byte[] Sample(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Samples", name));

    private static byte[] Record(ushort type, byte[] data)
    {
        var record = new byte[data.Length + 4];
        BinaryPrimitives.WriteUInt16LittleEndian(record, type);
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(2), (ushort)data.Length);
        data.CopyTo(record, 4);
        return record;
    }

    /// <summary>Uses a reference for each repeated "e " and "t ", so that the text is not there as it is.</summary>
    private static byte[] Compress(string code)
    {
        var output = new List<byte> { 1, 0, 0 };
        var bytes = Encoding.Latin1.GetBytes(code);
        for (var at = 0; at < bytes.Length;)
        {
            var flags = output.Count;
            output.Add(0);
            for (var bit = 0; bit < 8 && at < bytes.Length; bit++)
            {
                var source = at < 20 ? -1 : bytes.AsSpan(0, at).LastIndexOf(bytes.AsSpan(at, Math.Min(3, bytes.Length - at)));
                if (source < 0 || at + 3 > bytes.Length)
                {
                    output.Add(bytes[at++]);
                    continue;
                }

                var distanceBits = Math.Max(4, (int)Math.Ceiling(Math.Log2(at)));
                output[flags] |= (byte)(1 << bit);
                output.AddRange(BitConverter.GetBytes((ushort)((at - source - 1) << (16 - distanceBits))));
                at += 3;
            }
        }

        BinaryPrimitives.WriteUInt16LittleEndian(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(output)[1..], (ushort)(0xB000 | (output.Count - 1 - 3)));
        return [.. output];
    }
}
