using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Archives that .NET cannot open. The samples were written with libarchive and with the LZMA library of Python, or
/// compared with what libarchive reads. They hold random words and numbers.
/// </summary>
public sealed class ArchiveFormatTests
{
    private const string Text = "b7981aa7fc93c54b18384c86e6b7925e1985477e7d1cbf0c6f1122b16ad41a8d";
    private const string Code = "faa52b7272c20218327fed58ea4007f40136eed06308ebe9846c412c89b9c770";
    private const string ShortText = "358ad85cca2ecda8d696508c78459b02111770dfa918ab4d4c7b891cbf78f6ef";
    private const string ShortCode = "5a4d50a1a677b8c8cd0f2b1a918004f0190461dd9407204b6bbbc160ea91ece0";
    private const string Tiny = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    private static readonly StaticArtifactAnalyzer Analyzer = new(new IocExtractor());

    /// <summary>WinRAR opens such a file with a double click, and filters often do not know it.</summary>
    [Theory]
    [InlineData("invoice.uue", "")]
    [InlineData("invoice.txt", "\r\n")]
    [InlineData("invoice.uue", "section 1 of 1 of file run.ps1\r\n\r\n")]
    public void UuencodedFile_IsUnpacked(string name, string front)
    {
        // "vssadmin delete shadows /all /quiet"
        const string file = "begin 644 run.ps1\r\nC=G-S861M:6X@9&5L971E('-H861O=W,@+V%L;\"`O<75I970\r\n`\r\nend\r\n";
        var result = Analyzer.Analyze(name, Encoding.ASCII.GetBytes(front + file));
        var many = Analyzer.Analyze(name, Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat(file, 60))));

        Assert.Equal(("Uuencoded Archive", "run.ps1"), (result.DetectedFileType, Assert.Single(result.Attachments!).FileName));
        Assert.True(result.Verdict >= ThreatVerdict.Suspicious, result.Verdict.ToString());
        Assert.Contains(many.Findings, AnalysisGap.IsIn);
        Assert.NotEqual("Uuencoded Archive", Analyzer.Analyze("a.txt", "begin 100 things today\nand finish them.\n"u8.ToArray()).DetectedFileType);
    }

    [Theory]
    [InlineData("archive-lzma1.7z", "7-Zip Archive", Text, Code, Tiny)]
    [InlineData("archive-lzma2.7z", "7-Zip Archive", Text, Code, Tiny)]
    [InlineData("archive-deflate.7z", "7-Zip Archive", Text, Code, Tiny)]
    [InlineData("archive-filters.7z", "7-Zip Archive", Text, Code, null)]
    [InlineData("archive.cab", "Cabinet Archive", Text, Code, Tiny)]
    [InlineData("archive-4.rar", "RAR Archive", ShortText, ShortCode, Tiny)]
    [InlineData("archive-5.rar", "RAR Archive", ShortText, ShortCode, Tiny)]
    public void FilesInAnArchive_AreUnpacked(string sample, string type, string text, string code, string? tiny)
    {
        var result = Analyzer.Analyze(sample, Sample(sample));

        Assert.Equal(type, result.DetectedFileType);
        Assert.Equal(new[] { ("a.bin", code), ("a.txt", text), ("tiny.txt", tiny) }.Where(f => f.Item2 is not null), result.Attachments!.Select(a => (a.FileName, (string?)a.Sha256)).Order());
        Assert.DoesNotContain(result.Findings, AnalysisGap.IsIn);
    }

    /// <summary>Compressed data can start afresh in the middle, and then nothing refers to what is in front of it.</summary>
    [Fact]
    public void JoinedStreams_AreUnpacked()
    {
        var result = Analyzer.Analyze("a.7z", Sample("archive-joined.7z"));

        Assert.Equal(["5bd82ab11c7df7e373dd55cea4e76732b4b02f14023b3c4405ddf376795c39e7", "60c1489972a3f3fa83c0db555e00e914ea400cb493ebec28a37281b2fc52a0b4", "f80af43fc4c802deeda55125f85099ded05184d70ce1617c02af58c73b641b05"], result.Attachments!.Select(a => a.Sha256).Order(StringComparer.Ordinal));
    }

    /// <summary>Other programs find an archive behind something else, and read more of a damaged one.</summary>
    [Fact]
    public void ArchiveBehindAnotherFile_IsOpened()
    {
        byte[] picture = [0xFF, 0xD8, 0xFF, 0xE0, .. new byte[500]];
        Assert.All(["archive-lzma2.7z", "archive-4.rar", "archive-5.rar"], sample =>
        {
            var result = Analyzer.Analyze("photo.jpg", [.. picture, .. Sample(sample)]);
            Assert.Contains(result.Attachments!, a => a is { FileName: "tiny.txt", Sha256: Tiny });
            Assert.Contains(result.Findings, f => f.Contains("at the same time"));
        });

        var withoutHeader = Sample("archive-lzma2.7z");
        Array.Clear(withoutHeader, 8, 24);
        Assert.Equal(ThreatVerdict.Unknown, Analyzer.Analyze("a.7z", withoutHeader).Verdict);
        Assert.Equal(ThreatVerdict.Benign, Analyzer.Analyze("a.7z", withoutHeader.AsSpan(0, 32)).Verdict);
    }

    /// <summary>Windows shows the long name, and an old program the short one.</summary>
    [Fact]
    public void LongNameInARarFile_IsTheOneThatCounts()
    {
        static string Name(byte[] encoded, string shortName = "note.txt")
        {
            var archive = OldRar([.. Encoding.ASCII.GetBytes(shortName), 0, .. encoded], 0x30, 0x200);
            return Assert.Single(RarFile.Read(archive)).Name;
        }

        Assert.Equal("run.js", Name([0, 0, .. "run."u8, 0, .. "js"u8]));
        Assert.Equal("\u0440un.js", Name([4, 0x40, 0x40, .. "un."u8, 0, .. "js"u8]));
        Assert.Equal("\u4E2Dun.js", Name([4, 0x80, 0x2D, 0x4E, .. "un."u8, 0, .. "js"u8]));
        Assert.Equal("note.js", Name([4, 0xC0, 3, .. "js"u8]));
        Assert.Equal("note.txt", Name([]));
    }

    /// <summary>What belongs to a file but is not its content: data under another name, and a link instead of the file.</summary>
    [Fact]
    public void HiddenPartsOfARarFile_AreReported()
    {
        static StaticArtifactAnalysisResult With(params byte[] block) => Analyzer.Analyze("a.rar", [.. NewRar("a.txt", 0, 0)[..^8], .. block, 0, 0, 0, 0, 3, 5, 0, 0]);
        byte[] Service(string name) => [0, 0, 0, 0, (byte)(9 + name.Length), 3, 2, 5, 0, 5, 0, 0, 1, (byte)name.Length, .. Encoding.ASCII.GetBytes(name), .. "hello"u8];

        Assert.Equal(ThreatVerdict.Benign, With().Verdict);
        Assert.Equal(ThreatVerdict.Benign, With(Service("CMT")).Verdict);
        Assert.Equal(ThreatVerdict.Unknown, With(Service("STM")).Verdict);

        // A link that leads to another computer
        byte[] extra = [9, 5, 2, 0, 5, .. "\\\\a\\b"u8];
        byte[] link = [2, 1, (byte)extra.Length, 0, 0, 0, 0, 1, 5, .. "b.txt"u8, .. extra];
        Assert.Equal(ThreatVerdict.Unknown, With([0, 0, 0, 0, (byte)link.Length, .. link]).Verdict);

        // The size of a file counts even when the mark that says so is missing
        var archive = OldRar("a.txt", 0x30, 0);
        archive[7 + 13 + 4] = 0;
        Assert.Equal("a.txt", Assert.Single(RarFile.Read(archive)).Name);
    }

    /// <summary>The names of the cabinets around this one are in front of the list, and a file can go on in the next one.</summary>
    [Fact]
    public void CabinetOfASeries_IsReadAsFarAsItGoes()
    {
        byte[] Cabinet(byte flags, byte folder, params byte[] names)
        {
            byte start = (byte)(36 + names.Length), files = (byte)(start + 8), data = (byte)(files + 22);
            return [.. "MSCF"u8, .. new byte[12], files, 0, 0, 0, .. new byte[4], 3, 1, 1, 0, 1, 0, flags, 0, .. new byte[4], .. names,
                data, 0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, folder, folder == 0 ? (byte)0 : (byte)0xFF, .. new byte[4], 0x20, 0, .. "a.txt\0"u8, 0, 0, 0, 0, 5, 0, 5, 0, .. "hello"u8];
        }

        Assert.Equal(Tiny, Assert.Single(Analyzer.Analyze("a.cab", Cabinet(0, 0)).Attachments!).Sha256);
        Assert.Equal(Tiny, Assert.Single(Analyzer.Analyze("a.cab", Cabinet(3, 0, [.. "p\0q\0n\0m\0"u8])).Attachments!).Sha256);
        Assert.Equal(ThreatVerdict.Unknown, Analyzer.Analyze("a.cab", Cabinet(0, 0xFE)).Verdict);
    }

    /// <summary>Numbers in the list of files that nothing in the rest of it can live up to.</summary>
    [Fact]
    public void HugeCountsInA7ZipFile_ReserveNothing()
    {
        // 1,000 streams with 100,000 files each
        byte[] number = [0xC1, 0xA0, 0x86];
        byte[] list = [1, 4, 7, 0x0B, 0x83, 0xE8, 0, .. Enumerable.Repeat<byte[]>([1, 1, 0], 1000).SelectMany(b => b), 0x0C, .. new byte[1000], 0, 8, 0x0D, .. Enumerable.Repeat(number, 1000).SelectMany(b => b), 0x0A, 1, 0, 0, 0];
        byte[] archive = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4, .. new byte[12], .. BitConverter.GetBytes((long)list.Length), 0, 0, 0, 0, .. list];
        var before = GC.GetAllocatedBytesForCurrentThread();

        Assert.Equal(ThreatVerdict.Unknown, Analyzer.Analyze("a.7z", archive).Verdict);
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 50_000_000);
    }

    /// <summary>Each block of eight bytes can ask for a table of megabytes.</summary>
    [Fact]
    public void ManySmallBlocks_TakeLittleTime()
    {
        byte[] Blocks(byte settings) => [.. Enumerable.Repeat<byte[]>([0xE0, 0, 0, 0, 4, settings, 0, 0, 0, 0, 0], 50_000).SelectMany(b => b), 0];
        var clock = TimeLimit.Start();
        var before = GC.GetAllocatedBytesForCurrentThread();

        Assert.Throws<InvalidDataException>(() => LzmaDecoder.DecodeBlocks(Blocks((((4 * 5) + 4) * 9) + 8), 1_000_000));
        Assert.Throws<InvalidDataException>(() => LzmaDecoder.DecodeBlocks(Blocks(93), 1_000_000));

        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 20_000_000);
        TimeLimit.Check(clock, seconds: 3);
    }

    /// <summary>The names say what is in an archive that cannot be unpacked.</summary>
    [Theory]
    [InlineData(5, 0x180, 0, "could not be read completely")]
    [InlineData(5, 0, 8, "could not be read completely")]
    [InlineData(5, 0, -1, "without a password")]
    [InlineData(4, 0x33, 0, "could not be read completely")]
    [InlineData(4, 0x30, 1, "could not be read completely")]
    [InlineData(4, 0x33, 4, "without a password")]
    public void RarFile_IsAtLeastListed(int version, int method, int flags, string reason)
    {
        var result = Analyzer.Analyze("a.rar", version == 5 ? NewRar("folder/run.js", (ushort)method, flags) : OldRar("folder\\run.js", (byte)method, (ushort)flags));

        Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-YARA-017");
        Assert.Contains(result.Findings, f => f.Contains(reason) && AnalysisGap.IsIn(f));
        Assert.Equal(ThreatVerdict.Suspicious, result.Verdict);
    }

    /// <summary>With a password on the list of files, not even the names are known.</summary>
    [Fact]
    public void EncryptedList_IsReported()
    {
        byte[] main = [0, 0, 0x73, 0x80, 0, 13, 0, .. new byte[6]];
        Assert.All([[.. "Rar!\u001A\u0007\0"u8, .. main], [.. "Rar!\u001A\u0007\u0001\0"u8, 0, 0, 0, 0, 2, 4, 0, 0]], (byte[] archive) =>
        {
            var result = Analyzer.Analyze("a.rar", archive);
            Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
            Assert.Contains(result.Findings, f => f.Contains("without a password") && AnalysisGap.IsIn(f));
        });
    }

    [Theory]
    [InlineData("archive-lzma2.7z")]
    [InlineData("archive-filters.7z")]
    [InlineData("archive.cab")]
    [InlineData("archive-4.rar")]
    [InlineData("archive-5.rar")]
    public void DamagedArchives_AreNeverCalledBenignAndDoNotFail(string sample)
    {
        var failures = new List<Exception>();
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor(), failures.Add);
        var file = Sample(sample);
        Assert.All([10, 20, 33, 100, file.Length / 2, file.Length - 30], length => Assert.NotEqual(ThreatVerdict.Benign, analyzer.Analyze(sample, file.AsSpan(0, length)).Verdict));

        var random = new Random(1);
        var clock = TimeLimit.Start();
        for (var round = 0; round < 300; round++)
        {
            var damaged = (byte[])file.Clone();
            for (var i = 0; i < 1 + (round % 4); i++)
            {
                // The lists are at the beginning or at the end
                var at = random.Next(3) switch { 0 => random.Next(8, 80), 1 => damaged.Length - random.Next(1, 80), _ => random.Next(8, damaged.Length) };
                damaged[at] = (byte)(random.Next(3) == 0 ? 0xFF : random.Next(256));
            }

            analyzer.Analyze(sample, damaged);
        }

        Assert.Empty(failures);
        TimeLimit.Check(clock, seconds: 20);
    }

    /// <summary>Six files of 64 MB, each compressed on its own, in a file of 60 KB.</summary>
    [Fact]
    public void ArchiveBomb_IsUnpackedWithinTheLimits()
    {
        var file = Sample("archive-bomb.7z");
        var clock = TimeLimit.Start();
        var before = GC.GetAllocatedBytesForCurrentThread();

        var result = Analyzer.Analyze("a.7z", file);

        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 400_000_000);
        TimeLimit.Check(clock, seconds: 10);
    }

    private static byte[] Sample(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Samples", name));

    /// <param name="flags">Marks of the header, or -1 for a password.</param>
    private static byte[] NewRar(string name, ushort method, int flags)
    {
        static byte[] Block(byte[] body, byte[] data) => [0, 0, 0, 0, (byte)body.Length, .. body, .. data];
        byte[] extra = flags < 0 ? [33, 1, .. new byte[32]] : [];
        byte[] file = [2, (byte)(2 | (flags < 0 ? 1 : flags)), .. flags < 0 ? [(byte)extra.Length] : Array.Empty<byte>(), 5, 0, 5, 0x20, (byte)(method & 0x7F | (method > 0x7F ? 0x80 : 0)), .. method > 0x7F ? [(byte)(method >> 7)] : Array.Empty<byte>(), 1, (byte)name.Length, .. Encoding.UTF8.GetBytes(name), .. extra];
        return [.. "Rar!\u001A\u0007\u0001\0"u8, .. Block([1, 0, 0], []), .. Block(file, "hello"u8.ToArray()), .. Block([5, 0, 0], [])];
    }

    private static byte[] OldRar(string name, byte method, ushort flags) => OldRar(Encoding.ASCII.GetBytes(name), method, flags);

    private static byte[] OldRar(byte[] name, byte method, ushort flags)
    {
        static byte[] Block(byte kind, int flags, byte[] body, byte[] data) => [0, 0, kind, (byte)flags, (byte)(flags >> 8), (byte)(body.Length + 7), 0, .. body, .. data];
        byte[] file = [5, 0, 0, 0, 5, 0, 0, 0, 2, .. new byte[8], 29, method, (byte)name.Length, 0, .. new byte[4], .. name];
        return [.. "Rar!\u001A\u0007\0"u8, .. Block(0x73, 0, new byte[6], []), .. Block(0x74, 0x8000 | flags, file, "hello"u8.ToArray()), .. Block(0x7B, 0, [], [])];
    }
}
