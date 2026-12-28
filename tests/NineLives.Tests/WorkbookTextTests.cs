using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>Workbooks from before 2007, in which the sign behind a text can be a letter that does not belong to it.</summary>
public sealed class WorkbookTextTests
{
    private const int SharedStrings = 0xFC;
    private const int Continue = 0x3C;
    private const int CellFormula = 0x06;
    private const int Number = 0x27E;
    private const int Hyperlink = 359;
    private const string Link = "https://sign-in.example/a";
    private const string LongLink = "https://sign-in.example/account/verify";

    private static readonly byte[] Join = [0x08];
    private static readonly byte[] FirstCell = [0x44, 0, 0, 0, 0];
    private static readonly byte[] Current = Record(0x809, Two(0x600), new byte[14]);
    private static readonly byte[] Older = Record(0x809, Two(0x500), new byte[14]);

    /// <summary>Its length is that of a "B".</summary>
    private static readonly byte[] Next = Cell(new string('x', 66));

    private static readonly byte[] Steps = [.. Text(Link), .. Call(Hyperlink, 1)];

    private static byte[] Two(int value) => [(byte)value, (byte)(value >> 8)];

    private static byte[] Record(int type, params byte[][] content)
    {
        byte[] all = [.. content.SelectMany(c => c)];
        return [.. Two(type), .. Two(all.Length), .. all];
    }

    private static byte[] Cell(string text, bool isWide = false) => [.. Two(text.Length), (byte)(isWide ? 1 : 0), .. (isWide ? Encoding.Unicode : Encoding.Latin1).GetBytes(text)];

    private static byte[] Formula(params byte[][] steps) => Record(CellFormula, [new byte[20], Two(steps.Sum(s => s.Length)), .. steps]);

    private static byte[] Text(string text, bool isWide = false) => [0x17, (byte)text.Length, (byte)(isWide ? 1 : 0), .. (isWide ? Encoding.Unicode : Encoding.Latin1).GetBytes(text)];

    private static byte[] Call(int function, int arguments) => [0x42, (byte)arguments, .. Two(function)];

    private static byte[] Fixed(int function) => [0x41, .. Two(function)];

    private static StaticArtifactAnalysisResult Analyze(params byte[][] records) => Analyze("Workbook", records);

    private static StaticArtifactAnalysisResult Analyze(string stream, byte[][] records)
    {
        byte[] workbook = [.. records.SelectMany(r => r), .. Record(0x0A)];
        return new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.xls", CompoundFileWriter.Write([new(stream, [.. workbook, .. new byte[Math.Max(0, 5_000 - workbook.Length)]])]));
    }

    private static string[] Links(StaticArtifactAnalysisResult result) => [.. result.CarvedIocs.Where(i => i.Type is IocType.Url or IocType.Domain).Select(i => i.Value).Order(StringComparer.Ordinal)];

    /// <summary>Written by LibreOffice. The last formula takes the name of the site from another cell.</summary>
    [Fact]
    public void LinksInFormulas_AreThoseThatExcelOpens()
    {
        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.xls", File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Samples", "formula-links.xls")));

        Assert.Equal(
            ["https://xcell.linkplace.example/", "https://xconcat.linkplace.example/p", "https://xhost.linkplace.example", "https://xjoined.linkplace.example/p", "https://xone.linkplace.example/p", "https://xtwo.linkplace.example/p", "https://x\u00FCml.linkplace.example/\u4E2D"],
            result.CarvedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value).Order(StringComparer.Ordinal));
        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
        Assert.Contains(result.Findings, f => f.Contains("takes the name of the site from somewhere else", StringComparison.Ordinal));
    }

    public static TheoryData<string, byte[][]> TextsAndWhatIsBehindThem => new()
    {
        { "a function", [Current, Formula(Text(Link), Call(Hyperlink, 1))] },
        { "a function, and wide characters", [Current, Formula(Text($"\u2013 {Link}", isWide: true), FirstCell, Join)] },
        { "the next cell", [Current, Record(SharedStrings, new byte[8], Cell(Link), Next)] },
        { "the next cell, and wide characters", [Current, Record(SharedStrings, new byte[8], Cell($"\u2013 {Link}", isWide: true), Next)] },
        { "the next record", [Current, Record(0x207, Cell(Link)), Record(Number, new byte[10])] },
        { "the next record of the older format", [Older, Record(0x204, new byte[6], Two(Link.Length), Encoding.Latin1.GetBytes(Link)), Record(Number, new byte[10])] },
        { "nothing, because it goes on in the next record", [Current, Record(SharedStrings, new byte[8], Two(Link.Length), [0], Encoding.Latin1.GetBytes(Link[..18])), Record(Continue, [1], Encoding.Unicode.GetBytes(Link[18..]), Next)] },
        { "nothing, because a result goes on in the next record", [Current, Record(0x207, Two(Link.Length), [0], Encoding.Latin1.GetBytes(Link[..12])), Record(Continue, [0], Encoding.Latin1.GetBytes(Link[12..])), Record(Number, new byte[10])] },
        { "a function in a name", [Current, Record(0x18, [0, 0, 0, 1], Two(Steps.Length), new byte[8], [0, (byte)'a'], Steps)] },
        { "a function in a format", [Current, Record(0x1B1, [2, 0], Two(Steps.Length), [0, 0], new byte[6], Steps)] },
        { "a function in the check of a value", [Current, Record(0x1BE, new byte[4], Cell("a"), Cell("b"), Cell("c"), Cell("d"), Two(Steps.Length), [0, 0], Steps, new byte[4])] },
        { "how the text looks and is spoken", [Current, Record(SharedStrings, new byte[8], Two(Link.Length), [0x0C], Two(2), Four(6), Encoding.Latin1.GetBytes(Link), new byte[8], new byte[6], Next)] },
        { "a choice, brackets and a function that returns the text", [Current, Formula([0x1E, 1, 0], [0x19, 0x04, 1, 0, 4, 0, 0, 0], Text(Link), [0x15], Fixed(130), [0x19, 0x02, 0, 0], Call(100, 2))] },
        { "a sum and a comparison", [Current, Formula(FirstCell, [0x19, 0x10, 0, 0], Text(Link), [0x0B])] },
        { "a cell in the older format", [Older, Formula([0x44, 0, 0, 0], [0x17, (byte)Link.Length, .. Encoding.Latin1.GetBytes(Link)], [0x0B])] },
        { "a function in a name with wide characters", [Current, Record(0x18, [0, 0, 0, 2], Two(Steps.Length), new byte[8], [1, (byte)'a', 0, 0x2D, 0x4E], Steps)] },
        { "two pieces", [Current, Formula(Text("https://sign-"), Text("in.example/a"), Join, Call(Hyperlink, 1))] },
        { "three pieces", [Current, Formula(Text("https://"), Text("sign-in.example"), Text("/a"), Call(336, 3), Call(Hyperlink, 1))] }
    };

    [Theory]
    [MemberData(nameof(TextsAndWhatIsBehindThem))]
    public void Link_EndsWhereItEnds(string whatIsBehind, byte[][] records)
    {
        Assert.NotEmpty(whatIsBehind);
        Assert.Equal([Link], Links(Analyze(records)));
    }

    /// <summary>In the older format, the length in front of a text can be a readable sign as well.</summary>
    [Fact]
    public void LinkInAnOlderFormula_IsTheRightOne() =>
        Assert.Equal([LongLink], Links(Analyze("Book", [Older, Formula([0x17, (byte)LongLink.Length, .. Encoding.Latin1.GetBytes(LongLink)], Call(Hyperlink, 1))])));

    /// <summary>The same text can be a link of its own in another place.</summary>
    [Fact]
    public void LinkThatAFormulaOnlyStartsWith_IsStillFound()
    {
        var link = Record(0x1B8, new byte[32], Encoding.Unicode.GetBytes($"{Link}\0"));

        Assert.Equal([Link, $"{Link}zzz"], Links(Analyze(Current, Formula(Text(Link), Text("zzz"), Join), link)));
    }

    private static byte[] PackedRecord(int type, params byte[][] content)
    {
        byte[] all = [.. content.SelectMany(c => c)];
        var size = new List<byte>();
        for (var left = all.Length; size.Count == 0 || left > 0; left >>= 7)
        {
            size.Add((byte)((left & 0x7F) | (left > 0x7F ? 0x80 : 0)));
        }

        return [.. type < 0x80 ? new[] { (byte)type } : [(byte)(type | 0x80), (byte)(type >> 7)], .. size, .. all];
    }

    private static byte[] Four(int value) => BitConverter.GetBytes(value);

    private static byte[] Wide(string text) => [.. Four(text.Length), .. Encoding.Unicode.GetBytes(text)];

    private static byte[] PackedText(string text) => [0x17, .. Two(text.Length), .. Encoding.Unicode.GetBytes(text)];

    private static byte[] PackedFormula(params byte[][] steps) => PackedRecord(8, [new byte[8], Wide("Open"), new byte[2], Four(steps.Sum(s => s.Length)), .. steps, new byte[4]]);

    private static byte[] Listed(string text) => [1, .. Two(text.Length), .. Encoding.Unicode.GetBytes(text)];

    private static byte[] PackedSteps => [.. Four(PackedText(Link).Length + 4), .. PackedText(Link), .. Call(Hyperlink, 1), .. new byte[4]];

    private static StaticArtifactAnalysisResult AnalyzePacked(string name, params byte[][] records) => AnalyzeParts((name, [.. records.SelectMany(r => r)]));

    /// <summary>As Excel writes it.</summary>
    private const string PartTypes = "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'><Default Extension='bin' ContentType='application/vnd.ms-excel.sheet.binary.macroEnabled.main'/><Default Extension='dat' ContentType='application/vnd.ms-excel.worksheet'/>" +
        "<Override PartName='/xl/printerSettings/printerSettings1.bin' ContentType='application/vnd.openxmlformats-officedocument.spreadsheetml.printerSettings'/><Override PartName='/word/afchunk.dat' ContentType='text/html'/><Override PartName='/word/afchunk.bin' ContentType='text/html'/></Types>";

    private static StaticArtifactAnalysisResult AnalyzeParts(params (string Name, byte[] Content)[] parts) => AnalyzeParts(Encoding.UTF8.GetBytes(PartTypes), parts);

    private static StaticArtifactAnalysisResult AnalyzeParts(byte[] types, params (string Name, byte[] Content)[] parts)
    {
        using var file = new MemoryStream();
        using (var zip = new System.IO.Compression.ZipArchive(file, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (part, content) in parts.Prepend(("[Content_Types].xml", types)))
            {
                using var entry = zip.CreateEntry(part).Open();
                entry.Write(content);
            }
        }

        return new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.xlsb", file.ToArray());
    }

    public static TheoryData<string, byte[][]> PackedParts => new()
    {
        { "xl/worksheets/sheet1.bin", [PackedRecord(129), PackedFormula(PackedText(Link), Call(Hyperlink, 1)), PackedRecord(130)] },
        { "xl/worksheets/any.dat", [PackedRecord(129), PackedFormula(PackedText("https://sign-"), PackedText("in.example/a"), Join, Call(Hyperlink, 1))] },
        { "xl/worksheets/sheet1.bin", [PackedRecord(129), PackedRecord(9, new byte[18], Four(PackedText(Link).Length), PackedText(Link), new byte[4])] },
        { "xl/worksheets/sheet1.bin", [PackedRecord(129), PackedRecord(6, new byte[8], Wide(Link)), PackedRecord(66)] },
        { "xl/sharedStrings.bin", [PackedRecord(159, new byte[8]), PackedRecord(19, [0], Wide(Link)), PackedRecord(19, [0], Wide("Open"))] },
        { "xl/workbook.bin", [PackedRecord(131), PackedRecord(39, new byte[9], Wide("a"), Four(PackedText(Link).Length), PackedText(Link), new byte[4])] },
        { "xl/worksheets/sheet1.bin", [PackedRecord(129), PackedRecord(427, new byte[16], PackedSteps)] },
        { "xl/worksheets/sheet1.bin", [PackedRecord(129), PackedRecord(426, new byte[17], PackedSteps)] },
        { "xl/worksheets/sheet1.bin", [PackedRecord(129), PackedRecord(8, new byte[8], Wide("Open"), new byte[2], Four(15), [0x60], new byte[14], Four(100), Four(1), Four(1), [1], Two(Link.Length), Encoding.Unicode.GetBytes(Link))] },
        { "xl/worksheets/sheet1.bin", [PackedRecord(129), PackedRecord(8, new byte[8], Wide("Open"), new byte[2], Four(15), [0x60], new byte[14], Four(1_000), Four(8), Four(1), Listed("Open the plan of the garden here"), Listed(Link), [.. Enumerable.Repeat(Listed(new string('x', 60)), 6).SelectMany(l => l)])] },
        { "xl/worksheets/sheet1.bin", [PackedRecord(129), PackedRecord(463, new byte[42], PackedText("https://sign-"), PackedText("in.example/a"), Join)] },
        { "xl/worksheets/sheet1.bin", [PackedRecord(37, [1, 2, 3]), PackedRecord(38), PackedRecord(129), PackedRecord(6, new byte[8], Wide(Link))] },
        { "xl/sharedStrings.bin", [PackedRecord(159, new byte[8]), PackedRecord(19, [2], Wide(Link), Wide(new string('x', 7_000)), new byte[8])] },
        { "xl/connections.bin", [PackedRecord(429, [1, 0, 0, 0]), PackedRecord(201, new byte[7], Wide(Link))] },
        { "xl/connections.bin", [PackedRecord(429, [1, 0, 0, 0]), PackedRecord(201, new byte[7], Wide(Link), Wide(new string('x', 20_000)))] },
        { "xl/connections.bin", [PackedRecord(429, [1, 0, 0, 0]), PackedRecord(201, new byte[7], Wide($"\t{Link}"))] },
        { "xl/connections.bin", [PackedRecord(429, [1, 0, 0, 0]), PackedRecord(201, new byte[7], Wide($"{Link} {new string('x', 1024 - Link.Length)}"))] },
        { "xl/connections.bin", [PackedRecord(429, [1, 0, 0, 0]), PackedRecord(201, [1, 2, 3], Encoding.Unicode.GetBytes(Link), [1, 2, 3, 4])] },
        { "xl/worksheets/sheet1.bin", [PackedRecord(129), PackedRecord(64, new byte[4], Four(1), new byte[16], Wide("a"), Four(-1), Four(-1), Wide("b"), PackedSteps, Four(PackedText("other").Length), PackedText("other"), new byte[4])] },
        { "xl/worksheets/sheet1.bin", [PackedRecord(129), PackedFormula([0x23, 1, 0, 0, 0], PackedText("https://sign-in.example/a"), Call(255, 2))] },
        { "xl/comments1.bin", [PackedRecord(628), PackedRecord(637, [0], Wide($"See {Link} today"))] }
    };

    /// <summary>The binary form of the current format has no XML in which others look for links.</summary>
    [Theory]
    [MemberData(nameof(PackedParts))]
    public void LinkInAPackedWorkbook_IsFound(string name, byte[][] records)
    {
        var result = AnalyzePacked(name, records);

        Assert.Equal([Link], result.CarvedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value));
        Assert.Equal(ThreatVerdict.Benign, result.Verdict);
    }

    [Fact]
    public void PackedWorkbookThatHidesOrLosesSomething_IsNoAllClear()
    {
        const string sheet = "xl/worksheets/sheet1.bin";
        byte[] cell = [0x44, 0, 0, 0, 0, 0, 0];
        var hidden = AnalyzePacked(sheet, PackedRecord(129), PackedFormula(PackedText("https://sign-"), cell, Join, Call(Hyperlink, 1)));
        var damaged = AnalyzePacked(sheet, PackedRecord(129), PackedFormula(PackedText(Link))[..^9]);

        // A column of a table, and a function whose name is somewhere else
        byte[] column = [0x18, 0x19, .. new byte[12]];
        var table = AnalyzePacked(sheet, PackedRecord(129), PackedFormula(PackedText("https://sign-"), column, Join, Call(Hyperlink, 1)));
        var newer = AnalyzePacked(sheet, PackedRecord(129), PackedFormula([0x23, 1, 0, 0, 0], PackedText("https://sign-"), PackedText("in.example/a"), Call(255, 3), Call(Hyperlink, 1)));
        var share = AnalyzePacked(sheet, PackedRecord(129), PackedFormula(PackedText(@"\\files.example\share\a.exe"), Call(Hyperlink, 1)));
        var cutOff = AnalyzePacked(sheet, PackedRecord(129), PackedRecord(6, new byte[8], Wide(Link)), [0]);

        // Harmless records in front change nothing about what is missing
        byte[] front = [.. PackedRecord(37, [1, 2, 3]), .. PackedRecord(38), .. PackedRecord(129)];
        byte[] link = PackedRecord(6, new byte[8], Wide(Link));
        StaticArtifactAnalysisResult[] behind =
        [
            AnalyzePacked(sheet, front, link, [0]),
            AnalyzePacked(sheet, front, link, PackedFormula(new byte[17_000])),
            AnalyzePacked("xl/connections.bin", PackedRecord(429, [1, 0, 0, 0]), PackedRecord(201, new byte[7], Wide(Link)), [0]),
            AnalyzeParts([0xFF, 0xFE, .. Encoding.Unicode.GetBytes(PartTypes)], (sheet, [.. front, .. link, 0])),
            AnalyzeParts(Encoding.UTF8.GetBytes($"<!--{new string(' ', 1_100_000)}-->{PartTypes}"), (sheet, [.. front, .. link, 0]))
        ];
        Assert.All(behind, r => Assert.Contains(r.CarvedIocs, i => i.Value == Link));
        Assert.All(behind, r => Assert.Equal(ThreatVerdict.Unknown, r.Verdict));
        Assert.Equal(ThreatVerdict.Unknown, AnalyzePacked(sheet, front, PackedRecord(1000, new byte[17_000_000]), link).Verdict);

        // Most newer functions put nothing together, so the address is named all the same
        Assert.Contains(AnalyzePacked(sheet, PackedRecord(129), PackedFormula([0x23, 1, 0, 0, 0], cell, PackedText("https://portal.example"), PackedText("none"), Call(255, 4))).CarvedIocs, i => i.Value == "https://portal.example");

        // The value of the cell can go on with the name of the site
        Assert.Equal(ThreatVerdict.Unknown, AnalyzePacked(sheet, PackedRecord(129), PackedFormula([0x23, 1, 0, 0, 0], PackedText("https://login.example.com"), cell, Call(255, 3), Call(Hyperlink, 1))).Verdict);

        Assert.All([hidden, damaged, table, newer, share, cutOff], r => Assert.Equal(ThreatVerdict.Unknown, r.Verdict));
        Assert.All([hidden, table, newer], r => Assert.DoesNotContain(r.CarvedIocs, i => i.Type == IocType.Url));
        Assert.Contains(cutOff.CarvedIocs, i => i.Value == Link);
        Assert.Contains(AnalyzePacked("xl/externalLinks/externalLink1.bin", PackedRecord(360, [1, 0], Wide("cmd"), Wide("/c calc"))).MatchedRules, r => r.RuleId == "NL-YARA-020");
        Assert.Equal(ThreatVerdict.Benign, AnalyzePacked(sheet, PackedRecord(129), PackedRecord(6, new byte[8], Wide("Hello Tom"))).Verdict);
    }

    /// <summary>Stored in the same way as one that puts texts together, and these are complete.</summary>
    [Fact]
    public void SiteInANewerFunction_IsNotCalledHidden()
    {
        const string site = "https://collect.example";
        byte[] name = [0x23, 1, 0, 0, 0];
        byte[] cell = [0x44, 0, 0, 0, 0, 0, 0];

        Assert.All([[name, PackedText(site), Call(255, 2)], [name, cell, PackedText(site), PackedText($"{site}.example"), Call(255, 4)]], (byte[][] steps) =>
        {
            var result = AnalyzePacked("xl/worksheets/sheet1.bin", PackedRecord(129), PackedFormula(steps));
            Assert.Contains(result.CarvedIocs, i => i.Value == site);
            Assert.Equal(ThreatVerdict.Benign, result.Verdict);
        });
    }

    [Fact]
    public void FileOnAnotherComputerInAnOldFormula_IsNoAllClear() =>
        Assert.Equal(ThreatVerdict.Unknown, Analyze(Current, Formula(Text(@"\\files.example\share\a.exe"), Call(Hyperlink, 1))).Verdict);

    /// <summary>The limit on the work is one for the whole upload, not one for each sheet.</summary>
    [Fact]
    public void ManySheetsWithALotOfWork_HaveAnEnd()
    {
        byte[] steps = [.. Enumerable.Repeat(PackedText(""), 4_000).SelectMany(s => s), .. Enumerable.Repeat(Join[0], 3_999)];
        byte[] heavy = [.. Enumerable.Repeat(new byte[] { 0x44, 0, 0, 0, 0, 0, 0 }, 2_000).SelectMany(s => s), .. Enumerable.Repeat(Join[0], 1_999)];
        byte[] sheet = [.. PackedRecord(129), .. PackedFormula(steps), .. Enumerable.Repeat(PackedFormula(heavy), 5).SelectMany(s => s)];

        var elapsed = TimeLimit.Start();
        var result = AnalyzeParts([.. Enumerable.Range(0, 400).Select(i => ($"xl/worksheets/sheet{i}.bin", sheet))]);

        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
        TimeLimit.Check(elapsed, seconds: 10);
    }

    /// <summary>The first bytes of a sheet do not turn a page into a part that nobody opens.</summary>
    [Theory]
    [InlineData("invoice.html")]
    [InlineData("invoice.xhtml")]
    [InlineData("invoice.eml")]
    [InlineData("word/afchunk.dat")]
    [InlineData("word/afchunk.bin")]
    public void PageThatBeginsLikeASheet_IsStillAnalysed(string name)
    {
        var page = Encoding.ASCII.GetBytes("<html><title>PayPal login</title><form action='https://collect.sign-in.example.net/p'><input type=password></form></html>");

        Assert.NotEmpty(AnalyzeParts((name, PackedRecord(129, page))).Attachments ?? []);
    }

    /// <summary>Excel notes where it has saved a file, and that is no link.</summary>
    [Fact]
    public void PlaceWhereAWorkbookWasSaved_IsNoLink() =>
        Assert.Equal(ThreatVerdict.Benign, AnalyzeParts(("xl/workbook.bin", [.. PackedRecord(131), .. PackedRecord(2071, Wide(@"\\files.corp.example\finance\2026\"))])).Verdict);

    /// <summary>Another document can have a whole workbook in it, and a very old one its toolbars.</summary>
    [Theory]
    [InlineData("ppt/embeddings/a.xlsb", "application/vnd.ms-excel.sheet.binary.macroEnabled.12", true)]
    [InlineData("ppt/embeddings/a.xlsm", "application/vnd.ms-excel.sheet.macroEnabled.12", true)]
    [InlineData("xl/attachedToolbars.bin", "application/vnd.ms-excel.attachedToolbars", false)]
    public void OtherPartsOfExcel_AreNoDamagedSheets(string name, string type, bool isWorkbook)
    {
        using var inner = new MemoryStream();
        using (var zip = new System.IO.Compression.ZipArchive(inner, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
        {
            using var part = zip.CreateEntry("[Content_Types].xml").Open();
            part.Write("<Types/>"u8);
        }

        byte[] content = isWorkbook ? inner.ToArray() : [1, 2, 3, 4, 5, 6, 7, 8, 9];
        var result = AnalyzeParts(Encoding.UTF8.GetBytes($"<Types><Override PartName='/{name}' ContentType='{type}'/></Types>"), (name, content));

        Assert.DoesNotContain(result.Findings, f => f.Contains("damaged", StringComparison.Ordinal));
    }

    /// <summary>The number of a letter has the same bytes as the mark in front of a text in a formula.</summary>
    [Theory]
    [InlineData("Zobacz stron\u0119 ")]
    [InlineData("\u1780\u17B6 ")]
    [InlineData("T\u0131kla ")]
    public void LinkBehindOtherLetters_IsWhole(string front)
    {
        const string link = "https://sign-in.example/account/verify/2026?user=tom&step=two";

        var result = AnalyzePacked("xl/worksheets/sheet1.bin", PackedRecord(129), PackedRecord(494, new byte[16], Wide("rId1"), Wide(""), Wide(front + link), Wide("Rapor")));

        Assert.Equal([link], result.CarvedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value));
    }

    /// <summary>The bytes of a harmless record can spell the beginning of a page.</summary>
    [Fact]
    public void SheetThatBeginsLikeAPage_IsRead()
    {
        byte[] record = [.. "<html>"u8];
        byte[] front = [record[0], record[1], .. record[2..], .. new byte[record[1] - 4]];

        Assert.Contains(AnalyzePacked("xl/worksheets/sheet1.bin", front, PackedRecord(129), PackedRecord(6, new byte[8], Wide(Link))).CarvedIocs, i => i.Value == Link);
    }

    /// <summary>What a printer needs is in a part of the same kind, which is not damaged because of that.</summary>
    [Fact]
    public void SettingsOfAPrinter_AreNoDamage() =>
        Assert.Equal(ThreatVerdict.Benign, AnalyzeParts(("xl/worksheets/sheet1.bin", PackedRecord(129)), ("xl/printerSettings/printerSettings1.bin", [.. Encoding.Unicode.GetBytes("Printer 1"), 0xFF, 0xFF, 0xFF, 0xFF])).Verdict);

    /// <summary>One byte of a formula can need hundreds of bytes of memory, and a megabyte of them fits into a small file.</summary>
    [Fact]
    public void FormulaThatIsTooLong_IsNotRead()
    {
        var before = GC.GetAllocatedBytesForCurrentThread();
        var workbook = WorkbookText.ReadPacked([.. PackedRecord(129), .. PackedFormula(Enumerable.Repeat((byte)0x16, 8_000_000).ToArray())], new StringBuilder(), new AnalysisBudget());

        Assert.True(workbook.IsDamaged);
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 400_000_000);
    }

    [Fact]
    public void DamagedPackedWorkbook_IsReadWithoutAnError()
    {
        var elapsed = TimeLimit.Start();
        var random = new Random(1);
        int[] types = [6, 8, 9, 10, 11, 19, 39, 62, 360, 426, 427, 463, 637];
        for (var i = 0; i < 30_000; i++)
        {
            var noise = new byte[random.Next(0, 90)];
            random.NextBytes(noise);
            noise.AsSpan(0, Math.Min(noise.Length, random.Next(0, 30))).Clear();
            WorkbookText.ReadPacked(PackedRecord(types[i % types.Length], noise), new StringBuilder(), new AnalysisBudget());
            WorkbookText.ReadPacked(noise, new StringBuilder(), new AnalysisBudget());
        }

        // Every place could be the length of a text
        WorkbookText.ReadPacked(PackedRecord(6, [.. Enumerable.Repeat((byte)0, 16_000_000)]), new StringBuilder(), new AnalysisBudget());
        TimeLimit.Check(elapsed, seconds: 10);
    }

    /// <summary>An archive with some lists of an ordinary size is not too much.</summary>
    [Fact]
    public void SeveralWorkbooksInAnArchive_AreAllRead()
    {
        byte[] sheet = [.. Current, .. Enumerable.Range(0, 480).SelectMany(_ => Record(0x99, new byte[8_000])), .. Record(0x0A)];
        using var file = new MemoryStream();
        using (var zip = new System.IO.Compression.ZipArchive(file, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
        {
            for (var i = 0; i < 6; i++)
            {
                using var part = zip.CreateEntry($"{i}.xls").Open();
                part.Write(CompoundFileWriter.Write([new("Workbook", sheet)]));
            }
        }

        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.zip", file.ToArray());

        Assert.Equal((ThreatVerdict.Benign, 6), (result.Verdict, result.Attachments?.Count ?? 6));
        Assert.DoesNotContain(result.Findings, f => f.Contains("limits", StringComparison.Ordinal));
    }

    /// <summary>A document of Word has pictures and links in a part of their own.</summary>
    [Fact]
    public void LinkBesideAWorkbook_IsFound()
    {
        byte[] text = [.. new byte[2_000], .. Encoding.Latin1.GetBytes(Link), .. new byte[3_000]];
        var file = CompoundFileWriter.Write([new("WordDocument", new byte[5_000]), new("Data", text), new("Workbook", [.. Current, .. new byte[5_000]])]);

        Assert.Equal([Link], Links(new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.doc", file)));
    }

    /// <summary>The number of arguments decides what belongs behind the name of the site.</summary>
    [Fact]
    public void SiteThatAFormulaHides_IsNoAllClear()
    {
        const int today = 221;
        const int round = 27;
        const int lower = 112;
        byte[] jump = [0x19, 0x02, 0, 0];
        byte[] isMore = [0x0D];
        byte[] zero = [0x1E, 0, 0];
        byte[][][] hidden =
        [
            [Text("https://"), FirstCell, Join, Call(Hyperlink, 1)],
            [Text("https://"), Text("SIGN-IN.EXAMPLE"), Fixed(lower), Join, Call(Hyperlink, 1)],
            [Text("https://"), Fixed(today), FirstCell, isMore, jump, Text("x1"), jump, Text("y1"), Call(1, 3), Join, Call(Hyperlink, 1)],
            [Text("https://sign-"), FirstCell, zero, Fixed(round), Join, Text(".garden.example/a"), Join, Call(Hyperlink, 1)]
        ];

        Assert.All(hidden, steps =>
        {
            var result = Analyze(Current, Formula(steps));
            Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
            Assert.DoesNotContain(result.CarvedIocs, i => i.Type == IocType.Url);
        });
        Assert.Equal((ThreatVerdict.Benign, $"{Link}/"), (Analyze(Current, Formula(Text($"{Link}/"), FirstCell, Join, Call(Hyperlink, 1))).Verdict, Assert.Single(Links(Analyze(Current, Formula(Text($"{Link}/"), FirstCell, Join, Call(Hyperlink, 1)))))));
    }

    [Fact]
    public void DamagedWorkbook_IsReadWithoutAnError()
    {
        var elapsed = TimeLimit.Start();
        var random = new Random(1);
        for (var i = 0; i < 20_000; i++)
        {
            var noise = new byte[random.Next(0, 90)];
            random.NextBytes(noise);
            Read([.. Record(0x809, [0, (byte)random.Next(5, 7)]), .. Record(CellFormula, new byte[20], Two(random.Next(0, 100)), noise), .. Record(SharedStrings, noise), .. Record(Continue, noise), .. Record(0x4BC, noise), .. Record(0x221, noise), .. Record(0x207, noise), .. Record(0x204, noise),
                .. Record(0x18, noise), .. Record(0x1B1, noise), .. Record(0x1BE, noise)]);
        }

        TimeLimit.Check(elapsed, seconds: 10);
    }

    /// <summary>Texts that are put together again and again, in the largest file that is accepted.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("a")]
    public void FormulasThatAreALotOfWork_HaveAnEnd(string piece)
    {
        byte[] step = [.. Text(piece), .. Join];
        var one = Formula(Text("a"), [.. Enumerable.Repeat(step, 60_000 / step.Length).SelectMany(s => s)]);
        byte[] turned = Formula([.. Enumerable.Repeat(Text(piece), 12_000).SelectMany(s => s)], [.. Enumerable.Repeat(Join[0], 11_999)]);
        byte[] all = [.. Enumerable.Repeat((byte[])[.. one, .. turned], 200).SelectMany(r => r)];

        var elapsed = TimeLimit.Start();
        Read(all);
        TimeLimit.Check(elapsed, seconds: 10);
    }

    private static WorkbookText Read(byte[] workbook)
    {
        var records = new List<(int, int, int)>();
        for (var at = 0; at + 4 <= workbook.Length;)
        {
            var length = workbook[at + 2] | (workbook[at + 3] << 8);
            records.Add((workbook[at] | (workbook[at + 1] << 8), at + 4, length));
            at += 4 + length;
        }

        return WorkbookText.Read(workbook, records, new AnalysisBudget());
    }
}
