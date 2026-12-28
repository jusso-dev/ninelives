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
    private const string Link = "https://sign-in.example/a";

    private static byte[] Two(int value) => [(byte)value, (byte)(value >> 8)];

    private static WorkbookText Read(params (int Type, byte[] Content)[] records)
    {
        var file = new List<byte>();
        var places = new List<(int, int, int)>();
        foreach (var (type, content) in records)
        {
            file.AddRange([.. Two(type), .. Two(content.Length)]);
            places.Add((type, file.Count, content.Length));
            file.AddRange(content);
        }

        return WorkbookText.Read([.. file], places);
    }

    private static byte[] Cell(string text, bool isWide = false) => [.. Two(text.Length), (byte)(isWide ? 1 : 0), .. (isWide ? Encoding.Unicode : Encoding.Latin1).GetBytes(text)];

    private static byte[] Formula(params byte[][] steps)
    {
        byte[] all = [.. steps.SelectMany(s => s)];
        return [.. new byte[20], .. Two(all.Length), .. all];
    }

    private static byte[] Text(string text) => [0x17, (byte)text.Length, 0, .. Encoding.Latin1.GetBytes(text)];

    private static byte[] Call(int function, int arguments) => [0x42, (byte)arguments, .. Two(function)];

    private static string[] Lines(WorkbookText text) => text.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries);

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

    [Fact]
    public void StepsOfAFormula_ArePutTogether()
    {
        const int hyperlink = 359;
        const int concatenate = 336;
        byte[] join = [0x08];
        byte[] cell = [0x44, 0, 0, 0, 0];
        byte[] lower = [0x41, .. Two(112)];

        var one = Read((6, Formula(Text(Link), Call(hyperlink, 1))));
        Assert.Equal([Link], Lines(one));
        Assert.False(one.HidesSite);
        Assert.Contains($"{Link}B", one.Misread);

        Assert.Equal([Link], Lines(Read((6, Formula(Text("https://sign-"), Text("in.example/a"), join, Call(hyperlink, 1))))));
        Assert.Equal([Link], Lines(Read((6, Formula(Text("https://"), Text("sign-in.example"), Text("/a"), Call(concatenate, 3), Call(hyperlink, 1))))));
        Assert.Equal([Link, "Open"], Lines(Read((6, Formula(Text(Link), Text("Open"), Call(hyperlink, 2))))));
        Assert.Equal((0, true), Hidden(Text("https://sign-"), cell, join, Call(hyperlink, 1)));
        Assert.Equal((1, true), Hidden(Text("https://"), Text("SIGN-IN.EXAMPLE"), lower, join, Call(hyperlink, 1)));
        Assert.Equal((1, false), Hidden(Text($"{Link}/"), cell, join, Call(hyperlink, 1)));

        static (int, bool) Hidden(params byte[][] steps)
        {
            var text = Read((6, Formula(steps)));
            return (Lines(text).Length, text.HidesSite);
        }
    }

    /// <summary>Behind each text is the length of the next one, and 66 is a "B".</summary>
    [Fact]
    public void TextsOfCells_EndWhereTheyEnd()
    {
        var text = Read((SharedStrings, [.. new byte[8], .. Cell(Link), .. Cell(new string('x', 66)), .. Cell("www.garden.example", isWide: true)]));

        Assert.Equal([Link, "www.garden.example"], Lines(text));
        Assert.Contains($"{Link}B", text.Misread);
    }

    /// <summary>Excel splits the list wherever a record is full, and says again how wide the characters are.</summary>
    [Fact]
    public void TextThatGoesOnInTheNextRecord_IsRead()
    {
        byte[] first = [.. new byte[8], .. Two(Link.Length), 0, .. Encoding.Latin1.GetBytes(Link[..10])];
        byte[] second = [1, .. Encoding.Unicode.GetBytes(Link[10..]), .. Cell("b.example")];

        Assert.Equal([Link, "b.example"], Lines(Read((SharedStrings, first), (Continue, second))));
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
            Read((0x809, [0, (byte)random.Next(5, 7)]), (6, [.. new byte[20], .. Two(random.Next(0, 100)), .. noise]), (SharedStrings, noise), (Continue, noise), (0x4BC, noise), (0x221, noise));
        }

        // Each step puts everything together again
        Read((6, Formula([.. Enumerable.Range(0, 9_000).SelectMany(_ => new[] { Text("a"), [(byte)0x08] })])));
        TimeLimit.Check(elapsed, seconds: 10);
    }
}
