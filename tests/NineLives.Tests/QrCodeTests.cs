using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>The samples were made with other programs (segno, Pillow, reportlab, img2pdf and python-docx).</summary>
public sealed class QrCodeTests
{
    private const string Link = "https://portal.garden-club.example/login?id=7Gh2kLp";
    private static readonly StaticArtifactAnalyzer Analyzer = new(new IocExtractor());

    /// <summary>Every size and level has a layout of its own.</summary>
    [Fact]
    public void Codes_OfAllSizesAndLevels_AreRead()
    {
        var codes = Read(Sample("qr-sizes.png"));

        Assert.Equal(
            ["g1H", "garden 13H", "garden 14L", "garden 17M", "garden 21Q", "garden 26H", "garden 27M", "garden 2L", "garden 32L", "garden 36Q", "garden 3Q", "garden 40M", "garden 5H", "garden 6M", "garden 7L", "garden 9Q"],
            codes.Select(c => c.Split(' ') is [var name, var size, ..] ? $"{name} {size}" : c).Select(c => c.TrimEnd('g')).Order(StringComparer.Ordinal));
        Assert.All(codes, c => Assert.True(c == "g1H" || c[(c.LastIndexOf(' ') + 1)..].All(ch => ch is 'g' or 'H' or 'L' or 'M' or 'Q' || char.IsAsciiDigit(ch))));
    }

    /// <summary>As a mail program, a printer or the camera of a phone makes them.</summary>
    [Theory]
    [InlineData("qr-steps.jpg")]
    [InlineData("qr-print.jpg")]
    [InlineData("qr-photo.jpg")]
    [InlineData("qr-second-frame.gif")]
    [InlineData("qr-round.png")]
    [InlineData("qr-interlaced.png")]
    [InlineData("qr-dark.bmp")]
    public void Code_InAnyPicture_IsALinkOfTheFile(string sample)
    {
        var result = Analyzer.Analyze(sample, Sample(sample));

        Assert.Equal([Link], result.QrCodes);
        Assert.Contains(result.CarvedIocs, i => i is { Type: IocType.Url, Value: Link });
        Assert.Contains("A QR code opens hxxps://portal[.]garden-club[.]example/login?id=7Gh2kLp.", result.Findings);
        Assert.True(StaticArtifactAnalyzer.IsAboutItsLinks(result));
    }

    [Theory]
    [InlineData("qr-picture.pdf", ThreatVerdict.Benign)]
    [InlineData("qr-drawn.pdf", ThreatVerdict.Benign)]
    [InlineData("qr-only.pdf", ThreatVerdict.Unknown)]
    [InlineData("qr-picture.docx", ThreatVerdict.Benign)]
    public void Code_InADocument_IsALinkOfTheFile(string sample, ThreatVerdict verdict)
    {
        var result = Analyzer.Analyze(sample, Sample(sample));

        Assert.Equal((verdict, Link), (result.Verdict, Assert.Single(result.QrCodes!)));
        Assert.Contains(result.CarvedIocs, i => i is { Type: IocType.Url, Value: Link });
    }

    /// <summary>Attackers know that filters read pictures, so they put the code together from something else.</summary>
    [Theory]
    [InlineData("attached")]
    [InlineData("in the page")]
    [InlineData("letters")]
    [InlineData("dark letters")]
    [InlineData("letters in plain text")]
    [InlineData("cells")]
    [InlineData("long cells")]
    public void EmailThatAsksToScanACode_IsJudgedByIt(string form)
    {
        const string text = "Dear colleague, your access expires today. Scan the QR code with your phone to keep it.";
        var picture = Sample("qr-interlaced.png");
        var modules = Modules(picture);
        var email = form switch
        {
            "attached" => $"Content-Type: multipart/related; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>{text}</p><img src=\"cid:a\">\r\n--b\r\nContent-Type: image/png; name=\"image001.png\"\r\nContent-ID: <a>\r\nContent-Transfer-Encoding: base64\r\n\r\n{Convert.ToBase64String(picture)}\r\n--b--\r\n",
            "in the page" => $"Content-Type: text/html\r\n\r\n<p>{text}</p><img src=\"data:image/png;base64,{Convert.ToBase64String(picture)}\">",
            "letters" => $"Content-Type: text/html; charset=utf-8\r\n\r\n<p>{text}</p><div>{string.Join("<br>", Letters(modules)).Replace(" ", "&nbsp;", StringComparison.Ordinal)}</div>",
            "dark letters" => $"Content-Type: text/html; charset=utf-8\r\n\r\n<p>{text}</p><pre>{string.Join('\n', modules.Select(row => string.Concat(row.Select(m => m ? "  " : "&#9608;&#9608;"))))}</pre>",
            "letters in plain text" => $"Content-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n\r\n{string.Join("\r\n", Letters(modules))}\r\n",
            "cells" => $"Content-Type: text/html\r\n\r\n<p>{text}</p><table>{string.Concat(modules.Select(row => $"<tr>{string.Concat(row.Select(m => $"<td width=\"4\" height=\"4\" bgcolor=\"{(m ? "#000" : "#ffffff")}\"></td>"))}</tr>"))}</table>",
            _ => $"Content-Type: text/html\r\n\r\n<p>{text}</p><table>{string.Concat(modules.Select(row => $"<tr>{string.Concat(Runs(row).Select(r => $"<td colspan='{r.Length}' style='height:3px;background-color:{(r.IsDark ? "rgb(0, 0, 0)" : "white")}'></td>"))}</tr>"))}</table>"
        };

        var result = Analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes($"From: IT <it@flowers.example>\r\nTo: ana@contoso.example\r\nSubject: Access\r\nMIME-Version: 1.0\r\n{email}"));

        Assert.Equal(["NL-MAIL-007", "NL-MAIL-016"], result.MatchedRules.Select(r => r.RuleId));
        Assert.Equal(ThreatVerdict.Suspicious, result.Verdict);
        Assert.Contains(result.CarvedIocs, i => i is { Type: IocType.Url, Value: Link });
        Assert.DoesNotContain(result.Findings, f => f.Contains("none was found", StringComparison.Ordinal));
    }

    /// <summary>A shop shows the way to its own app, and an invoice how to pay it.</summary>
    [Fact]
    public void CodeForTheSiteOfTheSender_IsNothingUnusual()
    {
        var email = $"From: Garden <news@garden-club.example>\r\nTo: ana@contoso.example\r\nSubject: Plan\r\nContent-Type: text/html\r\n\r\n<p>{string.Concat(Enumerable.Repeat("The plan of the club for this week. ", 20))}</p><img src=\"data:image/png;base64,{Convert.ToBase64String(Sample("qr-interlaced.png"))}\">";

        var result = Analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes(email));

        Assert.Empty(result.MatchedRules);
        Assert.Equal([Link], result.QrCodes);
    }

    /// <summary>A part of the picture is enough for the part of the code that repairs itself, and nothing else may happen.</summary>
    [Theory]
    [InlineData("qr-steps.jpg")]
    [InlineData("qr-print.jpg")]
    [InlineData("qr-photo.jpg")]
    [InlineData("qr-second-frame.gif")]
    [InlineData("qr-interlaced.png")]
    [InlineData("qr-dark.bmp")]
    [InlineData("qr-picture.pdf")]
    public void DamagedPicture_IsReadAsFarAsPossible(string sample)
    {
        var file = Sample(sample);
        for (var length = 1; length < file.Length; length += Math.Max(1, file.Length / 60))
        {
            var damaged = file.ToArray();
            damaged[length] ^= 0x55;

            Assert.DoesNotContain(Analyzer.Analyze(sample, file[..length]).Findings, f => f.StartsWith(StaticArtifactAnalyzer.StoppedFinding, StringComparison.Ordinal));
            Assert.DoesNotContain(Analyzer.Analyze(sample, damaged).Findings, f => f.StartsWith(StaticArtifactAnalyzer.StoppedFinding, StringComparison.Ordinal));
        }

        Assert.Equal([Link], Analyzer.Analyze(sample, file[..^4]).QrCodes ?? []);
    }

    /// <summary>A few bytes can claim to be a picture of any size, and a pattern can look like thousands of codes.</summary>
    [Fact]
    public void PictureThatCostsTooMuch_IsPassedOver()
    {
        var huge = Sample("qr-interlaced.png");
        (huge[16], huge[20]) = (0x7F, 0x7F);
        Assert.Empty(Read(huge));

        // The corner of a code, again and again
        const int side = 1200;
        var corners = new Picture(side, side, new byte[side * side]);
        for (var i = 0; i < corners.Gray.Length; i++)
        {
            var (row, column) = (i / side / 2 % 9, i % side / 2 % 9);
            var frame = Math.Max(Math.Abs(row - 3), Math.Abs(column - 3));
            corners.Gray[i] = row > 6 || column > 6 || frame == 2 ? (byte)255 : (byte)0;
        }

        var clock = TimeLimit.Start();
        Assert.Empty(QrCode.Read(corners, () => false));
        TimeLimit.Check(clock, 5);
    }

    private static List<string> Read(byte[] picture) => StaticArtifactAnalyzer.ReadCodes(picture, new AnalysisBudget());

    private static byte[] Sample(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Samples", name));

    /// <summary>The light and dark squares of the sample, which are three pixels wide.</summary>
    private static bool[][] Modules(byte[] sample)
    {
        var picture = Assert.Single(Picture.Read(sample, _ => true));
        return [.. Enumerable.Range(0, picture.Height / 3).Select(y => Enumerable.Range(0, picture.Width / 3).Select(x => picture.Gray[(((y * 3) + 1) * picture.Width) + (x * 3) + 1] < 128).ToArray())];
    }

    /// <summary>Two rows in each line, as programs for the command line draw them.</summary>
    private static IEnumerable<string> Letters(bool[][] modules) => modules.Chunk(2).Select(rows => string.Concat(rows[0].Select((upper, x) => (upper, rows.Length > 1 && rows[1][x]) switch
    {
        (true, true) => '█',
        (true, false) => '▀',
        (false, true) => '▄',
        _ => ' '
    })));

    private static IEnumerable<(bool IsDark, int Length)> Runs(bool[] row)
    {
        for (int start = 0, end; start < row.Length; start = end)
        {
            for (end = start; end < row.Length && row[end] == row[start]; end++)
            {
            }

            yield return (row[start], end - start);
        }
    }
}
