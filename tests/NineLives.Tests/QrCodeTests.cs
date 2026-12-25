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
    [InlineData("qr-fax.pdf", ThreatVerdict.Benign)]
    [InlineData("qr-inline.pdf", ThreatVerdict.Benign)]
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
    [InlineData("cells with classes")]
    [InlineData("light cells in a dark table")]
    [InlineData("a table for each row")]
    [InlineData("boxes")]
    [InlineData("shadows")]
    [InlineData("letters of two colors")]
    [InlineData("blanks on two colors")]
    [InlineData("quoted letters")]
    [InlineData("drawing in the page")]
    [InlineData("drawing as a file")]
    [InlineData("RTF letter")]
    public void EmailThatAsksToScanACode_IsJudgedByIt(string form)
    {
        const string text = "Dear colleague, your access expires today. Scan the QR code with your phone to keep it.";
        var picture = Sample("qr-interlaced.png");
        var modules = Modules(picture);
        var svg = $"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"200\" height=\"200\"><path stroke=\"#000\" d=\"{string.Concat(modules.SelectMany((row, y) => row.Select((m, x) => m ? $"M{x} {y}.5h1" : string.Empty)))}\"/></svg>";
        string Page(string drawing) => $"Content-Type: text/html; charset=utf-8\r\n\r\n<p>{text}</p>{drawing}";
        string Attached(string name, string type, byte[] content) =>
            $"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>{text}</p>\r\n--b\r\nContent-Type: {type}; name=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{Convert.ToBase64String(content)}\r\n--b--\r\n";
        string Rows(Func<bool[], string> draw) => string.Concat(modules.Select(draw));
        var email = form switch
        {
            "cells with classes" => Page($"<style>td {{ width: 4px }} .a, .b {{ height: 4px }} .b {{ background-color: #123 }}</style><table>{Rows(row => $"<tr>{string.Concat(row.Select(m => m ? "<td class=\"b\" width=4>" : "<td class=\"a\" width=4>"))}</tr>")}</table>"),
            "light cells in a dark table" => Page($"<table bgcolor=navy>{Rows(row => $"<tr>{string.Concat(row.Select(m => m ? "<td width=4 height=4></td>" : "<td width=4 height=4 bgcolor=#fff></td>"))}</tr>")}</table>"),
            "a table for each row" => Page(Rows(row => $"<table><tr>{string.Concat(row.Select(m => $"<td width=4 height=4 bgcolor={(m ? "#000" : "#fff")}></td>"))}</tr></table>")),
            "boxes" => Page(Rows(row => $"<div>{string.Concat(row.Select(m => $"<span style='display:inline-block;width:4px;height:4px;background:{(m ? "black" : "white")}'></span>"))}</div>")),
            "shadows" => Page($"<div style='width:4px;height:4px;box-shadow:{string.Join(',', modules.SelectMany((row, y) => row.Select((m, x) => m ? $"{x * 4}px {y * 4}px 0 #000" : string.Empty)).Where(p => p.Length > 0))}'></div>"),
            "letters of two colors" => Page(Rows(row => $"{string.Concat(row.Select(m => $"<font color={(m ? "black" : "white")}>██</font>"))}<br>")),
            "blanks on two colors" => Page(Rows(row => $"{string.Concat(row.Select(m => $"<span style='background:{(m ? "#000" : "#fff")}'>&nbsp;&nbsp;</span>"))}<br>")),
            "quoted letters" => $"Content-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n\r\n{string.Join("\r\n", Letters(modules).Select(line => $"> {line}"))}\r\n",
            "drawing in the page" => Page(svg),
            "drawing as a file" => Attached("code.svg", "image/svg+xml", Encoding.UTF8.GetBytes(svg)),
            "RTF letter" => Attached("letter.rtf", "application/rtf", Encoding.ASCII.GetBytes($"{{\\rtf1\\ansi See below.\\par{{\\pict\\pngblip\\picw123\\pich123\\picwgoal1845 {Convert.ToHexString(picture).ToLowerInvariant()}}}}}")),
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

    /// <summary>What was drawn in a PDF file with outlines, lines or in parts.</summary>
    [Theory]
    [InlineData("outlines")]
    [InlineData("lines")]
    [InlineData("parts")]
    [InlineData("small squares")]
    [InlineData("light on a dark square")]
    public void Code_DrawnInAPdf_IsRead(string form)
    {
        var modules = Modules(Sample("qr-interlaced.png"));
        var rows = modules.Select((row, y) => form switch
        {
            "outlines" => string.Concat(row.Select((m, x) => m ? $"{x} {y} m {x + 1} {y} l {x + 1} {y + 1} l {x} {y + 1} l h\n" : string.Empty)),
            "lines" => string.Concat(row.Select((m, x) => m ? $"{x} {y}.5 m {x + 1} {y}.5 l\n" : string.Empty)),
            "small squares" => string.Concat(row.Select((m, x) => m ? $"{x}.15 {y}.15 0.7 0.7 re\n" : string.Empty)),
            "light on a dark square" => $"{(y == 0 ? $"0 g -4 -4 {row.Length + 8} {modules.Length + 8} re f 1 g\n" : string.Empty)}{string.Concat(row.Select((m, x) => m ? string.Empty : $"{x} {y} 1 1 re\n"))}",
            _ => $"0 g {string.Concat(row.Select((m, x) => m ? $"{x} {y} 1 1 re f\n" : string.Empty))}"
        }).ToList();
        var pages = form == "parts" ? rows.Chunk(6).Select(part => string.Concat(part)) : [$"q 3 0 0 3 100 100 cm {string.Concat(rows)}{(form == "lines" ? "S" : "f")} Q"];
        var pdf = $"%PDF-1.4\n1 0 obj\n<< /Type /Page /Resources << /Font << /F 9 0 R >> >> >>\nendobj\n{string.Concat(pages.Select((page, i) => $"{i + 2} 0 obj\n<< /Length {page.Length} >>\nstream\n{page}\nendstream\nendobj\n"))}%%EOF";

        Assert.Equal([Link], Analyzer.Analyze("a.pdf", Encoding.ASCII.GetBytes(pdf)).QrCodes);
    }

    /// <summary>A page can have more lines of a table than edges of a code.</summary>
    [Theory]
    [InlineData("below a table")]
    [InlineData("below a table, in one shape")]
    [InlineData("below letters that are shapes")]
    public void Code_NextToOtherDrawings_IsRead(string form)
    {
        var modules = Modules(Sample("qr-interlaced.png"));
        string At(double x, double y, double width, double height) => string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{x:0.###} {y:0.###} {width:0.###} {height:0.###} re ");
        const double size = 2.13;
        var code = string.Concat(modules.SelectMany((row, y) => row.Select((m, x) => m ? At(80 + (x * size), 80 + (y * size), size, size) + (form.EndsWith("shape") ? string.Empty : "f\n") : string.Empty)));
        var other = form.Contains("letters")
            ? string.Concat(Enumerable.Range(0, 400).Select(i => $"{40 + (i % 50 * 9)} {400 + (i / 50 * 14)} m {43 + (i % 50 * 9)} {409 + (i / 50 * 14)} l {46 + (i % 50 * 9)} {400 + (i / 50 * 14)} l {43 + (i % 50 * 9)} {402 + (i / 50 * 14)} l h f\n"))
            : string.Concat(Enumerable.Range(0, 13).SelectMany(y => Enumerable.Range(0, 21).Select(x => $"{At(40 + (x * 20), 400 + (y * 15), 20, 0.5)}f\n{At(40 + (x * 20), 400 + (y * 15), 0.5, 15)}f\n")));
        var page = $"0 g {other}{code}{(form.EndsWith("shape") ? "f" : string.Empty)}";

        Assert.Equal([Link], Analyzer.Analyze("a.pdf", Encoding.ASCII.GetBytes($"%PDF-1.4\n1 0 obj\n<< /Type /Page /Resources << /Font << /F 9 0 R >> >> >>\nendobj\n2 0 obj\n<< /Length {page.Length} >>\nstream\n{page}\nendstream\nendobj\n%%EOF")).QrCodes);
    }

    /// <summary>
    /// One picture can show a harmless code to the filter and another one to the reader. What is there but cannot be read must
    /// not look harmless.
    /// </summary>
    [Theory]
    [InlineData("stretched", true)]
    [InlineData("light on dark next to a harmless one", true)]
    [InlineData("left half", false)]
    [InlineData("upper half", false)]
    [InlineData("damaged", false)]
    public void CodeThatIsHardToRead_IsReadOrNamed(string form, bool isRead)
    {
        var modules = Modules(Sample("qr-interlaced.png"));
        var picture = form switch
        {
            "stretched" => Bitmap(modules, 9, 3),
            "light on dark next to a harmless one" => Bitmap([.. modules.Select(row => row.Concat(new bool[4]).Concat(Enumerable.Repeat(true, 4)).Concat(row.Reverse().Select(m => !m)).Concat(Enumerable.Repeat(true, 4)).ToArray())], 3, 3),
            "left half" => Bitmap([.. modules.Select(row => row[..(row.Length / 2)])], 4, 4),
            "upper half" => Bitmap(modules[..(modules.Length / 2)], 4, 4),
            _ => Bitmap([.. modules.Select((row, y) => row.Select((m, x) => m ^ (y > 14 && x > 14 && (x * y) % 3 == 0)).ToArray())], 4, 4)
        };

        var result = Analyzer.Analyze("a.bmp", picture);

        Assert.Equal((isRead ? ThreatVerdict.Benign : ThreatVerdict.Unknown, isRead), (result.Verdict, result.QrCodes is [Link]));
        Assert.Equal(!isRead, result.Findings.Any(f => f.Contains("shows parts of a QR code", StringComparison.Ordinal) && AnalysisGap.IsIn(f)));
    }

    /// <summary>A picture that is not read is no harmless one, but an icon or a file that only begins like a picture shows no code.</summary>
    [Theory]
    [InlineData("a.webp", "RIFF\0\0\0\0WEBPVP8 ", true)]
    [InlineData("a.tif", "II*\0\b\0\0\0", true)]
    [InlineData("a.png", "\u0089PNG\r\n\u001A\n\0\0\0\rIHDR\0\0\u00FF\u00FF\0\0\u00FF\u00FF\b\0\0\0\0", true)]
    [InlineData("a.gif", "GIF89a\u0001\0\u0001\0\0\0\0", false)]
    [InlineData("a.jpg", "\u00FF\u00D8\u00FF\u00E0\0\u0010JFIF", false)]
    [InlineData("a.ico", "\0\0\u0001\0\u0001\0\u0010\u0010\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", false)]
    public void PictureThatIsNotRead_IsNotCalledBenign(string name, string content, bool isGap) =>
        Assert.Equal(isGap ? ThreatVerdict.Unknown : ThreatVerdict.Benign, Analyzer.Analyze(name, Encoding.Latin1.GetBytes(content)).Verdict);

    /// <summary>A phone does more than open pages.</summary>
    [Theory]
    [InlineData("sgnl://linkdevice?uuid=a&pub_key=b", "adds another device to an account", null)]
    [InlineData("tg://login?token=abc", "adds another device to an account", null)]
    [InlineData("tel:+61255501234", "do something else than open a page", null)]
    [InlineData("WIFI:S:Garden;T:WPA;P:flowers;;", "do something else than open a page", null)]
    [InlineData("intent://garden-club.org/a#Intent;scheme=https;package=org.example;end", "opens hxxps://garden-club[.]org/a", "https://garden-club.org/a")]
    [InlineData("MEBKM:TITLE:Plan;URL:https\\://garden-club.org/a;;", "opens hxxps://garden-club[.]org/a", "https://garden-club.org/a")]
    [InlineData("www.garden-club.org/a", "opens hxxps://www[.]garden-club[.]org/a", "https://www.garden-club.org/a")]
    [InlineData("otpauth://totp/Garden?secret=ABC", "which is no link", null)]
    [InlineData("BCD\n002\n1\nSCT\n\nGarden Club", "which is no link", null)]
    [InlineData("TICKET-0815", "which is no link", null)]
    public void WhatACodeDoes_IsSaid(string code, string expected, string? link)
    {
        Assert.Contains(expected, Assert.Single(Analyzer.DescribeCodes([code])), StringComparison.Ordinal);
        Assert.Equal(link is null ? [] : [link], Analyzer.LinksOf(code));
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

    /// <summary>The sender decides who is named as the recipient, and that can be somebody at the site behind the code.</summary>
    [Fact]
    public void RecipientAtTheSiteOfTheCode_DoesNotExcuseIt()
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]);
        var email = $"From: IT <it@flowers.example>\r\nTo: a@garden-club.example\r\nSubject: Plan\r\nContent-Type: text/html\r\n\r\n<p>Hello</p><img src=\"data:image/png;base64,{Convert.ToBase64String(Sample("qr-interlaced.png"))}\">";

        Assert.Contains(analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes(email)).MatchedRules, r => r.RuleId == "NL-MAIL-016");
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

        // One header, and then the beginning of a scan without anything in it, again and again
        byte[] scan = [0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0];
        byte[] jpeg = [0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 0x17, 0x70, 0x17, 0x70, 1, 1, 0x11, 0, .. Enumerable.Repeat(scan, 5000).SelectMany(b => b)];
        var pictureClock = TimeLimit.Start();
        Read(jpeg);
        TimeLimit.Check(pictureClock, 5);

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
        Assert.Equal((0, true), (QrCode.Read(corners, () => false) is var codes ? codes.Texts.Count : -1, codes.IsUnclear));
        TimeLimit.Check(clock, 5);
    }

    /// <summary>What a sender puts in front of a code must not make the reader stop before it without saying so.</summary>
    [Theory]
    [InlineData("150 drawings", true)]
    [InlineData("300 drawings", false)]
    [InlineData("1000 tables", true)]
    [InlineData("a shape with 400,001 points", false)]
    [InlineData("600 open elements", true)]
    [InlineData("shadows in a class", true)]
    [InlineData("a shadow far away", true)]
    [InlineData("a square far away", true)]
    [InlineData("a comment that is over at once", true)]
    [InlineData("white in the attribute", true)]
    [InlineData("black in the last class", true)]
    [InlineData("blanks in front of each line", true)]
    [InlineData("500 lines of one letter", true)]
    [InlineData("a text of 300,000 letters", true)]
    public void CodeBehindOtherThings_IsReadOrNamed(string before, bool isRead)
    {
        var modules = Modules(Sample("qr-interlaced.png"));
        var letters = string.Join("<br>", Letters(modules)).Replace(" ", "&nbsp;", StringComparison.Ordinal);
        string Many(int count, string text) => string.Concat(Enumerable.Repeat(text, count));
        string Shadows() => string.Join(',', modules.SelectMany((row, y) => row.Select((m, x) => m ? $"{x * 4}px {y * 4}px 0 #000" : string.Empty)).Where(p => p.Length > 0));
        string Boxes(Func<bool, string> attributes) => string.Concat(modules.Select(row => $"<div>{string.Concat(row.Select(m => $"<i {attributes(m)}></i>"))}</div>"));
        string Squares() => string.Concat(modules.SelectMany((row, y) => row.Select((m, x) => m ? $"<rect x='{x}' y='{y}' width='1' height='1'/>" : string.Empty)));
        var page = before switch
        {
            "a shadow far away" => $"<b style='box-shadow:{Shadows()},99999px 5px 0 #000'></b>",
            "a square far away" => $"<svg><rect x='90000' y='0' width='1' height='1'/>{Squares()}</svg>",
            "a comment that is over at once" => $"<!-->{Boxes(m => $"style='width:4px;height:4px;background:{(m ? "black" : "white")}'")}",
            "white in the attribute" => $"<table>{string.Concat(modules.Select(row => $"<tr>{string.Concat(row.Select(m => $"<td bgcolor=#fff style='background:url(a.png) no-repeat;background-color:{(m ? "#000" : "#fff")}'></td>"))}</tr>"))}</table>",
            "black in the last class" => $"<style>.w {{ width:4px; height:4px; background-color:white }} {string.Join(',', Enumerable.Range(0, 200).Select(i => $".n{i}"))}, .d {{ background: #000 }}</style>{Boxes(m => $"class='w a b c e f g h i j k{(m ? " d" : string.Empty)}'")}",
            "blanks in front of each line" => $"<pre>{string.Join('\n', Letters(modules).Select(line => new string(' ', 380) + line))}</pre>",
            "500 lines of one letter" => $"<pre>{Many(370, "█\n")}{string.Join('\n', Letters(modules))}</pre>",
            "a text of 300,000 letters" => $"<p>{Many(60_000, "word ")}</p><pre>{string.Join('\n', Letters(modules))}</pre>",
            "150 drawings" or "300 drawings" => $"{Many(before.StartsWith('1') ? 150 : 300, $"{Many(11, "██████████<br>")}or<br>")}<br>{letters}",
            "1000 tables" => $"{Many(1000, "<table><tr><td>a</td></tr></table>")}<table>{string.Concat(modules.Select(row => $"<tr>{string.Concat(row.Select(m => $"<td bgcolor={(m ? "#000" : "#fff")}></td>"))}</tr>"))}</table>",
            "600 open elements" => $"{Many(600, "<span>")}{string.Concat(modules.Select(row => $"<div>{string.Concat(row.Select(m => $"<i style='width:4px;height:4px;background:{(m ? "black" : "white")}'></i>"))}</div>"))}",
            "shadows in a class" => $"<style>@media screen {{ .c {{ box-shadow: {string.Join(',', modules.SelectMany((row, y) => row.Select((m, x) => m ? $"{x * 4}px {y * 4}px 0 #000" : string.Empty)).Where(p => p.Length > 0))} }} }}</style><b class=c></b>",
            _ => $"<svg><path fill=white d='M0 0L{Many(400_001, "0 0 ")}'/>{Squares()}</svg>"
        };

        var result = Analyzer.Analyze("a.html", Encoding.UTF8.GetBytes($"<html><meta charset=utf-8><p>Hello</p>{page}</html>"));

        Assert.Equal((isRead, !isRead), (result.QrCodes is [Link], result.Findings.Any(f => f.Contains("larger or has more frames than is read", StringComparison.Ordinal) && AnalysisGap.IsIn(f))));
    }

    /// <summary>A few kilobytes can ask for hours of drawing.</summary>
    [Theory]
    [InlineData("shadows of 400 paragraphs")]
    [InlineData("long style of 2500 paragraphs")]
    [InlineData("a line of quotation marks")]
    [InlineData("a wide fax")]
    [InlineData("a shape with long edges")]
    [InlineData("cells on top of each other")]
    [InlineData("a long color")]
    [InlineData("small pictures without an end")]
    [InlineData("millions of shadows")]
    public void DrawingThatCostsTooMuch_IsGivenUp(string form)
    {
        static string Many(int count, string text) => string.Concat(Enumerable.Repeat(text, count));
        static byte[] Pdf(string dictionary, byte[] data)
        {
            using var packed = new MemoryStream();
            using (var zlib = new System.IO.Compression.ZLibStream(packed, System.IO.Compression.CompressionLevel.Fastest, leaveOpen: true))
            {
                zlib.Write(data);
            }

            return [.. Encoding.ASCII.GetBytes($"%PDF-1.4\n1 0 obj\n<< /Type /Page /Resources << /Font << /F 9 0 R >> >> >>\nendobj\n2 0 obj\n<< {dictionary} /Length {packed.Length} >>\nstream\n"), .. packed.ToArray(), .. "\nendstream\nendobj\n%%EOF"u8];
        }

        const int width = 100_000;
        var (name, content) = form switch
        {
            "shadows of 400 paragraphs" => ("a.html", Encoding.ASCII.GetBytes($"<html><style>.a{{box-shadow:{string.Join(',', Enumerable.Range(0, 120).Select(i => i == 119 ? "740 740" : $"{i} {i % 9}"))}{Many(100, "     ")}}}</style>{Many(400, "<p class=a>")}")),
            "long style of 2500 paragraphs" => ("a.html", Encoding.ASCII.GetBytes($"<html><style>{Many(500, $".a{{{Many(240, "a:b;")}}}")}</style>{Many(2500, "<p class='a a a a a a a a a a'>")}")),
            "a line of quotation marks" => ("a.html", Encoding.UTF8.GetBytes($"<html><meta charset=utf-8>█<br>{new string('>', 1_000_000)}")),

            // One white and one black pixel in turn, and then the same in every row
            "a wide fax" => ("a.pdf", Pdf($"/Subtype /Image /Width {width} /Height 100 /BitsPerComponent 1 /Filter [/FlateDecode /CCITTFaxDecode] /DecodeParms [null << /K -1 /Columns {width} /Rows 100 >>]",
                [.. Enumerable.Repeat((byte[])[0x23, 0xA2, 0x3A], width / 4).SelectMany(b => b), .. Enumerable.Repeat((byte)0xFF, width / 8 * 100)])),
            "a long color" => ("a.html", Encoding.ASCII.GetBytes($"<html><style>.a{{background:1{new string('A', 1_000_000)}}}</style><table bgcolor={new string('A', 1_000_000)}><tr>{Many(100_000, "<td>")}</table>{Many(50_000, "<p class=a>")}")),
            "small pictures without an end" => ("a.pdf", Pdf("/Filter /FlateDecode", [.. Encoding.ASCII.GetBytes(Many(2000, "BI /W 30 /H 30 /BPC 8 ID abc ")), .. new byte[8_000_000]])),
            "millions of shadows" => ("a.html", Encoding.ASCII.GetBytes($"<html><p style='box-shadow:{Many(2_000_000, "0 0,")}1 0'>")),
            "a shape with long edges" => ("a.pdf", Pdf("/Filter /FlateDecode", Encoding.ASCII.GetBytes($"0 g {string.Concat(Enumerable.Range(0, 100).Select(i => $"{i * 7} 0 1 1 re f\n"))}0 0 m {string.Concat(Enumerable.Range(0, 100_000).Select(i => $"{i % 700} {(i % 2 == 0 ? 700 : 0)} l "))}f"))),
            _ => ("a.html", Encoding.ASCII.GetBytes($"<html><table>{Many(200, "<tr><td width=1 height=1 bgcolor=#000></td></tr>")}{Many(50_000, "<tr height=0><td width=700 height=700 bgcolor=#000></td></tr>")}</table>"))
        };
        var (clock, before) = (TimeLimit.Start(), GC.GetAllocatedBytesForCurrentThread());

        Analyzer.Analyze(name, content);

        TimeLimit.Check(clock, 5);
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 700_000_000);
    }

    private static List<string> Read(byte[] picture) => StaticArtifactAnalyzer.ReadCodes(picture, new AnalysisBudget());

    private static byte[] Sample(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Samples", name));

    private static byte[] Bitmap(bool[][] modules, int width, int height)
    {
        var (columns, rows) = (modules[0].Length * width, modules.Length * height);
        var rowLength = (columns + 3) / 4 * 4;
        const int start = 14 + 40 + (256 * 4);
        var file = new byte[start + (rowLength * rows)];
        "BM"u8.CopyTo(file);
        foreach (var (at, value) in new[] { (2, file.Length), (10, start), (14, 40), (18, columns), (22, -rows), (26, 1 | (8 << 16)) })
        {
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(at), value);
        }

        for (var i = 0; i < 256; i++)
        {
            file.AsSpan(54 + (i * 4), 3).Fill((byte)i);
        }

        for (var y = 0; y < rows; y++)
        {
            for (var x = 0; x < columns; x++)
            {
                file[start + (y * rowLength) + x] = modules[y / height][x / width] ? (byte)0 : (byte)255;
            }
        }

        return file;
    }

    /// <summary>The light and dark squares of the sample, which are three pixels wide.</summary>
    private static bool[][] Modules(byte[] sample)
    {
        var picture = Picture.Read(sample, _ => true, out _)[0];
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
