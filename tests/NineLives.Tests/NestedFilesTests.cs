using System.IO.Compression;
using System.Text;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Something in something in something, tens of thousands of times. Code that calls itself for each level uses up the stack,
/// which ends the whole process, so a failure here is one of the test run and not of a single test.
/// </summary>
public sealed class NestedFilesTests
{
    private const int Levels = 20_000;
    private const int SmallStack = 256 * 1024;

    private static string Nest(string open, string inner, string close) =>
        new StringBuilder().Insert(0, open, Levels).Append(inner).Insert(open.Length * Levels + inner.Length, close, Levels).ToString();

    private static byte[] Office(string name, string content)
    {
        var file = new MemoryStream();
        using (var zip = new ZipArchive(file, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (entry, text) in new[] { ("[Content_Types].xml", "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>"), (name, content) })
            {
                using var writer = new StreamWriter(zip.CreateEntry(entry).Open());
                writer.Write(text);
            }
        }

        return file.ToArray();
    }

    public static TheoryData<string, string> Texts => new()
    {
        { "a.html", $"<html>{Nest("<div>", "x", "</div>")}</html>" },
        { "a.html", $"<html><a href=https://a.example/>{Nest("<b hidden>", "x", "</b>")}</a></html>" },
        { "a.svg", $"<svg xmlns=\"http://www.w3.org/2000/svg\">{Nest("<g>", "x", "</g>")}</svg>" },
        { "a.library-ms", Nest("<a>", "https://a.example/", "</a>") },
        { "a.wsf", Nest("<job>", "x", "</job>") },
        { "a.rtf", $"{{\\rtf1{Nest("{", "x", "}")}}}" },
        { "a.rtf", $"{{\\rtf1{Nest("{\\object\\objemb{\\*\\objdata ", "00", "}}")}}}" },
        { "a.pdf", $"%PDF-1.7\n1 0 obj\n<</Type/Catalog/OpenAction {Nest("[", "1", "]")}>>\nendobj\ntrailer<</Root 1 0 R>>\n%%EOF" },
        { "a.pdf", $"%PDF-1.7\n1 0 obj\n<</Type/Catalog/OpenAction {Nest("<</Next ", "null", ">>")}>>\nendobj\ntrailer<</Root 1 0 R>>\n%%EOF" },
        { "a.ps1", Nest("$(\"", "x", "\")") },
        { "a.js", Nest("(", "'a'+'b'", ")") },
        { "a.ics", Nest("BEGIN:VCALENDAR\r\n", "SUMMARY:x\r\n", "END:VCALENDAR\r\n") },
        { "a.eml", $"From: a@b.example\r\nSubject: {Nest("(", "x", ")")}\r\n\r\nx" },
        { "a.eml", $"MIME-Version: 1.0\r\n{Nest("Subject: x\r\nFrom: a@b.example\r\nContent-Type: message/rfc822\r\n\r\n", "x", string.Empty)}" },
        { "a.eml", $"From: a@b.example\r\nMIME-Version: 1.0\r\n{Nest("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n", "x", string.Empty)}" },
        { "a.eml", $"From: \"dhl{Nest("my", "x", string.Empty)}\" <a@b.example>\r\n\r\nx" }
    };

    [Theory]
    [MemberData(nameof(Texts), DisableDiscoveryEnumeration = true)]
    public void Text_IsReadWithASmallStack(string name, string content) => Analyze(name, Encoding.UTF8.GetBytes(content));

    [Theory]
    [InlineData("word/document.xml", "<w:p>", "</w:p>")]
    [InlineData("word/document.xml", "<w:fldSimple w:instr=\"a\">", "</w:fldSimple>")]
    [InlineData("word/_rels/document.xml.rels", "<Relationships>", "</Relationships>")]
    [InlineData("content.xml", "<text:p>", "</text:p>")]
    public void OfficeFile_IsReadWithASmallStack(string part, string open, string close) => Analyze("a.docx", Office(part, Nest(open, "x", close)));

    private static void Analyze(string name, byte[] content)
    {
        var errors = new List<Exception>();
        var isDone = false;
        var thread = new Thread(
            () =>
            {
                new StaticArtifactAnalyzer(new IocExtractor(), errors.Add).Analyze(name, content);
                isDone = true;
            },
            SmallStack);
        thread.Start();
        thread.Join();

        Assert.True(isDone);
        Assert.Empty(errors);
    }
}
