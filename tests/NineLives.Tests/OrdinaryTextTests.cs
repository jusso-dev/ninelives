using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Invoices, notices of banks, sign-in codes, invitations and newsletters have the same words as a fraud. The texts are made up,
/// most of them by somebody who did not know the rules. Whoever changes a rule for words sees here what it costs.
/// </summary>
public sealed class OrdinaryTextTests
{
    /// <summary>These do tell their reader to open the window for commands, or to paste something into it.</summary>
    private static readonly string[] AboutCommands = ["install", "it_dev_cli"];

    [Theory]
    [InlineData("text")]
    [InlineData("html")]
    [InlineData("docx")]
    public void OrdinaryBusinessText_IsBenign(string form)
    {
        using var samples = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Samples", "ordinary-business-texts.json")));
        var texts = samples.RootElement.EnumerateObject().ToDictionary(text => text.Name, text => text.Value.EnumerateArray().Select(part => part.GetString()!).ToArray());
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]);

        var flagged = texts.Where(text => !AboutCommands.Contains(text.Key))
            .Select(text => (text.Key, Result: analyzer.Analyze(form == "docx" ? "a.docx" : "a.eml", form == "docx" ? Document(text.Value) : Email(text.Value, form == "html"))))
            .Where(text => text.Result.Verdict != ThreatVerdict.Benign)
            .Select(text => $"{text.Key}: {string.Join(' ', text.Result.Findings.Skip(form == "docx" ? 0 : 1))}").ToList();

        Assert.True(texts.Count > 150);
        Assert.Empty(flagged);
    }

    private static byte[] Email(string[] text, bool isPage) => Encoding.UTF8.GetBytes(
        $"From: Garden <office@garden.example>\r\nTo: tom@contoso.com\r\nSubject: =?utf-8?B?{Convert.ToBase64String(Encoding.UTF8.GetBytes(text[0]))}?=\r\nMIME-Version: 1.0\r\nContent-Type: text/{(isPage ? "html" : "plain")}; charset=utf-8\r\n\r\n" +
        (isPage ? $"<html><body>{string.Concat(text.Select(t => $"<p>{WebUtility.HtmlEncode(t)}</p>\r\n"))}</body></html>" : string.Join("\r\n\r\n", text)));

    private static byte[] Document(string[] text)
    {
        using var file = new MemoryStream();
        using (var zip = new ZipArchive(file, ZipArchiveMode.Create, leaveOpen: true))
        {
            Add("[Content_Types].xml", "<Types/>");
            Add("word/document.xml", $"<w:document xmlns:w='w'>{string.Concat(text.Select(t => $"<w:p><w:r><w:t>{WebUtility.HtmlEncode(t)}</w:t></w:r></w:p>"))}</w:document>");

            void Add(string name, string content)
            {
                using var part = zip.CreateEntry(name).Open();
                part.Write(Encoding.UTF8.GetBytes(content));
            }
        }

        return file.ToArray();
    }
}
