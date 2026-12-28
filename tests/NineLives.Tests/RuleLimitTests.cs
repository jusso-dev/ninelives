using System.Globalization;
using System.Net;
using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Sentinel;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Where rules begin and end. Each of these conditions was once switched off without any test noticing.
/// </summary>
public sealed class RuleLimitTests
{
    private const string Other = "https://portal.garden-club.example/evil";
    private const string PasswordForm = "<form action='/in'><input type=password name=p></form>";
    private const string Redirect = "<script>location.href='" + Other + "'</script>";
    private static readonly string Long = string.Concat(Enumerable.Repeat("<p>We meet on Tuesday and look at the roses. </p>", 20));

    private static readonly StaticArtifactAnalyzer Analyzer = new(new IocExtractor(), ownDomains: ["contoso.com"]);

    private static PageEvidence Page(string body, string address = "https://start.garden-shop.example/plan") =>
        PageInspector.Inspect($"<html><head><title>Plan</title></head><body>{body.Replace("LONG", Long, StringComparison.Ordinal).Replace("DEEP", string.Concat(Enumerable.Repeat("a{", 60)) + new string('}', 60), StringComparison.Ordinal)}</body></html>", new Uri(address));

    /// <summary>In a page with a text of its own, only a frame that covers it is what a visitor sees.</summary>
    [Theory]
    [InlineData("LONG<iframe src='OTHER' width=1000 height=700></iframe>", true)]
    [InlineData("LONG<iframe src='OTHER' style='width:100dvw;height:100dvh'></iframe>", true)]
    [InlineData("LONG<frameset><frame src='OTHER'></frameset>", true)]
    [InlineData("LONG<style>@media screen { iframe { width: 100%; height: 100vh } }</style><iframe src='OTHER'></iframe>", true)]
    [InlineData("LONG<style>iframe { width: 100%; height: 100vh; &:hover { color: red } }</style><iframe src='OTHER'></iframe>", true)]
    [InlineData("LONG<style>.a { iframe { width: 100%; /* } */ height: 100vh</style><iframe src='OTHER'></iframe>", true)]
    [InlineData("LONG<style>a::before{content:\"/*\"} b::before{content:'}'} iframe{width:100%;height:100vh}</style><iframe src='OTHER'></iframe>", true)]
    [InlineData("LONG<style>DEEP iframe{width:100%;height:100vh}</style><iframe src='OTHER'></iframe>", true)]
    [InlineData("LONG<style>@media print { iframe { width: 100%; height: 100vh } }</style><iframe src='OTHER'></iframe>", false)]
    [InlineData("LONG<style>iframe { color: red } .other { width: 100%; height: 100vh }</style><iframe src='OTHER'></iframe>", false)]
    [InlineData("LONG<iframe src='OTHER' width='100%' height=300></iframe>", false)]
    [InlineData("LONG<iframe src='OTHER' width=300 height='100%'></iframe>", false)]
    [InlineData("LONG<iframe src='OTHER' width='100%' height='100%' hidden></iframe>", false)]
    [InlineData("LONG<style>.other{width:100%;height:100vh}</style><iframe class=mine src='OTHER'></iframe>", false)]
    [InlineData("LONG<style>iframe</style><iframe src='OTHER'></iframe>", false)]
    [InlineData("LONG<iframe src='https://www.garden-shop.example/a' width='100%' height='100%'></iframe>", false)]
    [InlineData("LONG<iframe src='https://www.paypal.com/' width='100%' height='100%'></iframe>", false)]
    [InlineData("LONG<iframe src='about:blank' width='100%' height='100%'></iframe>", false)]
    // Next to nothing else on the page, a small one counts as well, but not one that nobody sees, and no script
    [InlineData("<iframe src='OTHER' width=300 height=200></iframe>", true)]
    [InlineData("<iframe src='OTHER' width=600 height=1></iframe>", false)]
    [InlineData("<iframe src='OTHER' width=1 height=600></iframe>", false)]
    [InlineData("<div id=app></div><script src='OTHER'></script>", false)]
    [InlineData(PasswordForm + "<iframe src='OTHER' width=300 height=200></iframe>", false)]
    public void FrameThatCoversThePage_IsFollowed(string body, bool isFollowed)
    {
        var page = Page(body.Replace("OTHER", Other, StringComparison.Ordinal));

        Assert.Equal(isFollowed ? Other : null, page.RefreshTarget);
        Assert.Equal(isFollowed, page.Findings.Any(f => f.Contains("another site in a frame, 'portal.garden-club.example'", StringComparison.Ordinal)));
    }

    /// <summary>The styles are read once, however many frames there are, and a text in them ends with its line.</summary>
    [Fact]
    public void StylesFullOfQuotationMarks_AreReadQuickly()
    {
        var html = $"<style>a{{{string.Concat(Enumerable.Repeat("\\\"", 45_000))}\n}} iframe{{width:100%;height:100vh}}</style>{string.Concat(Enumerable.Repeat("<iframe src='https://a.example/' width=1 height=1></iframe>", 500))}";

        var elapsed = TimeLimit.Start();
        PageInspector.Inspect(html, new Uri("https://start.garden-shop.example/plan"));
        TimeLimit.Check(elapsed, seconds: 3);
    }

    [Theory]
    [InlineData("width='100%' height='100%'", true)]
    [InlineData("width=300 height=200", false)]
    public void SeveralFramesThatCoverThePage_LeaveAGap(string size, bool hasGap) =>
        Assert.Equal(hasGap, Page($"LONG<iframe src='https://a.garden-club.example/' {size}></iframe><iframe src='{Other}' {size}></iframe>").Findings.Any(f => f.Contains("several frames", StringComparison.Ordinal)));

    [Theory]
    [InlineData("LONG<meta http-equiv=refresh content='0;url=OTHER'>", true)]
    [InlineData("<meta name=description content='0;url=OTHER'>", false)]
    [InlineData(PasswordForm + "<meta http-equiv=refresh content='0;url=OTHER'>", true)]
    public void OnlyARefresh_SendsTheVisitorOn(string body, bool isFollowed) =>
        Assert.Equal(isFollowed ? Other : null, Page(body.Replace("OTHER", Other, StringComparison.Ordinal)).RefreshTarget);

    /// <summary>The form is the evidence. A script behind it may only run after the visitor has filled it in.</summary>
    [Fact]
    public void PageWithAPasswordField_IsNotLeftForTheAddressInItsScript()
    {
        static bool NamesScript(PageEvidence page) => page.Findings.Any(f => f.Contains("can send its visitor on", StringComparison.Ordinal));

        var both = Page(PasswordForm + Redirect);

        Assert.Equal((null, true), (both.RefreshTarget, NamesScript(both)));
        Assert.False(NamesScript(Page(PasswordForm)));
        Assert.Equal((Other, false), (Page(Redirect).RefreshTarget, NamesScript(Page(Redirect))));
    }

    /// <summary>Said of an attached page, which has no other purpose. Sites do this all the time.</summary>
    [Theory]
    [InlineData("file:///C:/a.html", Redirect, true)]
    [InlineData("https://start.garden-shop.example/plan", Redirect, false)]
    [InlineData("file:///C:/a.html", "LONG" + Redirect, false)]
    [InlineData("file:///C:/a.html", PasswordForm + "<meta http-equiv=refresh content='0;url=" + Other + "'>", false)]
    [InlineData("file:///C:/a.html", "<meta http-equiv=refresh content='0;url=mailto:ana@garden-club.example'>", false)]
    public void AttachedPageThatOnlySendsOn_IsNamed(string address, string body, bool isNamed) =>
        Assert.Equal(isNamed, Page(body, address).Findings.Any(f => f.StartsWith(PageInspector.OnlySendsOn, StringComparison.Ordinal)));

    /// <summary>As the standard for HTML says, which is what browsers do.</summary>
    [Theory]
    [InlineData("5;url=/a", "/a")]
    [InlineData("5,/a", "/a")]
    [InlineData("5 /a", "/a")]
    [InlineData("5 ; URL = '/a'", "/a")]
    [InlineData(";url=/a", "/a")]
    [InlineData("5;urls/a", "urls/a")]
    [InlineData("5;xyz=/a", "xyz=/a")]
    [InlineData("5", null)]
    [InlineData("5;", null)]
    [InlineData("5 ", null)]
    [InlineData("5url=/a", null)]
    [InlineData("url=/a", null)]
    [InlineData("", null)]
    public void Refresh_IsReadAsInABrowser(string content, string? target) => Assert.Equal(target, PageInspector.ReadRefresh(content)?.Target);

    private static Task<PhishingInspectionResult> InspectAsync(Func<HttpResponseMessage> answer) =>
        new PhishingInspector(new SsrfGuard((_, _) => Task.FromResult<IPAddress[]>([IPAddress.Parse("93.184.216.34")])), (_, _) => new Handler(answer), new StaticArtifactAnalyzer(new IocExtractor()))
            .InspectAsync("https://start.garden-shop.example/plan");

    private sealed class Handler(Func<HttpResponseMessage> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Task.FromResult(answer());
    }

    private sealed class BrokenStream() : MemoryStream("<title>Sign in</title>"u8.ToArray())
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            Position == Length ? throw new IOException("The connection was closed.") : base.ReadAsync(buffer, cancellationToken);
    }

    [Theory]
    [InlineData("31; url=/news", ThreatVerdict.Benign)]
    [InlineData("31; url=" + Other, ThreatVerdict.Unknown)]
    public async Task SlowRefreshInAHeader_IsOnlyAGapWhenItLeavesTheSite(string refresh, ThreatVerdict verdict)
    {
        var result = await InspectAsync(() =>
        {
            var answer = new HttpResponseMessage { Content = new StringContent($"<title>Garden</title>{Long}", Encoding.UTF8, "text/html") };
            answer.Headers.TryAddWithoutValidation("Refresh", refresh);
            return answer;
        });

        Assert.Equal(verdict, result.Verdict);
    }

    /// <summary>Whatever comes with an error, the result says that the page itself was not seen.</summary>
    [Fact]
    public async Task ErrorThatIsNoPageOrBreaksOff_IsStillReportedAsTheError()
    {
        const string signIn = "<title>Sign in to your account</title><form action='https://collect.other.example/p'><input type=password name=p></form>";
        var data = await InspectAsync(() => new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent(signIn, Encoding.UTF8, "application/json") });
        var broken = await InspectAsync(() => new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StreamContent(new BrokenStream()) { Headers = { ContentType = new("text/html") } } });

        Assert.All([data, broken], r =>
        {
            Assert.Equal((ThreatVerdict.Unknown, 404), (r.Verdict, r.HttpStatusCode));
            Assert.Contains(r.Findings, f => f.Contains("HTTP 404", StringComparison.Ordinal));
        });
    }

    private static string Text(string from, string checks, string body, string headers = "") =>
        $"{(checks.Length > 0 ? $"Authentication-Results: mx.contoso.com; {checks}\r\n" : string.Empty)}From: {from}\r\nTo: tom@contoso.com\r\nSubject: Plan\r\n{headers}\r\n{body}\r\n";

    private static StaticArtifactAnalysisResult Email(string from, string checks, string body = "Hello Tom, please have a look.", string headers = "") =>
        Analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes(Text(from, checks, body, headers)));

    /// <summary>The result for an email that somebody outside has attached to theirs.</summary>
    private static StaticArtifactAnalysisResult Attached(string from, string checks, string body = "Hello Tom, please have a look.", string headers = "") =>
        Assert.Single(Email("a@flowers.example.org", "dmarc=pass header.from=flowers.example.org", $"--b\r\nContent-Type: text/plain\r\n\r\nLook at this\r\n--b\r\nContent-Type: message/rfc822\r\n\r\n{Text(from, checks, body, headers)}\r\n--b--", "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n").Attachments!);

    private static bool Says(StaticArtifactAnalysisResult result, string words) => result.Findings.Any(f => f.Contains(words, StringComparison.Ordinal));

    [Theory]
    [InlineData("spf=pass smtp.mailfrom=garden.example.org; dkim=none; dmarc=none; compauth=fail reason=001", "Email_Sender_Forged")]
    [InlineData("spf=fail smtp.mailfrom=garden.example.org; dkim=none; dmarc=none", "Email_Sender_Not_Confirmed")]
    [InlineData("spf=softfail smtp.mailfrom=garden.example.org; dkim=none; dmarc=none", "Email_Sender_Not_Confirmed")]
    [InlineData("spf=fail smtp.mailfrom=garden.example.org; dkim=pass header.d=garden.example.org; dmarc=none", null)]
    [InlineData("spf=neutral smtp.mailfrom=garden.example.org; dkim=none; dmarc=none", null)]
    public void FailedCheckOfTheSender_IsNamed(string checks, string? rule) =>
        Assert.Equal(rule, Email("Ana <ana@garden.example.org>", checks).MatchedRules.SingleOrDefault(r => r.RuleId == "NL-MAIL-001")?.RuleName);

    /// <summary>Whoever attaches an email can write that a gateway vouches for it.</summary>
    [Fact]
    public void GatewayInAnAttachedEmail_VouchesForNobody()
    {
        const string checks = "spf=fail smtp.mailfrom=garden.example.org; dkim=fail; dmarc=fail header.from=garden.example.org; compauth=pass reason=130";

        Assert.DoesNotContain(Email("ana@garden.example.org", checks).MatchedRules, r => r.RuleId == "NL-MAIL-001");
        Assert.Contains(Attached("ana@garden.example.org", checks).MatchedRules, r => r.RuleId == "NL-MAIL-001");
    }

    [Theory]
    [InlineData("spf=pass smtp.mailfrom=garden.example.org; dkim=none; dmarc=none", true)]
    [InlineData("spf=fail smtp.mailfrom=contoso.com; dkim=none; dmarc=fail header.from=contoso.com", false)]
    [InlineData("spf=pass smtp.mailfrom=garden.example.org; dkim=none; dmarc=none; compauth=fail reason=001", false)]
    public void AddressOfAColleague_IsOnlyDoubtedWhenItIsNotCalledForgedAnyway(string checks, bool isDoubted) =>
        Assert.Equal(isDoubted, Says(Email("ana@contoso.com", checks), "is an address of the recipient's own organisation"));

    [Theory]
    [InlineData("service@paypal.com", "dmarc=pass header.from=paypal.com", false)]
    [InlineData("service@paypal.com", "", true)]
    [InlineData("ana@garden.example.org", "dmarc=pass header.from=garden.example.org", true)]
    public void AnswersThatGoElsewhere_AreNamedUnlessAKnownCompanyWants(string from, string checks, bool isNamed)
    {
        const string headers = "Reply-To: desk@flowers.example.net\r\n";

        Assert.Equal(isNamed, Email(from, checks, headers: headers).MatchedRules.Any(r => r.RuleId == "NL-MAIL-004"));
        Assert.Equal(isNamed, Attached(from, checks, headers: headers).MatchedRules.Any(r => r.RuleId == "NL-MAIL-004"));
    }

    [Theory]
    [InlineData("Contoso IT Support <noreply@booking.com>", "dmarc=pass header.from=booking.com", false)]
    [InlineData("Contoso IT Support <noreply@booking.com>", "", true)]
    [InlineData("Contoso IT Support <contoso.it@gmail.com>", "dmarc=pass header.from=gmail.com", true)]
    public void NameOfTheOrganisation_IsOnlyBelievedOfAConfirmedCompany(string from, string checks, bool isDoubted) =>
        Assert.Equal(isDoubted, Says(Email(from, checks), "with the name of your organisation"));

    [Fact]
    public void ServiceThatNamesAPersonWithoutAnAddress_WritesInNobodysName() =>
        Assert.False(Says(Email("Ana via Garden Docs <noreply@garden.example.org>", "dmarc=pass header.from=garden.example.org"), "writes in the name of"));

    /// <summary>Colleagues write about bank accounts and bills, and an attached email of theirs is no fraud either.</summary>
    [Fact]
    public void WhatColleaguesWriteAboutMoney_IsNoLure()
    {
        const string bank = "Our bank details have changed. BSB 062-000, account number 1234 5678";
        const string call = "Your subscription was renewed and $399.99 will be charged. If you did not authorize this, call +1 (808) 555-0142.";
        const string ours = "dmarc=pass header.from=contoso.com";

        Assert.Contains(Attached("accounts@fabrikam.net", "", bank).MatchedRules, r => r.RuleId == "NL-MAIL-014");
        Assert.DoesNotContain(Attached("ana@contoso.com", "", bank).MatchedRules, r => r.RuleId == "NL-MAIL-014");
        Assert.True(Says(Email("accounts@fabrikam.net", "", call), "announces a payment"));
        Assert.False(Says(Email("ana@contoso.com", ours, call), "announces a payment"));
        Assert.False(Says(Attached("ana@contoso.com", "", call), "announces a payment"));
    }

    [Fact]
    public void PrivateMailboxThatAnnouncesAPayment_IsNamedOnceAndOnlyWhenItWantsACall()
    {
        var lure = Email("billing.dept@gmail.com", "", "Your subscription was renewed for $499.99. If you did not authorize this, call +1 (808) 555-0142 for a refund.");
        var bill = Email("ana.gardens@gmail.com", "", "Your subscription was renewed for $49.99. Thank you. For questions about roses, call +1 (808) 555-0142.");

        Assert.Equal((true, false), (lure.MatchedRules.Any(r => r.RuleId == "NL-MAIL-013"), Says(lure, "announces a payment")));
        Assert.DoesNotContain(bill.MatchedRules, r => r.RuleId == "NL-MAIL-013");
    }

    [Theory]
    [InlineData("<p>Please scan the QR code with your phone.</p><img src='cid:a'>", true)]
    [InlineData("<p>Please scan the QR code with your phone.</p>", false)]
    public void RequestToScan_NeedsSomethingToScan(string body, bool isNamed) =>
        Assert.Equal(isNamed, Email("ana@garden.example.org", "", body, "MIME-Version: 1.0\r\nContent-Type: text/html\r\n").MatchedRules.Any(r => r.RuleId == "NL-MAIL-007"));

    /// <summary>Anyone can write "domain=" into an address. It only says something in a link of Mimecast.</summary>
    [Theory]
    [InlineData("https://collect.sign-in.example.net/a?domain=contoso.com", "High", false)]
    [InlineData("https://protect.mimecast.com/s/abc?domain=contoso.com", "Medium", true)]
    public void DomainInAnAddress_IsOnlyBelievedOfMimecast(string target, string severity, bool isUnclear)
    {
        var result = Email("ana@garden.example.org", "", $"<a href='{target}'>https://portal.contoso.com/login</a>", "MIME-Version: 1.0\r\nContent-Type: text/html\r\n");

        Assert.Equal((severity, isUnclear), (Assert.Single(result.MatchedRules, r => r.RuleId == "NL-MAIL-003").Severity, Says(result, "Mimecast has replaced a link")));
    }

    /// <summary>Cyrillic letters look like others in many honest names. Here, the link opens the very site that it names.</summary>
    [Fact]
    public void SiteWithCyrillicLetters_IsNotTakenForAnother()
    {
        const string site = "\u0441\u043E\u0441\u043E\u0440\u043E.example";
        var target = $"https://{new IdnMapping().GetAscii(site)}/";

        Assert.DoesNotContain(Email("ana@garden.example.org", "", $"<a href='{target}'>https://{site}/</a>", "MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n").MatchedRules, r => r.RuleId == "NL-MAIL-003");
    }

    [Theory]
    [InlineData("Content-Type: text/html\r\nContent-Location: https://garden.example.org/a.html\r\n\r\n<p>Roses</p>", 0, true)]
    [InlineData("Content-Type: text/plain; name=note.txt\r\nContent-Disposition: inline; filename=note.txt\r\n\r\nRoses", 1, true)]
    [InlineData("Content-Type: text/plain; name=note.txt\r\nContent-Disposition: attachment; filename=note.txt\r\n\r\nRoses", 1, false)]
    public void PartOfAnEmail_IsTextOrFileOrBoth(string part, int files, bool isText)
    {
        var email = Email("ana@garden.example.org", "", $"--b\r\nContent-Type: text/plain\r\n\r\nHello\r\n--b\r\n{part}\r\n--b--", "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n");

        Assert.Equal((files, isText), (email.Attachments?.Count ?? 0, email.Email!.Text!.Contains("Roses", StringComparison.Ordinal)));
    }

    /// <summary>Files that break off, or are not what their name says.</summary>
    [Theory]
    [InlineData("a.eml", "\r\n\r\n\r\n")]
    [InlineData("a.mbox", "\r\n\r\n\r\n")]
    [InlineData("a.emlx", "99999\nFrom: ana@garden.example.org\nTo: tom@contoso.com\nSubject: Plan\n\nHello")]
    [InlineData("a.uue", "Hello Tom, the plan for Tuesday is ready.")]
    public void FileWithoutWhatItsNamePromises_IsReadAsItIs(string name, string content)
    {
        var result = Analyzer.Analyze(name, Encoding.UTF8.GetBytes(content));

        Assert.NotEqual(ArchiveFiles.Uuencoded, result.DetectedFileType);
        Assert.NotEqual(ArchiveFiles.Mailbox, result.DetectedFileType);
        Assert.DoesNotContain(result.MatchedRules, r => r.Severity == "High");
    }

    [Fact]
    public void MailboxWithAMarkOfTheCharacterSet_IsReadAsAMailbox()
    {
        const string one = "From a@b Mon Dec 28 09:00:00 2026\nFrom: ana@garden.example.org\nTo: tom@contoso.com\nSubject: Plan\n\nHello\n\n";

        Assert.Equal(2, Analyzer.Analyze("Inbox", Encoding.UTF8.GetBytes($"\uFEFF{one}{one}")).Attachments!.Count);
    }

    [Theory]
    [InlineData(50, false)]
    [InlineData(51, true)]
    public void MoreFilesInATextThanAreRead_LeaveAGap(int count, bool hasGap)
    {
        // "Cat" in this format
        var text = string.Concat(Enumerable.Range(0, count).Select(i => $"begin 644 {i}.txt\n#0V%T\n`\nend\n"));

        Assert.Equal(hasGap, Says(Analyzer.Analyze("a.uue", Encoding.ASCII.GetBytes(text)), AnalysisGap.Marker));
    }

    [Fact]
    public void AddressOfAPerson_IsNoLinkToShorten() => Assert.Equal("tom@evil.sbs", SentLink.Of("tom@evil.sbs"));

    [Fact]
    public void LongListsInAComment_SayHowManyAreMissing()
    {
        var at = new DateTimeOffset(2026, 12, 28, 9, 0, 0, TimeSpan.Zero);
        var found = new InvestigationCase(
            "CASE-1", "Phish", "Manual", null, null, null, null, null, "High", CaseStatus.Open, "a", at, at, 90, ThreatVerdict.Malicious, "raw", [], [], [], null, [])
        {
            DefenderBlocks = [.. Enumerable.Range(1, 30).Select(i => new DefenderIndicatorBlock($"https://evil.sbs/{i}", IocType.Url, true, "1", "Block", at.AddDays(30), "ana@contoso.com", at))]
        };

        var comment = SentinelSoarClient.BuildIncidentCommentMarkdown(found, null);
        var listed = comment.Split('\n').Count(line => line.Contains("evil[.]sbs/", StringComparison.Ordinal));

        Assert.InRange(listed, 1, 29);
        Assert.Contains($"...and {30 - listed} more in the case", comment, StringComparison.Ordinal);
        Assert.DoesNotContain("#### Why", comment, StringComparison.Ordinal);
        Assert.DoesNotContain("more in the case", SentinelSoarClient.BuildIncidentCommentMarkdown(found with { DefenderBlocks = [found.DefenderBlocks![0]] }, null), StringComparison.Ordinal);
    }
}
