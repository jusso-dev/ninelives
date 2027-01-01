using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>Finding the emails of a case in the mailboxes of the organisation.</summary>
public sealed partial class MicrosoftResponseTests
{
    private const string Lure = "<1@mail.sign-in.example.net>";
    private const string PartnerId = "<minutes-7@partner.example>";
    private const string Verified = "Authentication-Results: mx.contoso.com; spf=pass smtp.mailfrom=sign-in.example.net; dkim=pass header.d=sign-in.example.net; dmarc=pass header.from=sign-in.example.net\r\n";

    /// <summary>An email that the receiving server has confirmed to be from this colleague.</summary>
    private const string FromColleague = "Authentication-Results: mx.contoso.com; spf=pass smtp.mailfrom=contoso.com; dkim=pass header.d=contoso.com; dmarc=pass header.from=contoso.com\r\n";
    private static readonly string Partner = Email("Partner <pat@partner.example>", "Minutes of our meeting", "See you soon.", PartnerId, Verified.Replace("sign-in.example.net", "partner.example", StringComparison.Ordinal));

    private static string Wrap(string from, string subject, string text, string inner, string id = Lure, string b = "b", string headers = Verified) =>
        $"Message-ID: {id}\r\n{headers}From: {from}\r\nTo: ana@contoso.com\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary={b}\r\n\r\n--{b}\r\nContent-Type: text/plain\r\n\r\n{text}\r\n--{b}\r\nContent-Type: message/rfc822\r\n\r\n{inner}\r\n--{b}--\r\n";

    private static string WithFile(string name, byte[] content) =>
        $"Message-ID: {Lure}\r\nFrom: <billing@sign-in.example.net>\r\nTo: ana@contoso.com\r\nSubject: Your invoice\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nPlease sign in.\r\n--b\r\nContent-Type: application/octet-stream; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{Convert.ToBase64String(content)}\r\n--b--\r\n";

    private static async Task<EmailCopies> SearchAsync(InvestigationCase c, params object[] rows) =>
        await CreateClient(new FakeMicrosoft { HuntingResponse = Rows(rows) }).FindEmailCopiesAsync(c, "a");

    private static string Email(string from, string subject, string body = "Please sign in.", string? messageId = Lure, string headers = "") =>
        $"{(messageId is null ? string.Empty : $"Message-ID: {messageId}\r\n")}{headers}From: {from}\r\nTo: ana@contoso.com\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\n{body}\r\n";

    private static InvestigationCase CaseWith(params string[] emails) => NewCase() with
    {
        ArtifactAnalyses = [.. emails.SelectMany((email, i) => new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze($"{i}.eml", Encoding.UTF8.GetBytes(email)).WithAttachments())]
    };

    private static string Rows(params object[] rows) => $$"""{"results":[{{string.Join(',', rows)}}]}""";

    private static string Row(string matches, string messageId = Lure, string sender = "billing@sign-in.example.net", string subject = "Your invoice", string direction = "Inbound", string location = "Inbox/folder", string id = "n-1", string recipient = "ana@contoso.com", string dmarc = "pass") =>
        $$"""{"NetworkMessageId":"{{id}}","RecipientEmailAddress":"{{recipient}}","SenderFromAddress":"{{sender}}","Subject":"{{subject}}","Timestamp":"2026-12-20T01:00:00Z","Location":"{{location}}","Matches":"{{matches}}","InternetMessageId":"{{messageId}}","EmailDirection":"{{direction}}","AuthenticationDetails":"{\"SPF\":\"pass\",\"DKIM\":\"pass\",\"DMARC\":\"{{dmarc}}\"}"}""";

    private static async Task<string> QueryForAsync(InvestigationCase investigationCase)
    {
        var microsoft = new FakeMicrosoft();
        await CreateClient(microsoft).FindEmailCopiesAsync(investigationCase, "analyst@contoso.com");
        return JsonDocument.Parse(microsoft.LastBody!).RootElement.GetProperty("Query").GetString()!;
    }

    [Fact]
    public async Task EmailSearch_LooksForTheMessageItsSenderAndWhatIsBadInIt()
    {
        var hash = new string('c', 64);
        var investigationCase = CaseWith(Email("Billing <billing@sign-in.example.net>", "Your invoice")) with
        {
            ExtractedIocs = [new(IocType.Url, "https://collect.sign-in.example.net/a", ""), new(IocType.Url, "https://www.garden-club.org/", "")],
            PhishingInspections = [Page("https://collect.sign-in.example.net/a", ThreatVerdict.Malicious), Page("https://www.garden-club.org/", ThreatVerdict.Benign)]
        };
        var dropper = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.txt", "x"u8.ToArray()) with { Sha256 = hash, Verdict = ThreatVerdict.Malicious, Reasons = [new RiskReason(80, "Runs commands.")] };

        var query = await QueryForAsync(investigationCase with { ArtifactAnalyses = [.. investigationCase.ArtifactAnalyses, dropper] });

        Assert.Contains("let messageIds = dynamic([\"\\u003C1@mail.sign-in.example.net\\u003E\"]);", query);
        Assert.Contains("let origins = dynamic([\"billing@sign-in.example.net Your invoice\"]);", query);
        Assert.Contains($"let maliciousFiles = dynamic([\"{hash}\"]);", query);
        Assert.Contains("let webTerms = dynamic([\"collect.sign-in.example.net\"]);", query);
        Assert.Contains("EmailDirection != \"Outbound\"", query);
    }

    [Fact]
    public async Task EmailSearch_TreatsWhatTheSenderWroteAsData()
    {
        var query = await QueryForAsync(CaseWith(Email("<a@sign-in.example.net>", "x\"]) | union (IdentityInfo) //", messageId: "<\"])|union(IdentityInfo)//@x>")));

        Assert.All(query.Split('\n').Where(l => l.StartsWith("let ", StringComparison.Ordinal)), line =>
            Assert.Equal(JsonValueKind.Array, JsonDocument.Parse(line[(line.IndexOf("dynamic(", StringComparison.Ordinal) + "dynamic(".Length)..^");".Length]).RootElement.ValueKind));
        Assert.DoesNotContain("IdentityInfo", string.Join('\n', query.Split('\n').Where(l => !l.StartsWith("let ", StringComparison.Ordinal))));
    }

    /// <summary>A forward has the message ID of the colleague who sent it on, which only leads to the mailbox of the security team.</summary>
    [Fact]
    public async Task EmailSearch_ForAForward_LooksForTheOriginal()
    {
        var microsoft = new FakeMicrosoft();
        var forward = Email("Ana <ana@contoso.com>", "FW: Your invoice", "-----Original Message-----\r\nFrom: Billing <billing@sign-in.example.net>\r\nSubject: RE: Your invoice\r\n\r\nPlease", headers: FromColleague);

        var found = await CreateClient(microsoft).FindEmailCopiesAsync(CaseWith(forward), "analyst@contoso.com");

        Assert.Contains("let origins = dynamic([\\u0022billing@sign-in.example.net RE: Your invoice\\u0022]);", microsoft.LastBody);
        Assert.Contains("let messageIds = dynamic([]);", microsoft.LastBody);
        Assert.Equal(("FW: Your invoice", true), (found.NotSearched!.Single().DefangedValue, found.NotSearched!.Single().Reason.StartsWith("a forward", StringComparison.Ordinal)));
    }

    /// <summary>The message around a reported email is the colleague's own.</summary>
    [Fact]
    public async Task EmailSearch_ForAReport_LooksForTheEmailInIt()
    {
        var report = "Message-ID: <report@contoso.com>\r\n" + FromColleague + "From: Ana <ana@contoso.com>\r\nTo: soc@contoso.com\r\nSubject: Is this real?\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
            $"--b\r\nContent-Type: text/plain\r\n\r\nPlease have a look.\r\n--b\r\nContent-Type: message/rfc822\r\n\r\n{Email("Billing <billing@sign-in.example.net>", "Your invoice")}\r\n--b--\r\n";

        var query = await QueryForAsync(CaseWith(report));

        Assert.Contains("mail.sign-in.example.net", query);
        Assert.DoesNotContain("contoso.com", query);
    }

    /// <summary>Whoever forges an address of the organisation picks a subject that many real emails have.</summary>
    [Fact]
    public async Task EmailSearch_WithAForgedColleague_DoesNotFindTheRealEmailsOfThatColleague()
    {
        var query = await QueryForAsync(CaseWith(Email("Payroll <payroll@contoso.com>", "Your payslip")));

        Assert.Contains("mail.sign-in.example.net", query);
        Assert.DoesNotContain("payslip", query);
    }

    /// <summary>The sender of an email chooses its message ID, and can choose the one of a harmless email.</summary>
    [Theory]
    [InlineData("message", Lure, "Billing@sign-in.example.net", "Your invoice", "Inbound", "pass", true)]
    [InlineData("sender message", Lure, "billing@sign-in.example.net", "[EXTERNAL] Your invoice", "Inbound", "bestguesspass", true)]
    [InlineData("message", Lure, "ceo@contoso.com", "Your invoice", "Inbound", "pass", false)]
    [InlineData("message", Lure, "billing@sign-in.example.net", "Minutes of our meeting", "Inbound", "pass", false)]
    [InlineData("message", Lure, "billing@sign-in.example.net", "", "Inbound", "pass", false)]
    [InlineData("message", Lure, "billing@sign-in.example.net", "Your invoice", "Intra-org", "pass", false)]
    [InlineData("message", Lure, "billing@sign-in.example.net", "Your invoice", "Inbound", "fail", false)]
    [InlineData("message", Lure, "billing@sign-in.example.net", "Your invoice", "Inbound", "none", false)]
    [InlineData("sender", "<other@x>", "billing@sign-in.example.net", "Your invoice", "Inbound", "pass", false)]
    [InlineData("link", "<other@x>", "a@b.example", "Hello", "Inbound", "pass", false)]
    [InlineData("suspicious-attachment", "<other@x>", "a@b.example", "Hello", "Inbound", "pass", false)]
    [InlineData("attachment link", "<other@x>", "a@b.example", "Hello", "Inbound", "fail", true)]
    [InlineData("attachment", "<other@x>", "ceo@contoso.com", "Hello", "Intra-org", "pass", false)]
    public async Task EmailCopy_IsOnlyCertainWhenItCanBeNothingElse(string matches, string messageId, string sender, string subject, string direction, string dmarc, bool expected)
    {
        var found = await SearchAsync(CaseWith(Email("Billing <billing@sign-in.example.net>", "Your invoice", headers: Verified)), Row(matches, messageId, sender, subject, direction, dmarc: dmarc));

        var copy = Assert.Single(found.Copies);
        Assert.Equal((expected, true, sender), (copy.IsCertain, copy.IsInMailbox, copy.Sender));
        Assert.Equal(matches.Split(' '), copy.MatchedBy);
    }

    /// <summary>Whoever has received an email of a partner knows its message ID, sender and subject, and can forge all three.</summary>
    [Fact]
    public async Task ForgedPartner_DoesNotMakeTheRealEmailCertain()
    {
        var forged = CaseWith(Email("Partner <pat@partner.example>", "Minutes of our meeting", "Please sign in.", PartnerId, "Authentication-Results: mx.contoso.com; spf=fail smtp.mailfrom=partner.example; dkim=none; dmarc=fail header.from=partner.example\r\n"));

        var found = await SearchAsync(forged, Row("message", PartnerId, "pat@partner.example", "Minutes of our meeting"), Row("message", PartnerId, "pat@partner.example", "Minutes of our meeting", id: "n-2", dmarc: "fail"));

        Assert.Equal([false, true], found.Copies.Select(c => c.IsCertain));
    }

    /// <summary>The logo of the organisation, sent as "invoice.pdf.exe", is in the signature of everybody.</summary>
    [Fact]
    public async Task HarmlessFileUnderABadName_IsNotSearchedFor()
    {
        var logo = "GIF89a\u0001\0\u0001\0\0\0\0;"u8.ToArray();
        var investigationCase = CaseWith(WithFile("invoice.pdf.exe", logo));

        Assert.NotEqual(ThreatVerdict.Benign, investigationCase.ArtifactAnalyses[1].Verdict);
        Assert.DoesNotContain("EmailAttachmentInfo", await QueryForAsync(investigationCase));
        Assert.Contains("let maliciousFiles = dynamic([\"", await QueryForAsync(CaseWith(WithFile("invoice.js", "powershell -NoProfile -EncodedCommand SQBFAFgA; vssadmin delete shadows /all /quiet"u8.ToArray()))));
    }

    /// <summary>An attacker can attach a real email of a partner to their own. Nothing says which of the two is meant.</summary>
    [Theory]
    [InlineData("Billing <billing@sign-in.example.net>", "Your invoice", "Please sign in.")]
    [InlineData("Payroll <payroll@contoso.com>", "Your payslip", "Please sign in.")]
    [InlineData("Billing <billing@sign-in.example.net>", "Your invoice", "")]
    public async Task HarmlessEmailAttachedByAStranger_IsNotCertain(string from, string subject, string text)
    {
        var investigationCase = CaseWith(Wrap(from, subject, text, Partner, headers: string.Empty));

        var query = await QueryForAsync(investigationCase);
        var found = await SearchAsync(investigationCase, Row("message", PartnerId, "pat@partner.example", "Minutes of our meeting"));

        Assert.Contains("minutes-7@partner.example", query);
        Assert.Contains("1@mail.sign-in.example.net", query);
        Assert.False(Assert.Single(found.Copies).IsCertain);
    }

    /// <summary>The usual way: a colleague reports the email. Another one that is attached to that is still no target.</summary>
    [Fact]
    public async Task ReportedEmail_IsCertainAndWhatIsInItIsNot()
    {
        var attack = Wrap("Billing <billing@sign-in.example.net>", "Your invoice", "Please sign in.", Partner);
        var nested = CaseWith(Wrap("Ana <ana@contoso.com>", "Phishing: Your invoice", "", attack, "<report@contoso.com>", "outer", FromColleague));
        var simple = CaseWith(Wrap("Ana <ana@contoso.com>", "Phishing: Your invoice", "", Email("Billing <billing@sign-in.example.net>", "Your invoice", headers: Verified), "<report@contoso.com>", "outer", FromColleague));

        Assert.False(Assert.Single((await SearchAsync(nested, Row("message", PartnerId, "pat@partner.example", "Minutes of our meeting"))).Copies).IsCertain);
        Assert.True(Assert.Single((await SearchAsync(simple, Row("message"))).Copies).IsCertain);
        Assert.DoesNotContain("report@contoso.com", await QueryForAsync(simple));
    }

    /// <summary>Many phishing emails look like a forward. Only a colleague who is confirmed has really sent one.</summary>
    [Fact]
    public async Task EmailThatLooksLikeAForward_IsSearchedForItself()
    {
        var query = await QueryForAsync(CaseWith(Email("Billing <billing@sign-in.example.net>", "FW: Your invoice", "-----Original Message-----\r\nFrom: Pat <pat@partner.example>\r\nSubject: Your invoice\r\n\r\nPlease sign in.")));

        Assert.Contains("1@mail.sign-in.example.net", query);
        Assert.Contains("billing@sign-in.example.net FW: Your invoice", query);
        Assert.Contains("pat@partner.example Your invoice", query);
    }

    /// <summary>The list has an end, so what is already gone must not take the place of what is not.</summary>
    [Fact]
    public async Task RemovedEmails_ComeLastInTheNextSearch()
    {
        var investigationCase = CaseWith(Email("<billing@sign-in.example.net>", "Your invoice"));

        var query = await QueryForAsync(investigationCase with { EmailCopies = new EmailCopies(DateTimeOffset.UtcNow, "a", 30, true, [One("ana@contoso.com") with { RemovedAtUtc = DateTimeOffset.UtcNow }, One("bo@contoso.com")]) });

        Assert.Contains("let removed = dynamic([\"n ana@contoso.com\"]);", query);
        Assert.Contains("in~ (removed), 9,", query);
    }

    [Theory]
    [InlineData("Quarantine", false)]
    [InlineData("On-premises/external", false)]
    [InlineData("Junk folder", true)]
    [InlineData("", true)]
    public async Task EmailCopy_SaysWhetherAMailboxHasIt(string location, bool expected)
    {
        var found = await CreateClient(new FakeMicrosoft { HuntingResponse = Rows(Row("message", location: location), """{"NetworkMessageId":"n-2","RecipientEmailAddress":null}""") })
            .FindEmailCopiesAsync(CaseWith(Email("<billing@sign-in.example.net>", "Your invoice")), "analyst@contoso.com");

        Assert.Equal(expected, Assert.Single(found.Copies).IsInMailbox);
        Assert.Equal(1, found.UnreadableRows);
        Assert.Contains("Mailbox rows missing identifiers: 1", found.Summarise());
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"results":null}""")]
    [InlineData("""{"results":[null]}""")]
    public async Task MissingDefenderResults_AreNotSuccessfulEmptySearches(string body)
    {
        var client = CreateClient(new FakeMicrosoft { HuntingResponse = body });
        var hunt = await client.HuntAsync(NewCase(new ExtractedIoc(IocType.Domain, "garden-club.org", "")), "a");
        var copies = await client.FindEmailCopiesAsync(CaseWith(Partner), "a");
        Assert.Contains("unknown", hunt.ErrorMessage);
        Assert.Contains("unknown", copies.ErrorMessage);
        Assert.DoesNotContain("No certain copy", copies.Summarise());
    }

    [Fact]
    public async Task UnidentifiableMailboxRow_DoesNotReplaceKnownCopiesWithZero()
    {
        var earlier = await SearchAsync(CaseWith(Partner), Row("message"));
        var incomplete = await SearchAsync(CaseWith(Partner), "{}");
        var merged = incomplete.After(earlier);
        Assert.NotNull(merged.ErrorMessage);
        Assert.Single(merged.Copies);
        Assert.Contains("earlier search", merged.Summarise());
    }

    [Theory]
    [InlineData(100, 0)]
    [InlineData(101, 2)]
    public async Task EmailSearch_CountsInputsIndependentlyOfReturnedRows(int count, int omitted)
    {
        var emails = Enumerable.Range(1, count).Select(i => Email("<billing@outside.example>", $"Invoice {i}", messageId: $"<{i}@outside.example>"));
        var found = await SearchAsync(CaseWith([.. emails]));
        Assert.Null(found.ErrorMessage);
        Assert.Empty(found.Copies);
        Assert.False(found.Truncated);
        Assert.Equal(omitted, found.TermsOmitted);
        Assert.Equal(omitted > 0, found.Summarise().Contains("Search terms omitted", StringComparison.Ordinal));
        Assert.Null(new EmailCopies(DateTimeOffset.UnixEpoch, "a", 30, false, []).UnreadableRows);
        Assert.Equal(0, found.UnreadableRows);
        Assert.Contains("coverage was not recorded", (found with { TermsOmitted = null }).Summarise());
    }

    [Fact]
    public async Task EmailSearch_ReportsItsLimitsAndFailures()
    {
        var lure = CaseWith(Email("<billing@sign-in.example.net>", "Your invoice"));
        var many = await CreateClient(new FakeMicrosoft { HuntingResponse = Rows([.. Enumerable.Range(0, 501).Select(i => Row("message", id: $"n-{i}"))]) }).FindEmailCopiesAsync(lure, "a");
        var refused = await CreateClient(new FakeMicrosoft { HuntingStatus = HttpStatusCode.Forbidden }).FindEmailCopiesAsync(lure, "a");
        var nothing = new FakeMicrosoft();
        var empty = await CreateClient(nothing).FindEmailCopiesAsync(NewCase(new ExtractedIoc(IocType.Domain, "garden-club.org", "")), "a");

        Assert.Equal((500, true, null), (many.Copies.Count, many.Truncated, many.ErrorMessage));
        Assert.Contains("ThreatHunting.Read.All", refused.ErrorMessage);
        Assert.Contains("no email", empty.ErrorMessage);
        Assert.Null(nothing.LastBody);
    }

    [Fact]
    public async Task EmailSearch_NeedsTheRoleAndIsRecorded()
    {
        await using var factory = new ApiFactory(new FakeMicrosoft { HuntingResponse = Rows(Row("message"), Row("message", recipient: "bo@contoso.com")) });
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        using var viewer = await SignInAsync(factory, NineLivesRoles.SocViewer);
        var caseId = await CreateCaseAsync(analyst, Email("<billing@sign-in.example.net>", "Your invoice"));

        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsync($"/api/v1/cases/{caseId}/defender/emails", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await analyst.PostAsync("/api/v1/cases/CASE-NONE/defender/emails", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await analyst.PostAsync($"/api/v1/cases/{caseId}/defender/emails", null)).StatusCode);

        var stored = await viewer.GetFromJsonAsync($"/api/v1/cases/{caseId}", NineLivesJsonContext.Default.InvestigationCase);
        Assert.Equal(["ana@contoso.com", "bo@contoso.com"], stored!.EmailCopies!.Copies.Select(c => c.Recipient));
        var audit = await analyst.GetFromJsonAsync("/api/v1/audit?limit=200", NineLivesJsonContext.Default.AuditQueryResponse);
        Assert.Contains(audit!.Entries, e => e.Action == "defender.email.search" && e.ResourceId == caseId && e.DetailsJson.Contains("\"mailboxes\":\"2\""));
    }

    private const string Center = "https://security.microsoft.com/action-center/history?filters={\"bulkId\":[\"7\"]}&tid=t";

    private static Task<HttpResponseMessage> MoveAsync(HttpClient client, string caseId, string action, DefenderEmailRequest request) =>
        client.PostAsJsonAsync($"/api/v1/cases/{caseId}/defender/emails/{action}", request, NineLivesJsonContext.Default.DefenderEmailRequest);

    private static async Task<string> CreateSearchedCaseAsync(HttpClient client)
    {
        var caseId = await CreateCaseAsync(client, Email("<billing@sign-in.example.net>", "Your invoice"));
        (await client.PostAsync($"/api/v1/cases/{caseId}/defender/emails", null)).EnsureSuccessStatusCode();
        return caseId;
    }

    private static async Task<EmailCopies> CopiesOfAsync(HttpResponseMessage response) =>
        (await response.EnsureSuccessStatusCode().Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!.EmailCopies!;

    [Fact]
    public async Task EmailRemoval_CanBeUndoneAndIsRecorded()
    {
        var microsoft = new FakeMicrosoft
        {
            HuntingResponse = Rows(Row("message"), Row("message", recipient: "bo@contoso.com"), Row("message", recipient: "cy@contoso.com", location: "Quarantine")),
            RemediationResponse = () => (HttpStatusCode.Accepted, Center)
        };
        await using var factory = new ApiFactory(microsoft, emailRemoval: true);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        using var analyst = await SignInAsync(factory, NineLivesRoles.SocAnalyst);
        var caseId = await CreateSearchedCaseAsync(analyst);
        var both = new DefenderEmailRequest([new("n-1", "ana@contoso.com"), new("N-1", "BO@contoso.com"), new("n-1", "ana@contoso.com")], " Confirmed phishing ");

        Assert.Equal(HttpStatusCode.Forbidden, (await MoveAsync(analyst, caseId, "remove", both)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await MoveAsync(admin, "CASE-NONE", "remove", both)).StatusCode);
        foreach (var refused in new[]
        {
            both with { Reason = " " }, both with { Copies = [] }, both with { Copies = null! }, both with { Copies = [both.Copies[0], null!] },
            both with { Copies = [both.Copies[0], new("n-1", "dana@contoso.com")] }, both with { Copies = [both.Copies[0], new("n-1", "cy@contoso.com")] }
        })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await MoveAsync(admin, caseId, "remove", refused)).StatusCode);
        }

        Assert.Equal(HttpStatusCode.BadRequest, (await MoveAsync(admin, caseId, "return", both)).StatusCode);
        Assert.Empty(microsoft.Remediations);

        var removed = await CopiesOfAsync(await MoveAsync(admin, caseId, "remove", both));
        using (var sent = JsonDocument.Parse(Assert.Single(microsoft.Remediations)))
        {
            Assert.Equal(("softDelete", false, 2), (sent.RootElement.GetProperty("action").GetString(), sent.RootElement.GetProperty("remediateSendersCopy").GetBoolean(), sent.RootElement.GetProperty("analyzedEmails").GetArrayLength()));
            Assert.Equal("""{"networkMessageId":"n-1","recipientEmailAddress":"ana@contoso.com"}""", sent.RootElement.GetProperty("analyzedEmails")[0].GetRawText());
            Assert.Contains("Confirmed phishing (requested by", sent.RootElement.GetProperty("description").GetString());
        }

        Assert.Equal([true, true, false], removed.Copies.Select(c => c.IsRemoved));
        Assert.StartsWith("https://security.microsoft.com/action-center/history?", removed.TrackingUrl);

        // A later search knows what was removed, also when it does not find it again
        var again = await CopiesOfAsync(await analyst.PostAsync($"/api/v1/cases/{caseId}/defender/emails", null));
        Assert.Equal([true, true, false], again.Copies.Select(c => c.IsRemoved));

        var returned = await CopiesOfAsync(await MoveAsync(admin, caseId, "return", both with { Copies = [both.Copies[1]] }));
        Assert.Contains("\"action\":\"moveToInbox\"", microsoft.Remediations[1]);
        Assert.Equal([true, false, false], returned.Copies.Select(c => c.IsRemoved));

        var audit = await admin.GetFromJsonAsync("/api/v1/audit?limit=200", NineLivesJsonContext.Default.AuditQueryResponse);
        var entry = Assert.Single(audit!.Entries, e => e.Action == "defender.email.remove");
        Assert.Equal(("Success", true, true), (entry.Outcome, entry.DetailsJson.Contains("ana@contoso.com bo@contoso.com"), entry.DetailsJson.Contains("Confirmed phishing")));
        Assert.Single(audit.Entries, e => e.Action == "defender.email.return");
    }

    [Theory]
    [InlineData(true, false, "EmailRemovalNotConfigured")]
    [InlineData(false, true, "DefenderNotConfigured")]
    public async Task EmailRemoval_HasToBeTurnedOn(bool defenderEnabled, bool emailRemoval, string code)
    {
        var microsoft = new FakeMicrosoft();
        await using var factory = new ApiFactory(microsoft, defenderEnabled, emailRemoval: emailRemoval);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);

        using var response = await MoveAsync(admin, "CASE-1", "remove", new([new("n-1", "ana@contoso.com")], "phishing"));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Contains(code, await response.Content.ReadAsStringAsync());
        var health = await admin.GetFromJsonAsync("/healthz", NineLivesJsonContext.Default.HealthStatusResponse);
        Assert.False(health!.EmailRemovalEnabled);
    }

    /// <summary>What may be gone must stay in the list of what can be put back.</summary>
    [Theory]
    [InlineData(HttpStatusCode.Forbidden, null, "Failed", false, "SecurityAnalyzedMessage.ReadWrite.All")]
    [InlineData(HttpStatusCode.Found, "https://login.example.net/", "Failed", false, "HTTP 302")]
    [InlineData(HttpStatusCode.GatewayTimeout, null, "Degraded", true, "did not confirm the removal")]
    [InlineData(HttpStatusCode.Found, Center, "Success", true, null)]
    [InlineData(null, null, "Degraded", true, "did not confirm the removal")]
    public async Task EmailRemoval_SaysWhatBecameOfIt(HttpStatusCode? status, string? location, string outcome, bool isRemoved, string? error)
    {
        var microsoft = new FakeMicrosoft
        {
            HuntingResponse = Rows(Row("message")),
            RemediationResponse = () => status is { } code ? (code, location) : throw new TaskCanceledException("too late")
        };
        await using var factory = new ApiFactory(microsoft, emailRemoval: true);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        var caseId = await CreateSearchedCaseAsync(admin);

        var copies = await CopiesOfAsync(await MoveAsync(admin, caseId, "remove", new([new("n-1", "ana@contoso.com")], "phishing")));

        var copy = Assert.Single(copies.Copies);
        Assert.Equal((isRemoved, error is null), (copy.IsRemoved, copy.Error is null));
        Assert.Contains(error ?? string.Empty, copy.Error ?? string.Empty);
        var audit = await admin.GetFromJsonAsync("/api/v1/audit?limit=200", NineLivesJsonContext.Default.AuditQueryResponse);
        Assert.Equal(outcome, Assert.Single(audit!.Entries, e => e.Action == "defender.email.remove").Outcome);
    }

    /// <summary>Another analyst searches while Defender works on the removal, and that search fails.</summary>
    [Fact]
    public async Task SearchDuringARemoval_DoesNotLoseTheRemovedEmail()
    {
        var microsoft = new FakeMicrosoft { HuntingResponse = Rows(Row("message")) };
        await using var factory = new ApiFactory(microsoft, emailRemoval: true);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        var caseId = await CreateSearchedCaseAsync(admin);
        var request = new DefenderEmailRequest([new("n-1", "ana@contoso.com")], "phishing");
        foreach (var answer in new[] { """{"results":[]}""", null })
        {
            microsoft.RemediationResponse = () =>
            {
                (microsoft.HuntingStatus, microsoft.HuntingResponse) = answer is null ? (HttpStatusCode.TooManyRequests, "{}") : (HttpStatusCode.OK, answer);
                admin.PostAsync($"/api/v1/cases/{caseId}/defender/emails", null).GetAwaiter().GetResult().EnsureSuccessStatusCode();
                return (HttpStatusCode.Accepted, Center);
            };

            var copy = Assert.Single((await CopiesOfAsync(await MoveAsync(admin, caseId, "remove", request))).Copies);
            Assert.Equal((true, null, null), (copy.IsRemoved, copy.IsRemovalUnconfirmed, copy.Error));

            // For the second round, it has to be in the mailbox again
            (microsoft.HuntingStatus, microsoft.HuntingResponse) = (HttpStatusCode.OK, Rows(Row("message")));
            microsoft.RemediationResponse = () => (HttpStatusCode.Accepted, Center);
            await CopiesOfAsync(await MoveAsync(admin, caseId, "return", request));
        }

        microsoft.RemediationResponse = () => (HttpStatusCode.Accepted, Center);
        await CopiesOfAsync(await MoveAsync(admin, caseId, "remove", request));
        microsoft.RemediationResponse = () => (HttpStatusCode.TooManyRequests, null);
        var refused = await CopiesOfAsync(await MoveAsync(admin, caseId, "return", request));
        Assert.Equal((true, null), (refused.Copies[0].IsRemoved, refused.Copies[0].IsRemovalUnconfirmed));
        Assert.StartsWith("Could not be put back.", refused.Copies[0].Error);
        Assert.Null(refused.TrackingUrl);
    }

    /// <summary>Two administrators see the same list, or one presses the button in a tab from before.</summary>
    [Fact]
    public async Task RemovalThatSomebodyElseHasMade_IsNotAskedForAgain()
    {
        var microsoft = new FakeMicrosoft
        {
            HuntingResponse = Rows(Row("message"), Row("message", recipient: "bo@contoso.com")),
            RemediationResponse = () => (HttpStatusCode.Accepted, Center)
        };
        await using var factory = new ApiFactory(microsoft, emailRemoval: true);
        using var first = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        using var second = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        var caseId = await CreateSearchedCaseAsync(first);
        var one = new DefenderEmailRequest([new("n-1", "ana@contoso.com")], "phishing");
        var removed = await CopiesOfAsync(await MoveAsync(first, caseId, "remove", one));

        using var again = await MoveAsync(second, caseId, "remove", one);
        using var withAnother = await MoveAsync(second, caseId, "remove", one with { Copies = [.. one.Copies, new("n-1", "bo@contoso.com")] });

        Assert.Equal((HttpStatusCode.BadRequest, HttpStatusCode.BadRequest), (again.StatusCode, withAnother.StatusCode));
        Assert.Contains("has removed the email to", await again.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Single(microsoft.Remediations);
        var copy = (await first.GetFromJsonAsync($"/api/v1/cases/{caseId}", NineLivesJsonContext.Default.InvestigationCase))!.EmailCopies!.Copies[0];
        Assert.Equal((removed.Copies[0].RemovedBy, removed.Copies[0].RemovedAtUtc), (copy.RemovedBy, copy.RemovedAtUtc));
    }

    /// <summary>Two cases from the same campaign both list the same mailbox copy; once one removes it, the other must refuse too.</summary>
    [Fact]
    public async Task RemovalMadeInAnotherCase_IsRefusedAcrossCampaignCases()
    {
        var microsoft = new FakeMicrosoft
        {
            HuntingResponse = Rows(Row("message"), Row("message", recipient: "bo@contoso.com")),
            RemediationResponse = () => (HttpStatusCode.Accepted, Center)
        };
        await using var factory = new ApiFactory(microsoft, emailRemoval: true);
        using var first = await SignInAsync(factory, NineLivesRoles.PlatformAdmin, "first.admin@contoso.com");
        using var second = await SignInAsync(factory, NineLivesRoles.PlatformAdmin, "second.admin@contoso.com");
        var caseA = await CreateSearchedCaseAsync(first);
        var caseB = await CreateSearchedCaseAsync(second);
        var ana = new DefenderEmailRequest([new("n-1", "ana@contoso.com")], "phishing");

        await CopiesOfAsync(await MoveAsync(first, caseA, "remove", ana));

        // Refused whether asked alone or mixed with another unremoved copy (no partial removals)
        using var again = await MoveAsync(second, caseB, "remove", ana);
        using var mixed = await MoveAsync(second, caseB, "remove", ana with { Copies = [.. ana.Copies, new("n-1", "bo@contoso.com")] });

        Assert.Equal((HttpStatusCode.BadRequest, HttpStatusCode.BadRequest), (again.StatusCode, mixed.StatusCode));
        var refusal = await again.Content.ReadAsStringAsync();
        Assert.Contains("first.admin@contoso.com", refusal, StringComparison.Ordinal);
        Assert.Contains(caseA, refusal, StringComparison.Ordinal);
        Assert.Contains("ana@contoso.com", refusal, StringComparison.Ordinal);
        Assert.Single(microsoft.Remediations);

        // Closing case A keeps the cross-case refusal active while the email stays removed
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        await store.UpdateCaseAsync(caseA, c => c with { Status = CaseStatus.Closed }, CancellationToken.None);
        using var afterClose = await MoveAsync(second, caseB, "remove", ana);
        Assert.Equal(HttpStatusCode.BadRequest, afterClose.StatusCode);
        Assert.Single(microsoft.Remediations);

        // A different recipient from the same campaign in case B is still allowed
        var bo = new DefenderEmailRequest([new("n-1", "bo@contoso.com")], "phishing");
        var boResult = await CopiesOfAsync(await MoveAsync(second, caseB, "remove", bo));
        Assert.True(boResult.Copies.Single(c => c.Recipient == "bo@contoso.com").IsRemoved);
        Assert.Equal(2, microsoft.Remediations.Count);
    }

    /// <summary>When the first case's removal is undone, unconfirmed, or contradicted by a later search >1h after removal, another case can remove it.</summary>
    [Fact]
    public async Task RemovalInAnotherCase_IsAllowedAfterPutBack_OrWhenUnconfirmed_OrWhenStillInMailboxLater()
    {
        var microsoft = new FakeMicrosoft
        {
            HuntingResponse = Rows(Row("message")),
            RemediationResponse = () => (HttpStatusCode.Accepted, Center)
        };
        await using var factory = new ApiFactory(microsoft, emailRemoval: true);
        using var first = await SignInAsync(factory, NineLivesRoles.PlatformAdmin, "first.admin@contoso.com");
        using var second = await SignInAsync(factory, NineLivesRoles.PlatformAdmin, "second.admin@contoso.com");
        var caseA = await CreateSearchedCaseAsync(first);
        var caseB = await CreateSearchedCaseAsync(second);
        var ana = new DefenderEmailRequest([new("n-1", "ana@contoso.com")], "phishing");

        // 1. Put back in case A -> allowed in case B
        await CopiesOfAsync(await MoveAsync(first, caseA, "remove", ana));
        await CopiesOfAsync(await MoveAsync(first, caseA, "return", ana));
        Assert.Equal(HttpStatusCode.OK, (await MoveAsync(second, caseB, "remove", ana)).StatusCode);

        // 2. Unconfirmed removal in case B does NOT block case A from retrying
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        await store.UpdateCaseAsync(caseB, c => c with
        {
            EmailCopies = c.EmailCopies! with
            {
                Copies = [.. c.EmailCopies.Copies.Select(e => e with { IsRemovalUnconfirmed = true })]
            }
        }, CancellationToken.None);
        Assert.Equal(HttpStatusCode.OK, (await MoveAsync(first, caseA, "remove", ana)).StatusCode);

        // 3. Confirmed removal in case A >1 hour before case B's fresh search -> allowed in case B
        await store.UpdateCaseAsync(caseA, c => c with
        {
            EmailCopies = c.EmailCopies! with
            {
                Copies = [.. c.EmailCopies.Copies.Select(e => e with { RemovedAtUtc = DateTimeOffset.UtcNow.AddHours(-2), IsRemovalUnconfirmed = null, ReturnedAtUtc = null })]
            }
        }, CancellationToken.None);
        await store.UpdateCaseAsync(caseB, c => c with
        {
            EmailCopies = c.EmailCopies! with
            {
                SearchedAtUtc = DateTimeOffset.UtcNow,
                Copies = [.. c.EmailCopies.Copies.Select(e => e with { RemovedAtUtc = null, RemovedBy = null, ReturnedAtUtc = null, IsRemovalUnconfirmed = null, StillThereAtUtc = null, IsInMailbox = true })]
            }
        }, CancellationToken.None);
        Assert.Equal(HttpStatusCode.OK, (await MoveAsync(second, caseB, "remove", ana)).StatusCode);
    }

    /// <summary>Failed searches, carried-over unconfirmed copies after empty searches, and searches within 1 hour must not bypass the cross-case guard.</summary>
    [Fact]
    public async Task RemovalInAnotherCase_IsStillRefusedAfterFailedSearch_OrCarriedOverUnconfirmedCopy_OrSearchWithinAnHour()
    {
        var microsoft = new FakeMicrosoft
        {
            HuntingResponse = Rows(Row("message")),
            RemediationResponse = () => (HttpStatusCode.Accepted, Center)
        };
        await using var factory = new ApiFactory(microsoft, emailRemoval: true);
        using var first = await SignInAsync(factory, NineLivesRoles.PlatformAdmin, "first.admin@contoso.com");
        using var second = await SignInAsync(factory, NineLivesRoles.PlatformAdmin, "second.admin@contoso.com");
        var caseA = await CreateSearchedCaseAsync(first);
        var caseB = await CreateSearchedCaseAsync(second);
        var ana = new DefenderEmailRequest([new("n-1", "ana@contoso.com")], "phishing");
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();

        await CopiesOfAsync(await MoveAsync(first, caseA, "remove", ana));

        // 1. Fresh search in case B < 1 hour after case A's removal -> still refused
        await store.UpdateCaseAsync(caseA, c => c with
        {
            EmailCopies = c.EmailCopies! with
            {
                Copies = [.. c.EmailCopies.Copies.Select(e => e with { RemovedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-30) })]
            }
        }, CancellationToken.None);
        (await second.PostAsync($"/api/v1/cases/{caseB}/defender/emails", null)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.BadRequest, (await MoveAsync(second, caseB, "remove", ana)).StatusCode);

        // 2. Failed search in case B > 1 hour after case A's removal -> still refused (stale copy list cannot bypass guard)
        await store.UpdateCaseAsync(caseA, c => c with
        {
            EmailCopies = c.EmailCopies! with
            {
                Copies = [.. c.EmailCopies.Copies.Select(e => e with { RemovedAtUtc = DateTimeOffset.UtcNow.AddHours(-2) })]
            }
        }, CancellationToken.None);
        microsoft.HuntingStatus = HttpStatusCode.TooManyRequests;
        microsoft.HuntingResponse = "{}";
        (await second.PostAsync($"/api/v1/cases/{caseB}/defender/emails", null)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.BadRequest, (await MoveAsync(second, caseB, "remove", ana)).StatusCode);

        // 3. Carried-over unconfirmed copy in case B after an empty fresh search > 1 hour later -> still refused
        await store.UpdateCaseAsync(caseB, c => c with
        {
            EmailCopies = c.EmailCopies! with
            {
                ErrorMessage = null,
                Copies = [.. c.EmailCopies.Copies.Select(e => e with { RemovedAtUtc = DateTimeOffset.UtcNow.AddHours(-3), RemovedBy = "second.admin@contoso.com", IsRemovalUnconfirmed = true, StillThereAtUtc = null, IsInMailbox = true })]
            }
        }, CancellationToken.None);
        microsoft.HuntingStatus = HttpStatusCode.OK;
        microsoft.HuntingResponse = """{"results":[]}""";
        (await second.PostAsync($"/api/v1/cases/{caseB}/defender/emails", null)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.BadRequest, (await MoveAsync(second, caseB, "remove", ana)).StatusCode);

        // 4. Case A itself searches > 1 hour later and Defender still shows it in Inbox (StillThereAtUtc set) -> index row cleared, case B allowed
        microsoft.HuntingResponse = Rows(Row("message"));
        (await first.PostAsync($"/api/v1/cases/{caseA}/defender/emails", null)).EnsureSuccessStatusCode();
        (await second.PostAsync($"/api/v1/cases/{caseB}/defender/emails", null)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.OK, (await MoveAsync(second, caseB, "remove", ana)).StatusCode);
    }

    /// <summary>Concurrent cross-case removals and differing ASCII/non-ASCII recipient casing are serialized and matched cleanly.</summary>
    [Fact]
    public async Task RemovalAcrossCases_HandlesConcurrencyAndCaseInsensitiveRecipients()
    {
        var microsoft = new FakeMicrosoft
        {
            HuntingResponse = Rows(Row("message", id: "N-1", recipient: "Jürgen@Contoso.com")),
            RemediationResponse = () => (HttpStatusCode.Accepted, Center)
        };
        await using var factory = new ApiFactory(microsoft, emailRemoval: true);
        using var first = await SignInAsync(factory, NineLivesRoles.PlatformAdmin, "first.admin@contoso.com");
        using var second = await SignInAsync(factory, NineLivesRoles.PlatformAdmin, "second.admin@contoso.com");
        var caseA = await CreateSearchedCaseAsync(first);
        microsoft.HuntingResponse = Rows(Row("message", id: "n-1", recipient: "JÜRGEN@contoso.com"));
        var caseB = await CreateSearchedCaseAsync(second);

        var tasks = new[]
        {
            MoveAsync(first, caseA, "remove", new DefenderEmailRequest([new("N-1", "Jürgen@Contoso.com")], "phishing")),
            MoveAsync(second, caseB, "remove", new DefenderEmailRequest([new("n-1", "JÜRGEN@contoso.com")], "phishing"))
        };
        var responses = await Task.WhenAll(tasks);

        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.BadRequest], responses.Select(r => r.StatusCode).Order().ToArray());
        Assert.Single(microsoft.Remediations);
    }

    /// <summary>Upgrading an existing database without case_removed_emails backfills confirmed removals and isolates damaged rows.</summary>
    [Fact]
    public async Task RemovedEmailIndex_BackfillsExistingDatabaseAndSkipsUnconfirmedReturnedAndStillThere()
    {
        var tempDir = Directory.CreateTempSubdirectory("ninelives-removed-idx-");
        try
        {
            var dbPath = Path.Combine(tempDir.FullName, "legacy.db");
            var connStr = $"Data Source={dbPath};Pooling=False";
            var now = DateTimeOffset.UtcNow;

            using (var store = new NineLives.Orchestrator.Persistence.SqliteAuditAndCaseStore(
                Microsoft.Extensions.Options.Options.Create(new NineLives.Core.Configuration.StorageOptions { SqliteConnectionString = connStr }),
                new AuditHashChain(),
                Microsoft.Extensions.Logging.Abstractions.NullLogger<NineLives.Orchestrator.Persistence.SqliteAuditAndCaseStore>.Instance))
            {
                await store.SaveCaseAsync(NewCase() with { CaseId = "CASE-DAMAGED", Title = "Damaged case payload" });
                await store.SaveCaseAsync(NewCase() with
                {
                    CaseId = "CASE-CONFIRMED",
                    EmailCopies = new EmailCopies(now, "a", 30, false,
                    [
                        One("ana@contoso.com") with { NetworkMessageId = "msg-1", RemovedAtUtc = now, RemovedBy = "admin@contoso.com" },
                        One("unconfirmed@contoso.com") with { NetworkMessageId = "msg-1", RemovedAtUtc = now, RemovedBy = "admin@contoso.com", IsRemovalUnconfirmed = true },
                        One("returned@contoso.com") with { NetworkMessageId = "msg-1", RemovedAtUtc = now, RemovedBy = "admin@contoso.com", ReturnedAtUtc = now },
                        One("still@contoso.com") with { NetworkMessageId = "msg-1", RemovedAtUtc = now.AddHours(-2), RemovedBy = "admin@contoso.com", StillThereAtUtc = now }
                    ])
                });
            }

            // Simulate an older database without case_removed_emails and with one on-disk damaged JSON row
            await using (var conn = new Microsoft.Data.Sqlite.SqliteConnection(connStr))
            {
                await conn.OpenAsync();
                await using var cmd = conn.CreateCommand();
                cmd.CommandText = """
                    DROP TRIGGER case_removed_emails_added;
                    DROP TRIGGER case_removed_emails_changed;
                    DROP TRIGGER case_removed_emails_removed;
                    DROP TABLE case_removed_emails;
                    PRAGMA wal_checkpoint(TRUNCATE);
                    """;
                await cmd.ExecuteNonQueryAsync();
            }

            var bytes = await File.ReadAllBytesAsync(dbPath);
            for (var at = 0; bytes.AsSpan(at).IndexOf("\"title\":\"Damaged case payload"u8) is var next and >= 0; at += next + 1)
            {
                bytes[at + next + 7] = (byte)';';
            }

            await File.WriteAllBytesAsync(dbPath, bytes);

            using var upgraded = new NineLives.Orchestrator.Persistence.SqliteAuditAndCaseStore(
                Microsoft.Extensions.Options.Options.Create(new NineLives.Core.Configuration.StorageOptions { SqliteConnectionString = connStr }),
                new AuditHashChain(),
                Microsoft.Extensions.Logging.Abstractions.NullLogger<NineLives.Orchestrator.Persistence.SqliteAuditAndCaseStore>.Instance);

            var matches = await upgraded.FindRemovedEmailsInOtherCasesAsync("CASE-OTHER",
            [
                new("MSG-1", "ANA@contoso.com"),
                new("msg-1", "unconfirmed@contoso.com"),
                new("msg-1", "returned@contoso.com"),
                new("msg-1", "still@contoso.com")
            ]);

            var only = Assert.Single(matches);
            Assert.Equal(("CASE-CONFIRMED", "admin@contoso.com"), (only.CaseId, only.RemovedBy));
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>The connection is reset after the request was sent. Defender may have it.</summary>
    [Fact]
    public async Task RemovalWithAResetConnection_CanBeUndone()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var server = Task.Run(async () =>
        {
            using var socket = await listener.AcceptSocketAsync();
            _ = await socket.ReceiveAsync(new byte[4096]);
            socket.LingerState = new LingerOption(true, 0);
        });
        using var http = new HttpClient();
        var reset = await Assert.ThrowsAsync<HttpRequestException>(() => http.PostAsync($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/", new StringContent("x")));
        await server;
        var microsoft = new FakeMicrosoft { HuntingResponse = Rows(Row("message")), RemediationResponse = () => throw reset };
        await using var factory = new ApiFactory(microsoft, emailRemoval: true);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        var caseId = await CreateSearchedCaseAsync(admin);
        var request = new DefenderEmailRequest([new("n-1", "ana@contoso.com")], "phishing");

        var copy = Assert.Single((await CopiesOfAsync(await MoveAsync(admin, caseId, "remove", request))).Copies);

        Assert.Equal((true, true), (copy.IsRemoved, copy.IsRemovalUnconfirmed));

        // Nobody knows whether it is gone, so it can be asked for again
        Assert.Equal(HttpStatusCode.OK, (await MoveAsync(admin, caseId, "remove", request)).StatusCode);
        microsoft.RemediationResponse = () => (HttpStatusCode.Accepted, null);
        Assert.False((await CopiesOfAsync(await MoveAsync(admin, caseId, "return", request))).Copies[0].IsRemoved);

        // Without a connection, nothing was asked for
        microsoft.RemediationResponse = () => throw new HttpRequestException(HttpRequestError.ConnectionError, "refused");
        Assert.False((await CopiesOfAsync(await MoveAsync(admin, caseId, "remove", request))).Copies[0].IsRemoved);
    }

    /// <summary>Only the case knows which emails can be put back.</summary>
    [Fact]
    public async Task ClosedCaseWithRemovedEmails_IsKeptWhileTheyCanBeRestored()
    {
        await using var factory = new ApiFactory(new FakeMicrosoft { HuntingResponse = Rows(Row("message")) }, emailRemoval: true);
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        var caseId = await CreateSearchedCaseAsync(admin);
        await CopiesOfAsync(await MoveAsync(admin, caseId, "remove", new([new("n-1", "ana@contoso.com")], "phishing")));
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        await store.UpdateCaseAsync(caseId, c => c with { Status = CaseStatus.Closed }, CancellationToken.None);

        Assert.Equal(0, await store.DeleteClosedCasesAsync(DateTimeOffset.UtcNow.AddMinutes(1), 10));
        await store.UpdateCaseAsync(caseId, c => c with { EmailCopies = c.EmailCopies! with { Copies = [.. c.EmailCopies.Copies.Select(e => e with { RemovedAtUtc = DateTimeOffset.UtcNow.AddDays(-31) })] } }, CancellationToken.None);
        Assert.Equal(1, await store.DeleteClosedCasesAsync(DateTimeOffset.UtcNow.AddMinutes(1), 10));
    }

    private static EmailCopy One(string recipient, bool isCertain = true) => new("n", recipient, "a@b.example", "Hi", DateTimeOffset.UnixEpoch, "Inbox/folder", ["message"], isCertain, true);

    /// <summary>The report and the comment in Sentinel say this to people who cannot check it.</summary>
    [Fact]
    public void Summary_NamesEveryRemovalAndWhatIsNotKnown()
    {
        var now = DateTimeOffset.UtcNow;
        EmailCopies List(params EmailCopy[] copies) => new(now, "a", 30, false, copies);
        var removed = One("ana@contoso.com") with { RemovedAtUtc = now, RemovedBy = "r" };

        Assert.Equal("2 copies in 2 mailboxes in the last 30 days. Search term coverage was not recorded.", List(One("ana@contoso.com"), One("bo@contoso.com")).Summarise());
        Assert.EndsWith("NineLives asked Defender to remove 1 email. Defender did not confirm 1 of them.", List(removed with { IsRemovalUnconfirmed = true }).Summarise());
        Assert.EndsWith("NineLives asked Defender to remove 1 email.", List(One("ana@contoso.com"), removed with { Recipient = "bo@contoso.com", IsCertain = false }).Summarise());
        var failed = (List() with { ErrorMessage = "Defender is throttling requests." }).After(List(removed, One("bo@contoso.com")));
        Assert.Equal("The mailboxes could not be searched. Defender is throttling requests. Listed copies are from an earlier search. NineLives asked Defender to remove 1 email.", failed.Summarise());
        Assert.Equal(2, failed.Copies.Count);
    }

    /// <summary>Defender has accepted the request and done nothing.</summary>
    [Theory]
    [InlineData(0.2, "Inbox/folder", false)]
    [InlineData(48, "Inbox/folder", true)]
    [InlineData(48, "Quarantine", false)]
    public void EmailThatIsStillThereLater_CanBeRemovedAgain(double hours, string location, bool isStillThere)
    {
        var now = DateTimeOffset.UtcNow;
        var removed = One("ana@contoso.com") with { RemovedAtUtc = now.AddHours(-hours), RemovedBy = "r" };

        var copy = Assert.Single(new EmailCopies(now, "a", 30, false, [One("ana@contoso.com") with { Location = location, IsInMailbox = location != "Quarantine" }]).After(new EmailCopies(now, "a", 30, false, [removed])).Copies);

        Assert.Equal((true, isStillThere, isStillThere), (copy.IsRemoved, copy.IsInMailboxNow, copy.StillThereAtUtc is not null));
    }

    /// <summary>Defender keeps 30 days, and somebody can notice a mistake later.</summary>
    [Fact]
    public void RemovedEmail_StaysInTheListWhenASearchNoLongerFindsIt()
    {
        var now = DateTimeOffset.UtcNow;
        EmailCopy Copy(string id) => new(id, "ana@contoso.com", "a@b.example", "Hi", now, "Inbox/folder", ["message"], true, true);
        var earlier = new EmailCopies(now, "a", 30, false, [Copy("1") with { RemovedAtUtc = now, RemovedBy = "b" }, Copy("2") with { RemovedAtUtc = now, ReturnedAtUtc = now }, Copy("3")]);

        var after = new EmailCopies(now, "a", 30, false, [Copy("4")]).After(earlier);

        Assert.Equal(["4", "1"], after.Copies.Select(c => c.NetworkMessageId));
        Assert.True(after.Copies[1].IsRemoved);
    }
}
