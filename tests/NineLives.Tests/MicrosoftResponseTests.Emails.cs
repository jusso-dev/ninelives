using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>Finding the emails of a case in the mailboxes of the organisation.</summary>
public sealed partial class MicrosoftResponseTests
{
    private const string Lure = "<1@mail.sign-in.example.net>";

    private static string Email(string from, string subject, string body = "Please sign in.", string? messageId = Lure, string headers = "") =>
        $"{(messageId is null ? string.Empty : $"Message-ID: {messageId}\r\n")}{headers}From: {from}\r\nTo: ana@contoso.com\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\n{body}\r\n";

    private static InvestigationCase CaseWith(params string[] emails) => NewCase() with
    {
        ArtifactAnalyses = [.. emails.SelectMany((email, i) => new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze($"{i}.eml", Encoding.UTF8.GetBytes(email)).WithAttachments())]
    };

    private static string Rows(params object[] rows) => $$"""{"results":[{{string.Join(',', rows)}}]}""";

    private static string Row(string matches, string messageId = Lure, string sender = "billing@sign-in.example.net", string subject = "Your invoice", string direction = "Inbound", string location = "Inbox/folder", string id = "n-1", string recipient = "ana@contoso.com") =>
        $$"""{"NetworkMessageId":"{{id}}","RecipientEmailAddress":"{{recipient}}","SenderFromAddress":"{{sender}}","Subject":"{{subject}}","Timestamp":"2026-12-20T01:00:00Z","Location":"{{location}}","Matches":"{{matches}}","InternetMessageId":"{{messageId}}","EmailDirection":"{{direction}}"}""";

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
        var dropper = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.txt", "x"u8.ToArray()) with { Sha256 = hash, Verdict = ThreatVerdict.Malicious };

        var query = await QueryForAsync(investigationCase with { ArtifactAnalyses = [.. investigationCase.ArtifactAnalyses, dropper] });

        Assert.Contains("let messageIds = dynamic([\"\\u003C1@mail.sign-in.example.net\\u003E\"]);", query);
        Assert.Contains("let origins = dynamic([\"billing@sign-in.example.net Your invoice\"]);", query);
        Assert.Contains($"let sha256s = dynamic([\"{hash}\"]);", query);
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
        var forward = Email("Ana <ana@contoso.com>", "FW: Your invoice", "-----Original Message-----\r\nFrom: Billing <billing@sign-in.example.net>\r\nSubject: Your invoice\r\n\r\nPlease");

        var found = await CreateClient(microsoft).FindEmailCopiesAsync(CaseWith(forward), "analyst@contoso.com");

        Assert.Contains("let origins = dynamic([\\u0022billing@sign-in.example.net Your invoice\\u0022]);", microsoft.LastBody);
        Assert.Contains("let messageIds = dynamic([]);", microsoft.LastBody);
        Assert.Equal(("FW: Your invoice", true), (found.NotSearched!.Single().DefangedValue, found.NotSearched!.Single().Reason.StartsWith("a forward", StringComparison.Ordinal)));
    }

    /// <summary>The message around a reported email is the colleague's own.</summary>
    [Fact]
    public async Task EmailSearch_ForAReport_LooksForTheEmailInIt()
    {
        var report = "Message-ID: <report@contoso.com>\r\nFrom: Ana <ana@contoso.com>\r\nTo: soc@contoso.com\r\nSubject: Is this real?\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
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
    [InlineData("message", Lure, "Billing@sign-in.example.net", "Your invoice", "Inbound", true)]
    [InlineData("sender message", Lure, "billing@sign-in.example.net", "[EXTERNAL] Your invoice", "Inbound", true)]
    [InlineData("message", Lure, "ceo@contoso.com", "Your invoice", "Inbound", false)]
    [InlineData("message", Lure, "billing@sign-in.example.net", "Minutes of our meeting", "Inbound", false)]
    [InlineData("message", Lure, "billing@sign-in.example.net", "", "Inbound", false)]
    [InlineData("message", Lure, "billing@sign-in.example.net", "Your invoice", "Intra-org", false)]
    [InlineData("sender", "<other@x>", "billing@sign-in.example.net", "Your invoice", "Inbound", false)]
    [InlineData("link", "<other@x>", "a@b.example", "Hello", "Inbound", false)]
    [InlineData("attachment link", "<other@x>", "a@b.example", "Hello", "Inbound", true)]
    public async Task EmailCopy_IsOnlyCertainWhenItCanBeNothingElse(string matches, string messageId, string sender, string subject, string direction, bool expected)
    {
        var found = await CreateClient(new FakeMicrosoft { HuntingResponse = Rows(Row(matches, messageId, sender, subject, direction)) })
            .FindEmailCopiesAsync(CaseWith(Email("Billing <billing@sign-in.example.net>", "Your invoice")), "analyst@contoso.com");

        var copy = Assert.Single(found.Copies);
        Assert.Equal((expected, true, sender), (copy.IsCertain, copy.IsInMailbox, copy.Sender));
        Assert.Equal(matches.Split(' '), copy.MatchedBy);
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
    [InlineData(HttpStatusCode.GatewayTimeout, null, "Degraded", true, "Nobody knows")]
    [InlineData(HttpStatusCode.Found, Center, "Success", true, null)]
    [InlineData(null, null, "Degraded", true, "Nobody knows")]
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
