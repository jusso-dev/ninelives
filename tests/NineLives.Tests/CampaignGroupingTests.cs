using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Persistence;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Verifies campaign grouping in the queue: identical untouched (or jointly handed-over) reports appear in one row,
/// differing reports and reporter messages stand out separately, handover notes attach on bulk assign, and every
/// reporter keeps an individual reply draft.
/// </summary>
public sealed class CampaignGroupingTests
{
    private const string ColleagueAuth =
        "Authentication-Results: mx.contoso.example; spf=pass smtp.mailfrom=contoso.example; dkim=pass header.d=contoso.example; dmarc=pass header.from=contoso.example\r\n";

    private static string ReportedEmail(
        string reporter,
        string note = "",
        string sender = "hr@garden-club.invalid",
        string subject = "Your new plan",
        string body = "Hello, see https://garden-club.invalid/plan?for=user",
        bool verifiedColleague = true) =>
        string.Join("\r\n",
            $"Message-ID: <rep-{Guid.NewGuid():N}@contoso.example>",
            verifiedColleague ? ColleagueAuth.TrimEnd() : "X-External: 1",
            $"From: {reporter} <{reporter.ToLowerInvariant()}@contoso.example>",
            "To: reports@contoso.example",
            "Subject: 3|a|b",
            "MIME-Version: 1.0",
            "Content-Type: multipart/mixed; boundary=\"r\"",
            string.Empty,
            "--r",
            "Content-Type: text/plain",
            string.Empty,
            note,
            "--r",
            "Content-Type: message/rfc822",
            string.Empty,
            $"From: {sender}",
            $"To: {reporter.ToLowerInvariant()}@contoso.example",
            $"Subject: {subject}",
            "Content-Type: text/plain",
            string.Empty,
            body.Replace("for=user", $"for={reporter.ToLowerInvariant()}", StringComparison.Ordinal),
            "--r--");

    [Fact]
    public async Task GroupCampaigns_CollapsesIdenticalReports_WhileDifferingAndMessageReportsStandOut()
    {
        await using var factory = new GroupingApiFactory();
        using var analyst = await SignInAsync(factory, "day.analyst@contoso.example", NineLivesRoles.SocAnalyst);

        // 3 identical reports from the same campaign (different personalized link query parameter only)
        var ana = await UploadReportAsync(analyst, ReportedEmail("Ana"));
        var bo = await UploadReportAsync(analyst, ReportedEmail("Bo"));
        var cy = await UploadReportAsync(analyst, ReportedEmail("Cy"));

        // 1 report of the exact same email where the reporter wrote a message -> MUST stand out
        var wrote = await UploadReportAsync(analyst, ReportedEmail("Di", note: "I have entered my password!"));

        // 1 spoofed/modified email with the SAME subject but a different link -> MUST stand out
        var differing = await UploadReportAsync(analyst, ReportedEmail("Eve", body: "Click https://evil-phish.invalid/steal"));

        // 1 report with a different verdict -> MUST stand out
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var worse = await UploadReportAsync(analyst, ReportedEmail("Fay"));
        await store.UpdateCaseAsync(worse.CaseId, c => c with { Verdict = ThreatVerdict.Malicious, RiskScore = 90 }, CancellationToken.None);

        // Grouped queue: 1 row for {ana, bo, cy} + 1 for wrote + 1 for differing + 1 for worse = 4 rows (6 cases total)
        var grouped = (await analyst.GetFromJsonAsync(
            "/api/v1/cases/queue?status=active&sort=urgent&groupCampaigns=true&limit=50",
            NineLivesJsonContext.Default.CaseQueueResponse))!;

        Assert.Equal(6, grouped.Total);
        Assert.Equal(4, grouped.GroupedTotal);
        Assert.Equal(4, grouped.Cases.Count);

        var campaignRow = Assert.Single(grouped.Cases, c => c.CampaignCount == 3);
        Assert.NotNull(campaignRow.GroupedCases);
        Assert.Equal(3, campaignRow.GroupedCases!.Count);
        Assert.Equivalent(new[] { ana.CaseId, bo.CaseId, cy.CaseId }, campaignRow.GroupedCases.Select(m => m.CaseId).ToArray());

        // Each standout case appears as its own row without being collapsed
        Assert.Contains(grouped.Cases, c => c.CaseId == wrote.CaseId && c.CampaignCount is null);
        Assert.Contains(grouped.Cases, c => c.CaseId == differing.CaseId && c.CampaignCount is null);
        Assert.Contains(grouped.Cases, c => c.CaseId == worse.CaseId && c.CampaignCount is null);

        // Ungrouped queue still returns all 6 individual cases
        var ungrouped = (await analyst.GetFromJsonAsync(
            "/api/v1/cases/queue?status=active&sort=urgent&limit=50",
            NineLivesJsonContext.Default.CaseQueueResponse))!;
        Assert.Equal(6, ungrouped.Cases.Count);
        Assert.Null(ungrouped.GroupedTotal);

        // Working on 1 member individually (adding a note / setting FirstLookUtc) pulls it out as its own row
        using var patch = await analyst.PatchAsJsonAsync(
            $"/api/v1/cases/{cy.CaseId}",
            new UpdateCaseRequest(Comment: "Investigating Cy's copy separately"),
            NineLivesJsonContext.Default.UpdateCaseRequest);
        patch.EnsureSuccessStatusCode();

        var afterWork = (await analyst.GetFromJsonAsync(
            "/api/v1/cases/queue?status=active&sort=urgent&groupCampaigns=true&limit=50",
            NineLivesJsonContext.Default.CaseQueueResponse))!;
        Assert.Equal(5, afterWork.GroupedTotal);
        Assert.Equal(2, Assert.Single(afterWork.Cases, c => c.CampaignCount is > 1).CampaignCount);
        Assert.Contains(afterWork.Cases, c => c.CaseId == cy.CaseId && c.CampaignCount is null);
    }

    [Fact]
    public async Task BulkAssignWithHandoverNote_KeepsCampaignGrouped_AndClosesWithIndividualReporterReplies()
    {
        await using var factory = new GroupingApiFactory();
        using var dayShift = await SignInAsync(factory, "day.analyst@contoso.example", NineLivesRoles.SocAnalyst);
        using var nightShift = await SignInAsync(factory, "night.analyst@contoso.example", NineLivesRoles.SocAnalyst);

        var ana = await UploadReportAsync(dayShift, ReportedEmail("Ana", verifiedColleague: true));
        var bo = await UploadReportAsync(dayShift, ReportedEmail("Bo", verifiedColleague: true));
        var external = await UploadReportAsync(dayShift, ReportedEmail("Guest", verifiedColleague: false));

        // Oversized handover note is rejected cleanly without partially assigning anything
        using var tooLong = await dayShift.PostAsJsonAsync(
            "/api/v1/cases/assign",
            new AssignCasesRequest("night.analyst@contoso.example", [new(ana.CaseId, ""), new(bo.CaseId, "")], new string('x', 4001)),
            NineLivesJsonContext.Default.AssignCasesRequest);
        Assert.Equal(HttpStatusCode.BadRequest, tooLong.StatusCode);

        // Assign the entire 3-report campaign to night shift with one handover note
        const string handoverNote = "Same invoice lure verified by day shift; close after Defender hunt.";
        using var assignedResp = await dayShift.PostAsJsonAsync(
            "/api/v1/cases/assign",
            new AssignCasesRequest(
                "night.analyst@contoso.example",
                [new(ana.CaseId, ""), new(bo.CaseId, ""), new(external.CaseId, "")],
                handoverNote),
            NineLivesJsonContext.Default.AssignCasesRequest);
        assignedResp.EnsureSuccessStatusCode();
        var assigned = (await assignedResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.AssignedCases))!;
        Assert.Equal(3, assigned.Assigned.Count);
        Assert.Empty(assigned.Left);

        // Night shift sees all 3 jointly handed-over identical reports still grouped as 1 queue row with the handover note
        var nightQueue = (await nightShift.GetFromJsonAsync(
            "/api/v1/cases/queue?status=active&assignedTo=me&groupCampaigns=true&limit=50",
            NineLivesJsonContext.Default.CaseQueueResponse))!;
        var groupRow = Assert.Single(nightQueue.Cases);
        Assert.Equal(3, groupRow.CampaignCount);
        Assert.Equal(handoverNote, groupRow.LastNote);
        Assert.Equal("night.analyst@contoso.example", groupRow.AssignedTo);

        // Same-email endpoint still offers the other 2 jointly handed-over reports for closing together,
        // and closing the primary case first still allows POST /same-email/close to close the remaining reports.
        var same = (await nightShift.GetFromJsonAsync(
            $"/api/v1/cases/{ana.CaseId}/same-email",
            NineLivesJsonContext.Default.SameEmailCases))!;
        Assert.Equal(2, same.Cases.Count);

        using var closePrimary = await nightShift.PatchAsJsonAsync(
            $"/api/v1/cases/{ana.CaseId}",
            new UpdateCaseRequest(CaseStatus.Closed, Classification: CaseClassification.TruePositive, Comment: "Confirmed phishing campaign; blocked sender and URL."),
            NineLivesJsonContext.Default.UpdateCaseRequest);
        closePrimary.EnsureSuccessStatusCode();

        using var closeResp = await nightShift.PostAsJsonAsync(
            $"/api/v1/cases/{ana.CaseId}/same-email/close",
            new CloseCasesRequest(
                CaseClassification.TruePositive,
                "Confirmed phishing campaign; blocked sender and URL.",
                [.. same.Cases.Select(m => new SeenCase(m.CaseId, m.ActivityCount))]),
            NineLivesJsonContext.Default.CloseCasesRequest);
        closeResp.EnsureSuccessStatusCode();
        var closed = (await closeResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ClosedCases))!;
        Assert.Equal(2, closed.Closed.Count);
        Assert.Empty(closed.Left);

        // Each reporter keeps their own reply draft (verified has `to`, unverified omits `to`) and independent answered state
        var replies = (await nightShift.GetFromJsonAsync(
            $"/api/v1/cases/{ana.CaseId}/same-email/replies",
            NineLivesJsonContext.Default.CampaignRepliesResponse))!;
        Assert.Equal(2, replies.Total);
        var entries = await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetAuditEntriesAsync();
        var read = Assert.Single(entries, e => e.Action == "case.read" && e.ResourceType == "CampaignReplies");
        Assert.Equal(new[] { ana.CaseId }.Concat(replies.Reporters.Select(r => r.CaseId)), read.ResourceId.Split(", "));
        Assert.Equal("{}", read.DetailsJson);
        var boReply = Assert.Single(replies.Reporters, r => r.CaseId == bo.CaseId);
        Assert.Equal("bo@contoso.example", boReply.Reply.To);
        Assert.Contains(bo.CaseId, boReply.Reply.Text, StringComparison.Ordinal);
        Assert.Null(boReply.Reply.Answered);

        var guestReply = Assert.Single(replies.Reporters, r => r.CaseId == external.CaseId);
        Assert.Null(guestReply.Reply.To);
        Assert.Contains(external.CaseId, guestReply.Reply.Text, StringComparison.Ordinal);

        // Marking Bo answered updates only Bo's case
        using var markBo = await nightShift.PatchAsJsonAsync(
            $"/api/v1/cases/{bo.CaseId}",
            new UpdateCaseRequest { IsReporterAnswered = true },
            NineLivesJsonContext.Default.UpdateCaseRequest);
        markBo.EnsureSuccessStatusCode();

        var afterMark = (await nightShift.GetFromJsonAsync(
            $"/api/v1/cases/{ana.CaseId}/same-email/replies",
            NineLivesJsonContext.Default.CampaignRepliesResponse))!;
        Assert.NotNull(Assert.Single(afterMark.Reporters, r => r.CaseId == bo.CaseId).Reply.Answered);
        Assert.Null(Assert.Single(afterMark.Reporters, r => r.CaseId == external.CaseId).Reply.Answered);
    }

    [Fact]
    public async Task FortyIdenticalPhishingReports_CollapseIntoOneGroup_HandOverAndCloseTogetherWithIndividualReplies()
    {
        await using var factory = new GroupingApiFactory();
        using var dayShift = await SignInAsync(factory, "day.analyst@contoso.example", NineLivesRoles.SocAnalyst);
        using var nightShift = await SignInAsync(factory, "night.analyst@contoso.example", NineLivesRoles.SocAnalyst);

        // 40 colleagues report the exact same phishing email (each with their own recipient & personalized query parameter)
        var uploaded = new List<InvestigationCase>(40);
        for (var i = 1; i <= 40; i++)
        {
            uploaded.Add(await UploadReportAsync(
                dayShift,
                ReportedEmail(
                    reporter: $"User{i:D2}",
                    sender: "payroll@fake-payroll.invalid",
                    subject: "Action required: confirm direct deposit",
                    body: "Please confirm your bank details at https://fake-payroll.invalid/confirm?for=user")));
        }

        // Day shift sees ONE group in the queue, not 40 rows
        var queue = (await dayShift.GetFromJsonAsync(
            "/api/v1/cases/queue?status=active&sort=urgent&groupCampaigns=true&limit=50",
            NineLivesJsonContext.Default.CaseQueueResponse))!;
        Assert.Equal(40, queue.Total);
        Assert.Equal(1, queue.GroupedTotal);
        var group = Assert.Single(queue.Cases);
        Assert.Equal(40, group.CampaignCount);
        Assert.NotNull(group.GroupedCases);
        Assert.Equal(40, group.GroupedCases!.Count);

        // Hand over the single group to night shift with one handover note
        const string handover = "40 identical payroll phishing reports; URL inspected, ready for night shift close.";
        using var assignResp = await dayShift.PostAsJsonAsync(
            "/api/v1/cases/assign",
            new AssignCasesRequest(
                "night.analyst@contoso.example",
                [.. group.GroupedCases.Select(m => new CaseOwner(m.CaseId, string.Empty))],
                handover),
            NineLivesJsonContext.Default.AssignCasesRequest);
        assignResp.EnsureSuccessStatusCode();
        var assigned = (await assignResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.AssignedCases))!;
        Assert.Equal(40, assigned.Assigned.Count);
        Assert.Empty(assigned.Left);

        // Night shift still sees ONE group with all 40 reports and the shared handover note
        var nightQueue = (await nightShift.GetFromJsonAsync(
            "/api/v1/cases/queue?status=active&assignedTo=me&groupCampaigns=true&limit=50",
            NineLivesJsonContext.Default.CaseQueueResponse))!;
        Assert.Equal(40, nightQueue.Total);
        Assert.Equal(1, nightQueue.GroupedTotal);
        var nightGroup = Assert.Single(nightQueue.Cases);
        Assert.Equal(40, nightGroup.CampaignCount);
        Assert.Equal(handover, nightGroup.LastNote);

        // Close all 40 reports together in one queue action
        using var closeResp = await nightShift.PostAsJsonAsync(
            "/api/v1/cases/close",
            new CloseCasesRequest(
                CaseClassification.TruePositive,
                "Confirmed payroll phishing wave; sender blocked.",
                [.. nightGroup.GroupedCases!.Select(m => new SeenCase(m.CaseId, m.ActivityCount))]),
            NineLivesJsonContext.Default.CloseCasesRequest);
        closeResp.EnsureSuccessStatusCode();
        var closed = (await closeResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ClosedCases))!;
        Assert.Equal(40, closed.Closed.Count);
        Assert.Empty(closed.Left);

        // Every single reporter still has their own reply draft (primary + 39 others = 40)
        var replies = (await nightShift.GetFromJsonAsync(
            $"/api/v1/cases/{nightGroup.CaseId}/same-email/replies",
            NineLivesJsonContext.Default.CampaignRepliesResponse))!;
        Assert.Equal(39, replies.Total);
        Assert.Equal(39, replies.Reporters.Count);
        Assert.All(replies.Reporters, r => Assert.False(string.IsNullOrWhiteSpace(r.Reply.To)));
    }

    [Fact]
    public async Task SecurityAndEdgeCases_IndividualActivityLongHandoverNotesClearedAssigneeAndDiffersFlag()
    {
        await using var factory = new GroupingApiFactory();
        using var analyst = await SignInAsync(factory, "day.analyst@contoso.example", NineLivesRoles.SocAnalyst);

        // 1. Individually adding an extra attachment or marking reporter answered pulls a case out of the group (TM-32)
        var a = await UploadReportAsync(analyst, ReportedEmail("Ana"));
        var b = await UploadReportAsync(analyst, ReportedEmail("Bo"));
        var c = await UploadReportAsync(analyst, ReportedEmail("Cy"));

        // Attach a harmless text file to `b` (never sets FirstLookUtc, verdict stays the same, adds activity)
        using var extraContent = new ByteArrayContent(Encoding.UTF8.GetBytes("extra evidence"));
        extraContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using var attachResp = await analyst.PostAsync(
            $"/api/v1/artifacts/analyze?fileName=extra.txt&caseId={b.CaseId}&runCyberbroHashLookup=false&runPhishingInspection=false",
            extraContent);
        attachResp.EnsureSuccessStatusCode();

        // Mark `c` reporter answered via store (simulating API-key update that skips FirstLookUtc)
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        await store.UpdateCaseAsync(c.CaseId, x => x with { ReporterAnswer = new ReporterAnswer("bot@api.ninelives.local", DateTimeOffset.UtcNow) }, CancellationToken.None);

        var q1 = (await analyst.GetFromJsonAsync(
            "/api/v1/cases/queue?status=active&sort=urgent&groupCampaigns=true&limit=50",
            NineLivesJsonContext.Default.CaseQueueResponse))!;
        Assert.Equal(3, q1.GroupedTotal);
        Assert.All(q1.Cases, row => Assert.Null(row.CampaignCount));
        // None of them has a differing campaignKey, so HasDifferingReport MUST be null (no false "Differs" badge!)
        Assert.All(q1.Cases, row => Assert.Null(row.HasDifferingReport));

        // SameEmail.CanBeClosedWith also rejects `b` (extra attachment activity) and `c` (reporter answered)
        var same1 = (await analyst.GetFromJsonAsync(
            $"/api/v1/cases/{a.CaseId}/same-email",
            NineLivesJsonContext.Default.SameEmailCases))!;
        Assert.Empty(same1.Cases);

        // 2. Handover notes longer than 240 chars differing only after char 240 MUST NOT collide into one bucket
        var prefix = new string('A', 250);
        var d = await UploadReportAsync(analyst, ReportedEmail("Di", subject: "Long note test"));
        var e = await UploadReportAsync(analyst, ReportedEmail("Eli", subject: "Long note test"));
        using (var r1 = await analyst.PostAsJsonAsync(
            "/api/v1/cases/assign",
            new AssignCasesRequest("night@contoso.example", [new CaseOwner(d.CaseId, string.Empty)], prefix + "-ONE"),
            NineLivesJsonContext.Default.AssignCasesRequest))
        {
            r1.EnsureSuccessStatusCode();
        }

        using (var r2 = await analyst.PostAsJsonAsync(
            "/api/v1/cases/assign",
            new AssignCasesRequest("night@contoso.example", [new CaseOwner(e.CaseId, string.Empty)], prefix + "-TWO"),
            NineLivesJsonContext.Default.AssignCasesRequest))
        {
            r2.EnsureSuccessStatusCode();
        }

        var qLong = (await analyst.GetFromJsonAsync(
            "/api/v1/cases/queue?status=active&assignedTo=night@contoso.example&groupCampaigns=true&limit=50",
            NineLivesJsonContext.Default.CaseQueueResponse))!;
        Assert.Equal(2, qLong.GroupedTotal);
        Assert.All(qLong.Cases, row => Assert.Null(row.CampaignCount));

        // 3. Jointly handed-over then unassigned (cleared assignee) reports stay grouped AND closable together
        var f = await UploadReportAsync(analyst, ReportedEmail("Fay", subject: "Cleared assignee test"));
        var g = await UploadReportAsync(analyst, ReportedEmail("Gus", subject: "Cleared assignee test"));
        using (var assign = await analyst.PostAsJsonAsync(
            "/api/v1/cases/assign",
            new AssignCasesRequest(string.Empty, [new CaseOwner(f.CaseId, string.Empty), new CaseOwner(g.CaseId, string.Empty)], "Returned to pool"),
            NineLivesJsonContext.Default.AssignCasesRequest))
        {
            assign.EnsureSuccessStatusCode();
        }

        var sameCleared = (await analyst.GetFromJsonAsync(
            $"/api/v1/cases/{f.CaseId}/same-email",
            NineLivesJsonContext.Default.SameEmailCases))!;
        Assert.Single(sameCleared.Cases, x => x.CaseId == g.CaseId);

        // 4. Individual note added without FirstLookUtc (e.g. API-key PATCH) must NOT be hidden by a later shared handover,
        //    and a shared handover note must NOT cause FindEarlierLook() to backdate FirstLookUtc on a later individual update.
        var h = await UploadReportAsync(analyst, ReportedEmail("Hal", subject: "Handover provenance test"));
        var i = await UploadReportAsync(analyst, ReportedEmail("Ida", subject: "Handover provenance test"));
        var j = await UploadReportAsync(analyst, ReportedEmail("Jon", subject: "Handover provenance test"));

        // Simulate an API-key PATCH that adds an individual "Added a note" without setting FirstLookUtc
        await store.UpdateCaseAsync(
            h.CaseId,
            x => x.WithActivity("playbook@api.ninelives.local", "Added a note", "Automated enrichment note"),
            CancellationToken.None);

        // Now bulk-hand over all three with a shared handover note
        var handoverTimeBefore = DateTimeOffset.UtcNow.AddSeconds(-1);
        using (var hoResp = await analyst.PostAsJsonAsync(
            "/api/v1/cases/assign",
            new AssignCasesRequest(
                "night2@contoso.example",
                [new CaseOwner(h.CaseId, string.Empty), new CaseOwner(i.CaseId, string.Empty), new CaseOwner(j.CaseId, string.Empty)],
                "Shared shift note"),
            NineLivesJsonContext.Default.AssignCasesRequest))
        {
            hoResp.EnsureSuccessStatusCode();
        }

        // `i` and `j` stay grouped together; `h` MUST stand alone because it has an individual "Added a note"
        var qProv = (await analyst.GetFromJsonAsync(
            "/api/v1/cases/queue?status=active&assignedTo=night2@contoso.example&groupCampaigns=true&limit=50",
            NineLivesJsonContext.Default.CaseQueueResponse))!;
        Assert.Equal(2, qProv.GroupedTotal);
        var provGroup = Assert.Single(qProv.Cases, row => row.CampaignCount == 2);
        Assert.Equivalent(new[] { i.CaseId, j.CaseId }, provGroup.GroupedCases!.Select(m => m.CaseId).ToArray());
        Assert.Contains(qProv.Cases, row => row.CaseId == h.CaseId && row.CampaignCount is null);

        var sameProv = (await analyst.GetFromJsonAsync(
            $"/api/v1/cases/{i.CaseId}/same-email",
            NineLivesJsonContext.Default.SameEmailCases))!;
        Assert.Single(sameProv.Cases, x => x.CaseId == j.CaseId);

        // Backdate the shared handover activity on `i` by 1 hour, then make an individual update as a human analyst:
        // FirstLookUtc must be ~now, NOT backdated to the shared handover note timestamp!
        var oneHourAgo = DateTimeOffset.UtcNow.AddHours(-1);
        await store.UpdateCaseAsync(
            i.CaseId,
            x => x with
            {
                Activity = [.. (x.Activity ?? []).Select(act => act.Summary == CaseActivity.HandoverNoteSummary ? act with { AtUtc = oneHourAgo } : act)]
            },
            CancellationToken.None);

        using (var humanPatch = await analyst.PatchAsJsonAsync(
            $"/api/v1/cases/{i.CaseId}",
            new UpdateCaseRequest(Comment: "Human analyst first look"),
            NineLivesJsonContext.Default.UpdateCaseRequest))
        {
            humanPatch.EnsureSuccessStatusCode();
        }

        var looked = (await store.GetCaseAsync(i.CaseId))!;
        Assert.NotNull(looked.FirstLookUtc);
        Assert.True(looked.FirstLookUtc > handoverTimeBefore, $"Expected FirstLookUtc ({looked.FirstLookUtc:O}) to ignore shared handover note at {oneHourAgo:O}");

        // 5. Store mutations return the normalized CampaignKey immediately (both UpdateCaseAsync overloads & CreateCaseAsync)
        var beforeKey = looked.CampaignKey;
        Assert.NotNull(beforeKey);
        var updatedDirect = (await store.UpdateCaseAsync(
            i.CaseId,
            x => x with { Verdict = ThreatVerdict.Malicious },
            CancellationToken.None))!;
        Assert.NotEqual(beforeKey, updatedDirect.CampaignKey);
        Assert.Equal((await store.GetCaseAsync(i.CaseId))!.CampaignKey, updatedDirect.CampaignKey);

        var updatedAudited = (await store.UpdateCaseAsync(
            i.CaseId,
            x => x with { Verdict = ThreatVerdict.Benign },
            x => new LedgerEntry(AuditActor.System("test"), "case.update", "InvestigationCase", x.CaseId, "Success", new Dictionary<string, string>()),
            CancellationToken.None))!;
        Assert.NotEqual(updatedDirect.CampaignKey, updatedAudited.CampaignKey);
        Assert.Equal((await store.GetCaseAsync(i.CaseId))!.CampaignKey, updatedAudited.CampaignKey);
    }

    [Fact]
    public async Task StartupBackfill_PopulatesCampaignKeyForPreUpgradeActiveReportedEmails()
    {
        var tempDir = Directory.CreateTempSubdirectory("ninelives-campaign-backfill-");
        try
        {
            var dbPath = Path.Combine(tempDir.FullName, "legacy.db");
            var connStr = $"Data Source={dbPath};Pooling=False";
            var analyzer = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.example"]);

            InvestigationCase MakeEmailCase(string caseId, string reporter)
            {
                var analyzed = analyzer.Analyze("user-report.eml", Encoding.UTF8.GetBytes(ReportedEmail(reporter)));
                var original = analyzed.Attachments?.FirstOrDefault(a => a.Email is not null);
                return new InvestigationCase(
                    CaseId: caseId,
                    Title: "Reported email: Your new plan",
                    Source: InvestigationCase.UploadSource,
                    SentinelIncidentId: null,
                    SentinelIncidentNumber: null,
                    SentinelSubscriptionId: null,
                    SentinelResourceGroup: null,
                    SentinelWorkspaceName: null,
                    Severity: "Medium",
                    Status: CaseStatus.Open,
                    CreatedBy: "playbook@api.ninelives.local",
                    CreatedAtUtc: DateTimeOffset.UtcNow,
                    UpdatedAtUtc: DateTimeOffset.UtcNow,
                    RiskScore: 10,
                    Verdict: ThreatVerdict.Unknown,
                    RawInput: string.Empty,
                    ExtractedIocs: [],
                    PhishingInspections: [],
                    ArtifactAnalyses: [.. analyzed.WithAttachments()],
                    CyberbroReport: null,
                    Chambers: [])
                {
                    Reporter = new CaseReporter($"{reporter} <{reporter.ToLowerInvariant()}@contoso.example>", true, null)
                    {
                        Address = $"{reporter.ToLowerInvariant()}@contoso.example"
                    }
                };
            }

            using (var store = CreateFileStore(connStr))
            {
                await store.SaveCaseAsync(MakeEmailCase("CASE-OLD-1", "Ana"));
                await store.SaveCaseAsync(MakeEmailCase("CASE-OLD-2", "Bo"));
                await store.SaveCaseAsync(MakeEmailCase("CASE-OLD-CUSTOM-TITLE", "Di") with { Title = "Finance escalation ticket #42" });
                await store.SaveCaseAsync(MakeEmailCase("CASE-OLD-CLOSED", "Cy") with
                {
                    Status = CaseStatus.Closed,
                    Resolution = new CaseResolution(CaseClassification.TruePositive, "Closed before upgrade", "lead@contoso.example", DateTimeOffset.UtcNow)
                });
            }

            // Strip campaignKey from payload_json to simulate a pre-upgrade v1.1.2 database
            await using (var conn = new SqliteConnection(connStr))
            {
                await conn.OpenAsync();
                await using var cmd = conn.CreateCommand();
                cmd.CommandText = "UPDATE cases SET payload_json = json_remove(payload_json, '$.campaignKey');";
                await cmd.ExecuteNonQueryAsync();
            }

            using var upgraded = CreateFileStore(connStr);
            var queue = await upgraded.QueryCasesAsync(new CaseQuery([CaseStatus.Open], MostUrgentFirst: true) { GroupCampaigns = true });
            Assert.Equal(3, queue.Total);
            Assert.Equal(1, queue.GroupedTotal);
            var row = Assert.Single(queue.Cases);
            Assert.Equal(3, row.CampaignCount);

            // Closed and manually-titled pre-upgrade reports were also backfilled so campaign replies include them
            var primary = (await upgraded.GetCaseAsync("CASE-OLD-1"))!;
            Assert.NotNull(primary.CampaignKey);
            var (allInCampaign, totalInCampaign) = await upgraded.FindCasesByCampaignKeyAsync(primary.CampaignKey!);
            Assert.Equal(4, totalInCampaign);
            Assert.Contains(allInCampaign, x => x.CaseId == "CASE-OLD-CLOSED");
            Assert.Contains(allInCampaign, x => x.CaseId == "CASE-OLD-CUSTOM-TITLE");

            // CreateCaseAsync also returns the normalized CampaignKey immediately
            var created = await upgraded.CreateCaseAsync(
                MakeEmailCase("CASE-NEW-1", "Eve"),
                new LedgerEntry(AuditActor.System("test"), "case.create", "InvestigationCase", "CASE-NEW-1", "Success", new Dictionary<string, string>()));
            Assert.Equal(primary.CampaignKey, created.CampaignKey);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            tempDir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task OpenRedirectInQueryOrFragment_DoesNotCollideWithHarmlessGroup()
    {
        await using var factory = new GroupingApiFactory();
        using var analyst = await SignInAsync(factory, "ana@contoso.example", NineLivesRoles.SocAnalyst);

        static string MakeMail(string reporterName, string reporterEmail, string link) => string.Join("\r\n",
            $"Message-ID: <redir-{Guid.NewGuid():N}@contoso.example>",
            "Authentication-Results: mx.contoso.example; spf=pass smtp.mailfrom=contoso.example; dkim=pass header.d=contoso.example; dmarc=pass header.from=contoso.example",
            $"From: {reporterName} <{reporterEmail}>",
            "To: reports@contoso.example",
            "Subject: Reported Phishing: Monthly Partner Update",
            "MIME-Version: 1.0",
            "Content-Type: multipart/mixed; boundary=\"out\"",
            "",
            "--out",
            "Content-Type: text/plain",
            "",
            "--out",
            "Content-Type: message/rfc822",
            "",
            "Authentication-Results: mx.contoso.example; spf=pass smtp.mailfrom=partner-site.example; dkim=pass header.d=partner-site.example; dmarc=pass header.from=partner-site.example",
            "From: Partner <news@partner-site.example>",
            $"To: {reporterEmail}",
            "Subject: Monthly Partner Update",
            "Content-Type: text/plain",
            "",
            $"Read the update here: {link}",
            "--out--",
            "");

        var harmless1 = await UploadReportAsync(analyst, MakeMail("Alice", "alice@contoso.example", "https://partner-site.example/go?u=alice&id=101"));
        var harmless2 = await UploadReportAsync(analyst, MakeMail("Bob", "bob@contoso.example", "https://partner-site.example/go?u=bob@contoso.example&id=202"));
        var evilQuery = await UploadReportAsync(analyst, MakeMail("Cara", "cara@contoso.example", "https://partner-site.example/go?to=https://evil-phish.invalid/login"));
        var evilEncoded = await UploadReportAsync(analyst, MakeMail("Dan", "dan@contoso.example", "https://partner-site.example/go?to=%68%74%74%70%73%3a%2f%2fevil-phish.invalid%2flogin"));
        var evilDomain = await UploadReportAsync(analyst, MakeMail("Eli", "eli@contoso.example", "https://partner-site.example/go?dest=evil-creds.invalid/steal"));
        var evilFragment = await UploadReportAsync(analyst, MakeMail("Fay", "fay@contoso.example", "https://partner-site.example/go#https://evil-stage2.invalid/drop"));
        var evilRelPath = await UploadReportAsync(analyst, MakeMail("Gus", "gus@contoso.example", "https://partner-site.example/go?next=/steal"));
        var evilPadded = await UploadReportAsync(analyst, MakeMail("Hal", "hal@contoso.example", $"https://partner-site.example/go?p={new string('a', 8300)}&to=https%3A%2F%2Fevil%2Einvalid"));
        var evilIpv4 = await UploadReportAsync(analyst, MakeMail("Ivy", "ivy@contoso.example", "https://partner-site.example/go?to=203.0.113.10"));
        var evilIpv6 = await UploadReportAsync(analyst, MakeMail("Jon", "jon@contoso.example", "https://partner-site.example/go?to=[2001:db8::1]"));
        var evilIdn = await UploadReportAsync(analyst, MakeMail("Kim", "kim@contoso.example", "https://partner-site.example/go?to=evil.рф"));
        var evilTabScheme = await UploadReportAsync(analyst, MakeMail("Leo", "leo@contoso.example", "https://partner-site.example/go?to=java%09script%3Aalert(1)"));
        var evilTriple = await UploadReportAsync(analyst, MakeMail("Mia", "mia@contoso.example", "https://partner-site.example/go?next=%25252Fsteal"));
        var evilTelScheme = await UploadReportAsync(analyst, MakeMail("Ned", "ned@contoso.example", "https://partner-site.example/go?to=tel%3A%2B12025550123"));
        var evilSpacedScheme = await UploadReportAsync(analyst, MakeMail("Ora", "ora@contoso.example", "https://partner-site.example/go?to=%20javascript%3Aalert(1)"));
        var evilPlusScheme = await UploadReportAsync(analyst, MakeMail("Pia", "pia@contoso.example", "https://partner-site.example/go?to=+tel%3A%2B12025550123"));
        var devTld = await UploadReportAsync(analyst, MakeMail("Dev Patel", "dev.patel@contoso.example", "https://partner-site.example/go?to=evil.dev"));

        Assert.NotNull(harmless1.CampaignKey);
        // Ordinary per-recipient tracking params still collapse into one campaign group
        Assert.Equal(harmless1.CampaignKey, harmless2.CampaignKey);
        // Every open-redirect / fragment / path / padded / IP / IDN / control-char / triple-encoded / unlisted-scheme / TLD-name variant MUST stay outside the harmless group
        foreach (var smuggled in new[] { evilQuery, evilEncoded, evilDomain, evilFragment, evilRelPath, evilPadded, evilIpv4, evilIpv6, evilIdn, evilTabScheme, evilTriple, evilTelScheme, evilSpacedScheme, evilPlusScheme, devTld })
        {
            Assert.NotEqual(harmless1.CampaignKey, smuggled.CampaignKey);
        }

        var queue = (await analyst.GetFromJsonAsync(
            "/api/v1/cases/queue?status=active&groupCampaigns=true&limit=50",
            NineLivesJsonContext.Default.CaseQueueResponse))!;
        var harmlessGroup = Assert.Single(queue.Cases, c => c.CampaignCount == 2);
        Assert.Equal(2, harmlessGroup.GroupedCases!.Count);
        Assert.DoesNotContain(harmlessGroup.GroupedCases, m => m.CaseId == evilQuery.CaseId || m.CaseId == evilPadded.CaseId || m.CaseId == evilIpv4.CaseId || m.CaseId == devTld.CaseId);
    }

    [Fact]
    public async Task CorporateDisplayNameGreetings_AndShortStopwordMailboxes_StillGroupTogether()
    {
        await using var factory = new GroupingApiFactory();
        using var analyst = await SignInAsync(factory, "ana@contoso.example", NineLivesRoles.SocAnalyst);

        static string MakeGreetingReport(string displayName, string email, string greeting, string bodyExtra) => string.Join("\r\n",
            $"Message-ID: <disp-{Guid.NewGuid():N}@contoso.example>",
            "Authentication-Results: mx.contoso.example; spf=pass smtp.mailfrom=contoso.example; dkim=pass header.d=contoso.example; dmarc=pass header.from=contoso.example",
            $"From: {displayName} <{email}>",
            "To: reports@contoso.example",
            "Subject: Reported Phishing: Password Expiring Today",
            "MIME-Version: 1.0",
            "Content-Type: multipart/mixed; boundary=\"out\"",
            "",
            "--out",
            "Content-Type: text/plain",
            "",
            "--out",
            "Content-Type: message/rfc822",
            "",
            "From: Helpdesk <it@fake-helpdesk.invalid>",
            $"To: {displayName} <{email}>",
            "Subject: Password Expiring Today",
            "Content-Type: text/plain",
            "",
            $"{greeting} Please review it and pay it today at https://fake-helpdesk.invalid/keep?u={Uri.EscapeDataString(email)}{bodyExtra}",
            "--out--",
            "");

        var jane = await UploadReportAsync(analyst, MakeGreetingReport("Jane Smith", "jsmith@contoso.example", "Hello Jane,", string.Empty));
        var bhanu = await UploadReportAsync(analyst, MakeGreetingReport("Bhanu Patel", "bpatel@contoso.example", "Hello Bhanu,", string.Empty));
        var mei = await UploadReportAsync(analyst, MakeGreetingReport("Mei Chen", "mchen@contoso.example", "Hello Mei,", string.Empty));

        // Short stopword mailbox "it@contoso.example" must not corrupt "it" in ordinary body text and split the campaign
        var itDesk = await UploadReportAsync(analyst, MakeGreetingReport("IT Desk", "it@contoso.example", "Hello,", string.Empty));
        var sarah = await UploadReportAsync(analyst, MakeGreetingReport("Sarah Lee", "sarah.lee@contoso.example", "Hello,", string.Empty));

        // Shared mailbox "payroll@contoso.example" must not strip security-relevant noun "payroll" (so it stays identical to Sarah reporting the same email)
        var payrollMail = await UploadReportAsync(analyst, MakeGreetingReport("Payroll", "payroll@contoso.example", "Hello,", " Update payroll details."));
        var sarahPayrollMail = await UploadReportAsync(analyst, MakeGreetingReport("Sarah Lee", "sarah.lee@contoso.example", "Hello,", " Update payroll details."));

        // Unverified external report sender cannot use their display name ("evil invalid") to scrub attacker text into a colleague's group
        var externalReport = string.Join("\r\n",
            $"Message-ID: <ext-{Guid.NewGuid():N}@external.invalid>",
            "From: External Poison <attacker@external.invalid>",
            "To: reports@contoso.example",
            "Subject: Reported Phishing: Password Expiring Today",
            "MIME-Version: 1.0",
            "Content-Type: multipart/mixed; boundary=\"out\"",
            "",
            "--out",
            "Content-Type: text/plain",
            "",
            "--out",
            "Content-Type: message/rfc822",
            "",
            "From: Helpdesk <it@fake-helpdesk.invalid>",
            "To: attacker@external.invalid",
            "Subject: Password Expiring Today",
            "Content-Type: text/plain",
            "",
            "Hello External, Please review it and pay it today at https://fake-helpdesk.invalid/keep?u=attacker%40external.invalid",
            "--out--",
            "");
        var externalCase = await UploadReportAsync(analyst, externalReport);

        Assert.NotNull(jane.CampaignKey);
        Assert.Equal(jane.CampaignKey, bhanu.CampaignKey);
        Assert.Equal(jane.CampaignKey, mei.CampaignKey);
        Assert.NotNull(itDesk.CampaignKey);
        Assert.Equal(itDesk.CampaignKey, sarah.CampaignKey);
        Assert.Equal(payrollMail.CampaignKey, sarahPayrollMail.CampaignKey);
        Assert.NotEqual(jane.CampaignKey, externalCase.CampaignKey);

        // Display-name tokens MUST NEVER mutate URL destination hosts (Jane vs Bhanu linking to different domains stay distinct)
        var janeHost = await UploadReportAsync(analyst, MakeGreetingReport("Jane Smith", "jsmith@contoso.example", "Hello,", " See https://jane-review.invalid/plan"));
        var bhanuHost = await UploadReportAsync(analyst, MakeGreetingReport("Bhanu Patel", "bpatel@contoso.example", "Hello,", " See https://bhanu-review.invalid/plan"));
        Assert.NotEqual(janeHost.CampaignKey, bhanuHost.CampaignKey);

        // Common English word/name homonyms ("Will", "May") stay intact in body prose while still collapsing in greetings;
        // generic role nouns ("Team") are not stripped even in greetings.
        var willHomonym = await UploadReportAsync(analyst, MakeGreetingReport("Will Smith", "wsmith@contoso.example", "Hello Will,", " We will send an update tomorrow."));
        var janeHomonym = await UploadReportAsync(analyst, MakeGreetingReport("Jane Doe", "jdoe@contoso.example", "Hello Jane,", " We will send an update tomorrow."));
        Assert.Equal(willHomonym.CampaignKey, janeHomonym.CampaignKey);

        var teamGreeting = await UploadReportAsync(analyst, MakeGreetingReport("IT Team", "itteam@contoso.example", "Hello Team,", string.Empty));
        var sarahTeamGreeting = await UploadReportAsync(analyst, MakeGreetingReport("Sarah Lee", "sarah.lee@contoso.example", "Hello Team,", string.Empty));
        Assert.Equal(teamGreeting.CampaignKey, sarahTeamGreeting.CampaignKey);
    }

    private static SqliteAuditAndCaseStore CreateFileStore(string connectionString) =>
        new(
            Options.Create(new StorageOptions { SqliteConnectionString = connectionString }),
            new AuditHashChain(),
            NullLogger<SqliteAuditAndCaseStore>.Instance);

    private static async Task<InvestigationCase> UploadReportAsync(HttpClient client, string eml)
    {
        using var content = new ByteArrayContent(Encoding.UTF8.GetBytes(eml));
        content.Headers.ContentType = new MediaTypeHeaderValue("message/rfc822");
        using var response = await client.PostAsync("/api/v1/artifacts/analyze?fileName=user-report.eml&runCyberbroHashLookup=false&runPhishingInspection=false", content);
        response.EnsureSuccessStatusCode();
        var analyzed = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!;
        var fetched = await client.GetFromJsonAsync($"/api/v1/cases/{analyzed.CaseId}", NineLivesJsonContext.Default.InvestigationCase);
        return fetched!;
    }

    private static async Task<HttpClient> SignInAsync(WebApplicationFactory<Program> factory, string email, string role)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var resp = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login",
            new DevLoginRequest(email, null, [role]),
            NineLivesJsonContext.Default.DevLoginRequest);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", body!["token"]);
        return client;
    }

    private sealed class GroupingApiFactory : WebApplicationFactory<Program>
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
                ["Defender:ProtectedDomains:0"] = "contoso.example",
                ["Security:EnableDevBootstrapAuth"] = "true"
            }));
        }
    }
}
