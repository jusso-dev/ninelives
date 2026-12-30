using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Api;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Persistence;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Regression tests for Round 14 findings against published v1.2.12:
/// - (0a) Automation 409 on a human-closed case returns distinct non-retryable error code CaseClosedByAnalyst
///   (keeping CaseChanged for stale expectedActivityCount).
/// - (0b) Dark-mode @media CSS does not hide light-mode newsletter content, Outlook <!--[if mso]> content is read,
///   and stripped hidden HTML text is captured in EmailSummary.HiddenText, shown in CaseReport, and cleared by redaction.
/// - (0c) Refused --restore prints concrete recovery guidance; backups after retention pruning and backward clock steps restore cleanly.
/// - (0d) Transport-written Received: ... for <mailbox@domain> enables grouping behind cloud gateways and forwarding rules
///   when Defender:ProtectedDomains is unset, without trusting sender-controlled To/Cc headers.
/// - (1A) Boilerplate reporting subjects (e.g. "FW: Suspicious email") do not break campaign grouping, colleague forwards with a
///   short note ("I clicked this link!") are recognized as reported emails, and clickers surface at the top of sort=urgent even
///   when dead holiday links leave riskScore at 0.
/// - (2A) Stage-1 compromised-supplier BEC asking to hold off on the old bank account / move to a new banking partner triggers
///   NL-MAIL-014 even before account numbers are sent, while bank security warnings stay Benign.
/// - (2B) Pure vector-drawn PDFs with no extractable text and no decoded QR code report an explicit Not Checked gap (Unknown, not Benign).
/// - (2C) Bulk close tags each case.update audit entry with bulkClose=true and bulkBatchSize so burying a Suspicious/Malicious case
///   inside a bulk FalsePositive close is immediately queryable in the audit ledger.
/// </summary>
[Collection("DatabaseMaintenance")]
public sealed class Round14HardeningTests
{
    private const string AdminKey = "round14-admin-key-98765432109876543210987654";
    private const string SoarKey = "round14-soar-key-987654321098765432109876543";
    private static readonly string SessionKey = Convert.ToBase64String(Enumerable.Range(10, 32).Select(i => (byte)i).ToArray());

    // =========================================================================
    // (0a) DISTINCT NON-RETRYABLE 409 CaseClosedByAnalyst
    // =========================================================================

    [Fact]
    public async Task AutomationOnHumanClosedCase_ReturnsCaseClosedByAnalyst_WhileStaleActivityCountReturnsCaseChanged()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"nl-r14-409-{Guid.NewGuid():N}.db");
        try
        {
            await using var factory = CreateApiFactory(dbPath);
            using var analyst = await SignInAnalystAsync(factory);

            var createResp = await analyst.PostAsJsonAsync(
                "/api/v1/cases",
                new CreateCaseRequest("Playbook 409 Distinction", "https://example.invalid/p409", TargetUrl: null, Severity: null, RunPhishingInspection: false, RunCyberbro: false),
                NineLivesJsonContext.Default.CreateCaseRequest);
            Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
            var created = await createResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase);
            Assert.NotNull(created);

            // Optimistic concurrency mismatch while open must still return CaseChanged.
            using var soar = factory.CreateClient();
            soar.DefaultRequestHeaders.Add("X-API-Key", SoarKey);
            var addNote = await analyst.PatchAsJsonAsync(
                $"/api/v1/cases/{created!.CaseId}",
                new UpdateCaseRequest(Comment: "Analyst note"),
                NineLivesJsonContext.Default.UpdateCaseRequest);
            Assert.Equal(HttpStatusCode.OK, addNote.StatusCode);

            var staleResp = await soar.PatchAsJsonAsync(
                $"/api/v1/cases/{created.CaseId}",
                new UpdateCaseRequest(Severity: "Low", ExpectedActivityCount: 0),
                NineLivesJsonContext.Default.UpdateCaseRequest);
            Assert.Equal(HttpStatusCode.Conflict, staleResp.StatusCode);
            var staleErr = await staleResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse);
            Assert.Equal("CaseChanged", staleErr?.Error);

            // Human analyst closes the case; automation non-note PATCH must return distinct CaseClosedByAnalyst.
            var closeResp = await analyst.PatchAsJsonAsync(
                $"/api/v1/cases/{created.CaseId}",
                new UpdateCaseRequest(Status: CaseStatus.Closed, Classification: CaseClassification.TruePositive, Comment: "Confirmed malicious"),
                NineLivesJsonContext.Default.UpdateCaseRequest);
            Assert.Equal(HttpStatusCode.OK, closeResp.StatusCode);

            var lockedResp = await soar.PatchAsJsonAsync(
                $"/api/v1/cases/{created.CaseId}",
                new UpdateCaseRequest(Severity: "Low", Comment: "Playbook result"),
                NineLivesJsonContext.Default.UpdateCaseRequest);
            Assert.Equal(HttpStatusCode.Conflict, lockedResp.StatusCode);
            var lockedErr = await lockedResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse);
            Assert.Equal("CaseClosedByAnalyst", lockedErr?.Error);

            // Fallback to note-only PATCH succeeds without losing the playbook result.
            var noteFallback = await soar.PatchAsJsonAsync(
                $"/api/v1/cases/{created.CaseId}",
                new UpdateCaseRequest(Comment: "Playbook result"),
                NineLivesJsonContext.Default.UpdateCaseRequest);
            Assert.Equal(HttpStatusCode.OK, noteFallback.StatusCode);
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // (0b) DARK MODE, OUTLOOK MSO CONDITIONAL, AND HIDDEN TEXT VISIBILITY
    // =========================================================================

    [Fact]
    public void HtmlPreview_PreservesDarkModeAndOutlookMsoContent_AndCapturesHiddenTextForCaseReport()
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());

        var darkModeEml = BuildHtmlEmail(
            "<style>@media (prefers-color-scheme: dark) { .light-logo { display: none; } }</style>" +
            "<div class=\"light-logo\">Acme Brand Banner</div><p>Main Event Invitation: Friday 3pm</p>");
        var darkAnalyzed = analyzer.Analyze("dark.eml", Encoding.UTF8.GetBytes(darkModeEml));
        Assert.Contains("Acme Brand Banner", darkAnalyzed.Email!.Text, StringComparison.Ordinal);
        Assert.Contains("Main Event Invitation: Friday 3pm", darkAnalyzed.Email.Text, StringComparison.Ordinal);

        var msoEml = BuildHtmlEmail(
            "<!--[if mso]><p>Outlook Desktop Event: Room 4B at 10am</p><![endif]-->" +
            "<!--[if !mso]><!--><p>Modern Client Event: Room 4B at 10am</p><!--<![endif]-->");
        var msoAnalyzed = analyzer.Analyze("mso.eml", Encoding.UTF8.GetBytes(msoEml));
        Assert.Equal("Modern Client Event: Room 4B at 10am", msoAnalyzed.Email!.Text);
        Assert.Contains("Outlook Desktop Event: Room 4B at 10am", msoAnalyzed.Email.HiddenText, StringComparison.Ordinal);

        var hiddenEml = BuildHtmlEmail(
            "<style>.cloak{display:none}</style>" +
            "<div class=\"cloak\">Hidden prompt keyword XYZ123</div>" +
            "<div style=\"color:transparent\">Transparent filler ABC789</div>" +
            "<p>Visible invoice summary</p>");
        var hiddenAnalyzed = analyzer.Analyze("hidden.eml", Encoding.UTF8.GetBytes(hiddenEml));
        Assert.Equal("Visible invoice summary", hiddenAnalyzed.Email!.Text);
        Assert.NotNull(hiddenAnalyzed.Email.HiddenText);
        Assert.Contains("Hidden prompt keyword XYZ123", hiddenAnalyzed.Email.HiddenText, StringComparison.Ordinal);
        Assert.Contains("Transparent filler ABC789", hiddenAnalyzed.Email.HiddenText, StringComparison.Ordinal);

        var forcedColorsNoneEml = BuildHtmlEmail(
            "<style>@media (forced-colors: none) { .decoy { display: none; } }</style>" +
            "<div class=\"decoy\">Hidden decoy noise</div><p>Real visible lure</p>");
        var forcedColorsAnalyzed = analyzer.Analyze("forced-none.eml", Encoding.UTF8.GetBytes(forcedColorsNoneEml));
        Assert.Equal("Real visible lure", forcedColorsAnalyzed.Email!.Text);
        Assert.Contains("Hidden decoy noise", forcedColorsAnalyzed.Email.HiddenText, StringComparison.Ordinal);

        // CaseReport must surface hidden text so analysts & reviewers can see that text was hidden and what it said.
        var t0 = DateTimeOffset.UtcNow;
        var sampleCase = new InvestigationCase(
            "CASE-20261231-HIDDEN1", "Hidden HTML Case", "SampleUpload", null, null, null, null, null,
            "Low", CaseStatus.Open, "alice@corp.example", t0, t0, 0, ThreatVerdict.Benign,
            "hidden.eml", [], [], [hiddenAnalyzed], null, []);
        var reportHtml = Encoding.UTF8.GetString(CaseReport.Write(
            sampleCase,
            new CaseReportOrigin("alice@corp.example", new AuditEntry(1, "e1", t0, "alice@corp.example", "SocAnalyst", "SAML2", "127.0.0.1", "case.export.report", "InvestigationCase", sampleCase.CaseId, "Success", "{}", "0", "abc"), "1.2.13", "https://soc.corp.example", []),
            withNotes: true));
        Assert.Contains("Hidden text removed from the preview", reportHtml, StringComparison.Ordinal);
        Assert.Contains("Hidden prompt keyword XYZ123", reportHtml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RedactPersonalData_ClearsEmailHiddenText()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"nl-r14-redact-{Guid.NewGuid():N}.db");
        try
        {
            await using var factory = CreateApiFactory(dbPath);
            using var admin = factory.CreateClient();
            admin.DefaultRequestHeaders.Add("X-API-Key", AdminKey);

            var hiddenEml = BuildHtmlEmail("<div style=\"display:none\">Alice Private Preheader</div><p>Visible text</p>");
            using var content = new ByteArrayContent(Encoding.UTF8.GetBytes(hiddenEml));
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
            var upload = await admin.PostAsync("/api/v1/artifacts/analyze?fileName=preheader.eml&runPhishingInspection=false&runCyberbroHashLookup=false", content);
            Assert.Equal(HttpStatusCode.OK, upload.StatusCode);
            var analyzed = await upload.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult);
            Assert.NotNull(analyzed?.CaseId);

            var before = await admin.GetFromJsonAsync($"/api/v1/cases/{analyzed!.CaseId}", NineLivesJsonContext.Default.InvestigationCase);
            Assert.Contains("Alice Private Preheader", before!.ArtifactAnalyses[0].Email!.HiddenText, StringComparison.Ordinal);

            var redact = await admin.PostAsJsonAsync(
                $"/api/v1/cases/{analyzed.CaseId}/redact-personal-data",
                new RedactPersonalDataRequest("Erasure request"),
                NineLivesJsonContext.Default.RedactPersonalDataRequest);
            Assert.Equal(HttpStatusCode.OK, redact.StatusCode);

            var after = await admin.GetFromJsonAsync($"/api/v1/cases/{analyzed.CaseId}", NineLivesJsonContext.Default.InvestigationCase);
            Assert.Null(after!.ArtifactAnalyses[0].Email!.HiddenText);
            Assert.Null(after.ArtifactAnalyses[0].Email!.Text);

            // HiddenText truncation must stay strictly within 2,000 characters including the ellipsis.
            var longHidden = new string('H', 2_005);
            var longEml = BuildHtmlEmail($"<div style=\"display:none\">{longHidden}</div><p>Visible</p>");
            var local = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("long-hidden.eml", Encoding.UTF8.GetBytes(longEml));
            Assert.NotNull(local.Email?.HiddenText);
            Assert.True(local.Email!.HiddenText!.Length <= 2_000, $"Expected HiddenText <= 2000 chars, got {local.Email.HiddenText.Length}.");
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // (0c) ACTIONABLE --restore REFUSAL GUIDANCE & RETENTION-PRUNED BACKUPS
    // =========================================================================

    [Fact]
    public async Task Restore_RefusedBackupPrintsRecoverySteps_AndRetentionPrunedBackupRestoresCleanly()
    {
        var dir = Directory.CreateTempSubdirectory("nl-r14-bak-");
        try
        {
            var live = Path.Combine(dir.FullName, "live.db");
            var backup = Path.Combine(dir.FullName, "backup.db");
            var tampered = Path.Combine(dir.FullName, "tampered.db");
            var fresh = Path.Combine(dir.FullName, "fresh.db");
            var t0 = new DateTimeOffset(2026, 1, 10, 9, 0, 0, TimeSpan.Zero);

            using (UseDatabase(live))
            {
                await using (var store = OpenStore(live))
                {
                    await store.InitializeAsync();
                    var actor = new AuditActor("alice@corp.example", NineLivesRoles.SocAnalyst, "SAML2", "127.0.0.1");

                    var oldClosed = new InvestigationCase(
                        "CASE-20260110-OLD001", "Old Closed Case", "Manual", null, null, null, null, null,
                        "Low", CaseStatus.Closed, "alice@corp.example", t0, t0, 0, ThreatVerdict.Benign,
                        "old", [], [], [], null, [])
                    {
                        Resolution = new CaseResolution(CaseClassification.FalsePositive, "Harmless", "alice@corp.example", t0) { Verdict = ThreatVerdict.Benign, RiskScore = 0 }
                    };
                    var keptOpen = new InvestigationCase(
                        "CASE-20261230-KEPT01", "Kept Active Case", "Manual", null, null, null, null, null,
                        "High", CaseStatus.Open, "alice@corp.example", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 80, ThreatVerdict.Malicious,
                        "kept", [], [], [], null, []);

                    await store.SaveCaseAsync(oldClosed);
                    await store.AppendAuditAsync(new LedgerEntry(actor, "case.create", "InvestigationCase", oldClosed.CaseId, "Success", new() { ["verdict"] = "Benign", ["riskScore"] = "0" }));
                    await store.AppendAuditAsync(new LedgerEntry(actor, "case.update", "InvestigationCase", oldClosed.CaseId, "Success", new() { ["status"] = "Closed", ["classification"] = "FalsePositive", ["verdict"] = "Benign", ["riskScore"] = "0" }));
                    await store.SaveCaseAsync(keptOpen);
                    await store.AppendAuditAsync(new LedgerEntry(actor, "case.create", "InvestigationCase", keptOpen.CaseId, "Success", new() { ["verdict"] = "Malicious", ["riskScore"] = "80" }));

                    // Run case retention deleting oldClosed while leaving audit_ledger intact.
                    var deleted = await store.DeleteClosedCasesAsync(DateTimeOffset.UtcNow.AddDays(-30), 100);
                    Assert.Equal(1, deleted);
                }

                Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
            }

            // Retention-pruned backup must restore cleanly.
            using (UseDatabase(fresh))
            {
                Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(backup));
            }

            // Tamper the remaining case verdict and verify stderr includes actionable recovery steps.
            File.Copy(backup, tampered);
            await using (var con = new SqliteConnection($"Data Source={tampered};Pooling=False"))
            {
                await con.OpenAsync();
                await using var cmd = con.CreateCommand();
                cmd.CommandText = "UPDATE cases SET verdict = 'Benign', risk_score = 0 WHERE case_id = 'CASE-20261230-KEPT01';";
                await cmd.ExecuteNonQueryAsync();
            }

            var fresh2 = Path.Combine(dir.FullName, "fresh2.db");
            var originalErr = Console.Error;
            using var errCapture = new StringWriter();
            try
            {
                Console.SetError(errCapture);
                using (UseDatabase(fresh2))
                {
                    Assert.Equal(1, await DatabaseMaintenance.RestoreAsync(tampered));
                }
            }
            finally
            {
                Console.SetError(originalErr);
            }

            var errText = errCapture.ToString();
            Assert.Contains("What to do:", errText, StringComparison.Ordinal);
            Assert.Contains("verify-ledger.py", errText, StringComparison.Ordinal);
            Assert.Contains("sqlite3 -readonly", errText, StringComparison.Ordinal);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { dir.Delete(true); } catch { /* ignore */ }
        }
    }

    // =========================================================================
    // (0d) CLOUD GATEWAY & FORWARDING RULE GROUPING VIA Received: ... for <addr>
    // =========================================================================

    [Fact]
    public void CampaignGrouping_GatewayAndForwardingReceivedForHeader_GroupsPersonalizedReportsWithoutTrustingToCc()
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());

        static string BuildGatewayReport(string name, string addr, int i, string receivedLine)
        {
            var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(addr));
            var inner =
                "From: Billing <billing@vendor.invalid>\r\n" +
                $"To: {name} <{addr}>\r\nSubject: Q1 Renewal\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
                $"<html><body><p>Hello {name},</p><p><a href=\"https://portal.vendor.invalid/r?u={b64}&amp;id={i}\">Renew</a></p></body></html>";
            return
                $"From: {name} <{addr}>\r\nTo: phish@corp.example\r\nSubject: FW: Suspicious email\r\n" +
                "Authentication-Results: us-smtp-inbound-1.mimecast.com; spf=pass smtp.mailfrom=corp.example; dkim=pass header.d=corp.example; dmarc=pass\r\n" +
                receivedLine + "\r\n" +
                "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"GW\"\r\n\r\n" +
                "--GW\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"reported.eml\"\r\n\r\n" +
                inner + "\r\n--GW--\r\n";
        }

        const string received = "Received: from mail.corp.example by us-smtp-inbound-1.mimecast.com with ESMTPS for <phish@corp.example>; Thu, 31 Dec 2026 00:00:00 +0000";
        var r1 = StaticArtifactAnalyzer.FindReportedEmail(analyzer.Analyze("gw1.eml", Encoding.UTF8.GetBytes(BuildGatewayReport("Employee 001", "emp001@corp.example", 1, received))));
        var r2 = StaticArtifactAnalyzer.FindReportedEmail(analyzer.Analyze("gw2.eml", Encoding.UTF8.GetBytes(BuildGatewayReport("Employee 002", "emp002@corp.example", 2, received))));
        Assert.NotNull(r1?.Email?.Fingerprint);
        Assert.Equal(r1!.Email!.Fingerprint, r2?.Email?.Fingerprint);

        // External sender spoofing To: alias@evil.example (BCC to phish@corp.example) must still stay separate.
        var attackerInner =
            "From: Billing <billing@vendor.invalid>\r\nTo: Alice <alice@corp.example>\r\nSubject: Q1 Renewal\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
            "<html><body><p>Hello Alice Approved,</p><p><a href=\"https://portal.vendor.invalid/r?id=9\">Renew</a></p></body></html>";
        var attackerOuter =
            "From: \"Alice Approved\" <mallory@evil.example>\r\nTo: alias@evil.example\r\nSubject: FW: Suspicious email\r\n" +
            "Authentication-Results: us-smtp-inbound-1.mimecast.com; spf=pass smtp.mailfrom=evil.example; dkim=pass header.d=evil.example; dmarc=pass\r\n" +
            received + "\r\n" +
            "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"GW\"\r\n\r\n" +
            "--GW\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"reported.eml\"\r\n\r\n" +
            attackerInner + "\r\n--GW--\r\n";
        var spoof = StaticArtifactAnalyzer.FindReportedEmail(analyzer.Analyze("spoof.eml", Encoding.UTF8.GetBytes(attackerOuter)));
        Assert.NotNull(spoof?.Email?.Fingerprint);
        Assert.NotEqual(r1.Email.Fingerprint, spoof!.Email!.Fingerprint);

        // A spoofed HELO "from for <phish@corp.example>" before "by <host>" must not confer corp.example reporting status.
        const string spoofedHeloReceived = "Received: from for <phish@corp.example> by us-smtp-inbound-1.mimecast.com with ESMTPS; Thu, 31 Dec 2026 00:00:00 +0000";
        var h1 = StaticArtifactAnalyzer.FindReportedEmail(analyzer.Analyze("helo1.eml", Encoding.UTF8.GetBytes(BuildGatewayReport("Employee 001", "emp001@corp.example", 1, spoofedHeloReceived))));
        var h2 = StaticArtifactAnalyzer.FindReportedEmail(analyzer.Analyze("helo2.eml", Encoding.UTF8.GetBytes(BuildGatewayReport("Employee 002", "emp002@corp.example", 2, spoofedHeloReceived))));
        Assert.NotNull(h1?.Email?.Fingerprint);
        Assert.NotNull(h2?.Email?.Fingerprint);
        Assert.NotEqual(h1!.Email!.Fingerprint, h2!.Email!.Fingerprint);
    }

    // =========================================================================
    // (1A) HOLIDAY BACKLOG: BOILERPLATE SUBJECTS, CLICKER RECOGNITION & URGENCY
    // =========================================================================

    [Fact]
    public async Task HolidayBacklog_BoilerplateSubjectsGroup_ForwardWithNoteIsRecognized_AndClickerSortsFirst()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"nl-r14-holiday-{Guid.NewGuid():N}.db");
        try
        {
            await using var factory = CreateApiFactory(dbPath, protectedDomain: "corp.example");
            using var admin = factory.CreateClient();
            admin.DefaultRequestHeaders.Add("X-API-Key", AdminKey);

            // 1. Seed a higher-risk (Suspicious 25) newsletter where nobody clicked.
            var noisy = BuildHtmlEmail("<form action=\"https://promo.invalid/x\"><input type=\"password\" name=\"p\"></form>");
            string noisyCaseId;
            using (var c = new ByteArrayContent(Encoding.UTF8.GetBytes(noisy)))
            {
                c.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
                var r = await admin.PostAsync("/api/v1/artifacts/analyze?fileName=noisy.eml&runPhishingInspection=false&runCyberbroHashLookup=false", c);
                Assert.Equal(HttpStatusCode.OK, r.StatusCode);
                noisyCaseId = (await r.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!.CaseId!;
            }

            // 2. Unverified external sender writing "I clicked and entered my password" must NOT outrank Suspicious cases or confirmed colleagues.
            var externalFlood =
                "From: Stranger <stranger@outside.invalid>\r\nTo: phish@corp.example\r\nSubject: Phishing: Test\r\n" +
                "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"EX\"\r\n\r\n" +
                "--EX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nI clicked the link and entered my password!\r\n" +
                "--EX\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"a.eml\"\r\n\r\n" +
                "From: x@outside.invalid\r\nTo: y@outside.invalid\r\nSubject: Hi\r\n\r\nHello\r\n--EX--\r\n";
            string externalCaseId;
            using (var c = new ByteArrayContent(Encoding.UTF8.GetBytes(externalFlood)))
            {
                c.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
                var r = await admin.PostAsync("/api/v1/artifacts/analyze?fileName=ext.eml&runPhishingInspection=false&runCyberbroHashLookup=false", c);
                Assert.Equal(HttpStatusCode.OK, r.StatusCode);
                externalCaseId = (await r.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!.CaseId!;
            }

            // 3. Upload 3 normal reports with boilerplate "FW: Suspicious email" and NO note, plus 1 confirmed colleague clicker with a note.
            string? clickerCaseId = null;
            for (var i = 1; i <= 4; i++)
            {
                var name = $"Employee {i:D3}";
                var addr = $"emp{i:D3}@corp.example";
                var note = i == 3 ? "I clicked this link on Dec 23 and entered my password!" : null;
                var inner =
                    "From: HR <hr@expired-holiday.invalid>\r\n" +
                    $"To: {name} <{addr}>\r\nSubject: Holiday Bonus Form\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
                    $"<html><body><p>Hello {name},</p><p><a href=\"https://expired-holiday.invalid/claim?rid={i}\">Claim</a></p></body></html>";
                var notePart = note is null ? string.Empty : $"--H\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{note}\r\n";
                var outerSubject = i == 3 ? "FW: Holiday Bonus Form" : "FW: Suspicious email";
                var outer =
                    $"From: {name} <{addr}>\r\nTo: phish@corp.example\r\nSubject: {outerSubject}\r\n" +
                    "Authentication-Results: mx.corp.example; spf=pass smtp.mailfrom=corp.example; dkim=pass header.d=corp.example; dmarc=pass\r\n" +
                    "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"H\"\r\n\r\n" +
                    notePart +
                    "--H\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"reported.eml\"\r\n\r\n" +
                    inner + "\r\n--H--\r\n";

                using var body = new ByteArrayContent(Encoding.UTF8.GetBytes(outer));
                body.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
                var resp = await admin.PostAsync($"/api/v1/artifacts/analyze?fileName=hol{i}.eml&runPhishingInspection=false&runCyberbroHashLookup=false", body);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
                var result = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult);
                if (i == 3)
                {
                    clickerCaseId = result!.CaseId;
                }
            }

            // Clicker case MUST be recognized as a reported email with the original subject and clicker message.
            var clickerCase = await admin.GetFromJsonAsync($"/api/v1/cases/{clickerCaseId}", NineLivesJsonContext.Default.InvestigationCase);
            Assert.NotNull(clickerCase?.Reporter);
            Assert.Contains("entered my password", clickerCase!.Reporter!.Message, StringComparison.Ordinal);
            Assert.Equal("Reported email: Holiday Bonus Form", clickerCase.Title);

            // In sort=urgent with groupCampaigns=true:
            // - Confirmed clicker (risk=0) MUST sort FIRST (ahead of Suspicious risk=25 newsletter)!
            // - Unverified external sender saying "clicked/password" MUST sort BELOW the Suspicious risk=25 case!
            // - The 3 boilerplate "FW: Suspicious email" reports MUST collapse into 1 grouped row (campaignCount = 3)!
            var queue = await admin.GetFromJsonAsync("/api/v1/cases/queue?status=active&sort=urgent&groupCampaigns=true&limit=20", NineLivesJsonContext.Default.CaseQueueResponse);
            Assert.NotNull(queue);
            Assert.Equal(clickerCaseId, queue!.Cases[0].CaseId);
            var noisyIdx = queue.Cases.ToList().FindIndex(c => c.CaseId == noisyCaseId);
            var externalIdx = queue.Cases.ToList().FindIndex(c => c.CaseId == externalCaseId);
            Assert.True(noisyIdx > 0 && externalIdx > noisyIdx, $"Expected Suspicious case ({noisyIdx}) above unverified external clicker ({externalIdx}).");
            Assert.Contains(queue.Cases, row => row.CampaignCount == 3 && row.ReporterMessage is null);

            // 4. Per-claim negation & affirmative-interaction checks against a risk=70 case:
            // - Curly-apostrophe negation ("I didn’t click"), "I have not opened it", and quoted "click here" must NOT beat risk=70.
            // - "I did not click at first, but then I entered my password" MUST still receive the 75-point floor and beat risk=70.
            var risk70Resp = await admin.PostAsJsonAsync(
                "/api/v1/cases",
                new CreateCaseRequest("Risk 70 Control", "https://control.invalid/a", TargetUrl: null, Severity: null, RunPhishingInspection: false, RunCyberbro: false),
                NineLivesJsonContext.Default.CreateCaseRequest);
            var risk70Id = (await risk70Resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!.CaseId;
            await using (var con = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
            {
                await con.OpenAsync();
                await using var cmd = con.CreateCommand();
                cmd.CommandText = "UPDATE cases SET risk_score = 70 WHERE case_id = @id;";
                cmd.Parameters.AddWithValue("@id", risk70Id);
                await cmd.ExecuteNonQueryAsync();
            }

            async Task<string> SubmitColleagueReportAsync(string tag, string message)
            {
                var eml =
                    $"From: Colleague <colleague-{tag}@corp.example>\r\nTo: phish@corp.example\r\nSubject: FW: Suspicious email\r\n" +
                    "Authentication-Results: mx.corp.example; spf=pass smtp.mailfrom=corp.example; dkim=pass header.d=corp.example; dmarc=pass\r\n" +
                    "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"M\"\r\n\r\n" +
                    $"--M\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{message}\r\n" +
                    "--M\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"a.eml\"\r\n\r\n" +
                    $"From: sender@outside.invalid\r\nTo: colleague-{tag}@corp.example\r\nSubject: Unique {tag}\r\n\r\nBody {tag}\r\n--M--\r\n";
                using var c = new ByteArrayContent(Encoding.UTF8.GetBytes(eml));
                c.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
                var r = await admin.PostAsync($"/api/v1/artifacts/analyze?fileName={tag}.eml&runPhishingInspection=false&runCyberbroHashLookup=false", c);
                Assert.Equal(HttpStatusCode.OK, r.StatusCode);
                return (await r.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!.CaseId!;
            }

            var curlyNegId = await SubmitColleagueReportAsync("curly", "I didn\u2019t click the link");
            var notOpenId = await SubmitColleagueReportAsync("notopen", "I have not opened it");
            var quotedId = await SubmitColleagueReportAsync("quoted", "The email says \"click here\". Is it safe?");
            var mixedYesId = await SubmitColleagueReportAsync("mixed", "I did not click at first, but then I entered my password");

            var queue2 = await admin.GetFromJsonAsync("/api/v1/cases/queue?status=active&sort=urgent&limit=50", NineLivesJsonContext.Default.CaseQueueResponse);
            var ids = queue2!.Cases.Select(c => c.CaseId).ToList();
            var r70Idx = ids.IndexOf(risk70Id);
            Assert.True(ids.IndexOf(mixedYesId) < r70Idx, "Mixed negation + entered password must outrank risk=70.");
            Assert.True(ids.IndexOf(curlyNegId) > r70Idx, "Curly-apostrophe negation must not outrank risk=70.");
            Assert.True(ids.IndexOf(notOpenId) > r70Idx, "Negated open must not outrank risk=70.");
            Assert.True(ids.IndexOf(quotedId) > r70Idx, "Quoted 'click here' must not outrank risk=70.");

            // 5. Confirmed colleague forwarding a binary Outlook .msg attachment as "FW: Invoice" with a click note is recognized as a report.
            var msgBytes = CompoundFileWriter.Write(
            [
                new Node("__properties_version1.0", new byte[32]),
                new Node("__substg1.0_001A001F", Encoding.Unicode.GetBytes("IPM.Note")),
                new Node("__substg1.0_0037001F", Encoding.Unicode.GetBytes("Invoice")),
                new Node("__substg1.0_1000001F", Encoding.Unicode.GetBytes("Please review attached invoice.")),
            ]);
            var msgReport =
                "From: Alice <alice@corp.example>\r\nTo: phish@corp.example\r\nSubject: FW: Invoice\r\n" +
                "Authentication-Results: mx.corp.example; spf=pass smtp.mailfrom=corp.example; dkim=pass header.d=corp.example; dmarc=pass\r\n" +
                "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"MSG\"\r\n\r\n" +
                "--MSG\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nI clicked the link in this invoice!\r\n" +
                "--MSG\r\nContent-Type: application/vnd.ms-outlook\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"invoice.msg\"\r\n\r\n" +
                Convert.ToBase64String(msgBytes) + "\r\n--MSG--\r\n";
            var msgResult = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["corp.example"]).Analyze("msg-report.eml", Encoding.UTF8.GetBytes(msgReport));
            Assert.NotNull(StaticArtifactAnalyzer.FindReportedEmail(msgResult));
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // (2A) STAGE-1 COMPROMISED SUPPLIER BEC WITHOUT ACCOUNT NUMBERS
    // =========================================================================

    [Fact]
    public void CompromisedSupplierBec_StageOneBankChangeWithoutAccountNumbers_MatchesNlMail014_WhileWarningStaysBenign()
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());

        var bec =
            "From: Sarah Jones <sarah@trusted-supplier.example>\r\n" +
            "To: Finance <finance@corp.example>\r\n" +
            "Subject: Re: December retainer\r\n" +
            "Authentication-Results: mx.corp.example; spf=pass smtp.mailfrom=trusted-supplier.example; dkim=pass header.d=trusted-supplier.example; dmarc=pass\r\n" +
            "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
            "Hi team,\r\n\r\nBefore you release the December payment, could you hold off on our old bank account? " +
            "We moved to a new banking partner this week — reply here and I'll send the updated remittance instructions.\r\n";
        var analyzedBec = analyzer.Analyze("bec.eml", Encoding.UTF8.GetBytes(bec));
        Assert.Equal(ThreatVerdict.Suspicious, analyzedBec.Verdict);
        Assert.Contains(analyzedBec.MatchedRules, r => r.RuleId == "NL-MAIL-014");

        var bankWarning =
            "From: Security <alerts@bank.example>\r\nTo: Finance <finance@corp.example>\r\nSubject: Fraud prevention\r\n" +
            "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
            "Reminder: we will never email you our new bank details. Beware of invoice emails asking you to hold off on the old bank account.\r\n";
        var analyzedWarning = analyzer.Analyze("warning.eml", Encoding.UTF8.GetBytes(bankWarning));
        Assert.Equal(ThreatVerdict.Benign, analyzedWarning.Verdict);
        Assert.DoesNotContain(analyzedWarning.MatchedRules, r => r.RuleId == "NL-MAIL-014");

        // Generic SaaS/portal billing notice without a bank-account change must stay Benign.
        var saasBilling =
            "From: Billing <billing@saas-vendor.example>\r\nTo: Finance <finance@corp.example>\r\nSubject: Billing Portal\r\n" +
            "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
            "Please review our updated payment information on our billing portal for credit card subscriptions.\r\n";
        var analyzedSaas = analyzer.Analyze("saas.eml", Encoding.UTF8.GetBytes(saasBilling));
        Assert.Equal(ThreatVerdict.Benign, analyzedSaas.Verdict);
        Assert.DoesNotContain(analyzedSaas.MatchedRules, r => r.RuleId == "NL-MAIL-014");

        // Direct request from sender ("We are asking you to use our new bank details...") must retain NL-MAIL-014.
        var directAsk =
            "From: Sarah <sarah@trusted-supplier.example>\r\nTo: Finance <finance@corp.example>\r\nSubject: Account update\r\n" +
            "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
            "We are asking you to use our new bank details. BSB 062-000, account number 1234 5678.\r\n";
        var analyzedDirect = analyzer.Analyze("direct.eml", Encoding.UTF8.GetBytes(directAsk));
        Assert.Equal(ThreatVerdict.Suspicious, analyzedDirect.Verdict);
        Assert.Contains(analyzedDirect.MatchedRules, r => r.RuleId == "NL-MAIL-014");

        // Plural "payments" / "invoices" and an earlier contextless mention before a later contextual bank-change match must still trigger NL-MAIL-014.
        var padding = string.Concat(Enumerable.Repeat("Routine project update. ", 220));
        var paddedPlural =
            "From: Sarah <sarah@trusted-supplier.example>\r\nTo: Finance <finance@corp.example>\r\nSubject: Project sync\r\n" +
            "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
            $"Our new bank details are pending.\r\n{padding}\r\nWe moved to a new bank. Please hold all payments and invoices.\r\n";
        var analyzedPadded = analyzer.Analyze("padded.eml", Encoding.UTF8.GetBytes(paddedPlural));
        Assert.Equal(ThreatVerdict.Suspicious, analyzedPadded.Verdict);
        Assert.Contains(analyzedPadded.MatchedRules, r => r.RuleId == "NL-MAIL-014");
    }

    // =========================================================================
    // (2B-4) PURE VECTOR-DRAWN PDF WITHOUT TEXT REPORTS NOT CHECKED GAP
    // =========================================================================

    [Fact]
    public void VectorOnlyPdfWithoutTextOrDecodedQr_ReportsNotCheckedGapAndUnknownVerdict()
    {
        var rects = new StringBuilder("q 0 0 0 rg ");
        for (var x = 0; x < 21; x++)
        {
            for (var y = 0; y < 21; y++)
            {
                if ((x * 7 + y * 13) % 3 == 0)
                {
                    rects.Append(CultureInfo.InvariantCulture, $"{x * 4} {y * 4} 4 4 re f ");
                }
            }
        }

        rects.Append('Q');
        var stream = Encoding.ASCII.GetBytes(rects.ToString());
        var pdf =
            "%PDF-1.4\n" +
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" +
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" +
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents 4 0 R >>\nendobj\n" +
            $"4 0 obj\n<< /Length {stream.Length} >>\nstream\n" +
            Encoding.ASCII.GetString(stream) +
            "\nendstream\nendobj\n" +
            "trailer\n<< /Root 1 0 R >>\n%%EOF\n";

        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());
        var analyzed = analyzer.Analyze("vector_qr.pdf", Encoding.ASCII.GetBytes(pdf));
        Assert.Equal(ThreatVerdict.Unknown, analyzed.Verdict);
        Assert.Contains(analyzed.Findings, f => f.Contains("vector drawings", StringComparison.OrdinalIgnoreCase) && f.Contains(AnalysisGap.Marker, StringComparison.Ordinal));

        // Even with a dummy /Font + empty () Tj + Bezier curve text outlines, vector-only PDF still fails honest (Unknown).
        var curveStream = Encoding.ASCII.GetBytes("BT /F1 12 Tf () Tj ET q 0 0 0 rg 1 1 2 2 3 3 c 4 4 5 5 6 6 c 7 7 8 8 9 9 c 1 2 3 4 5 6 c 2 3 4 5 6 7 c 3 4 5 6 7 8 c 4 5 6 7 8 9 c 5 6 7 8 9 0 c 6 7 8 9 0 1 c 7 8 9 0 1 2 c f Q");
        var curvePdf =
            "%PDF-1.4\n" +
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" +
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" +
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> /Contents 4 0 R >>\nendobj\n" +
            $"4 0 obj\n<< /Length {curveStream.Length} >>\nstream\n" +
            Encoding.ASCII.GetString(curveStream) +
            "\nendstream\nendobj\n" +
            "trailer\n<< /Root 1 0 R >>\n%%EOF\n";
        var analyzedCurves = analyzer.Analyze("outlined_text.pdf", Encoding.ASCII.GetBytes(curvePdf));
        Assert.Equal(ThreatVerdict.Unknown, analyzedCurves.Verdict);
        Assert.Contains(analyzedCurves.Findings, f => f.Contains("vector drawings", StringComparison.OrdinalIgnoreCase) && f.Contains(AnalysisGap.Marker, StringComparison.Ordinal));

        // Tab-separated curves must classify identically to space-separated curves.
        var tabCurveStream = Encoding.ASCII.GetBytes("q 0 0 0 rg 1 1 2 2 3 3\tc 4 4 5 5 6 6\tc 7 7 8 8 9 9\tc f Q");
        var tabCurvePdf =
            "%PDF-1.4\n" +
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" +
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" +
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>\nendobj\n" +
            $"4 0 obj\n<< /Length {tabCurveStream.Length} >>\nstream\n" +
            Encoding.ASCII.GetString(tabCurveStream) +
            "\nendstream\nendobj\n" +
            "trailer\n<< /Root 1 0 R >>\n%%EOF\n";
        var analyzedTabCurves = analyzer.Analyze("tab_curves.pdf", Encoding.ASCII.GetBytes(tabCurvePdf));
        Assert.Equal(ThreatVerdict.Unknown, analyzedTabCurves.Verdict);
        Assert.Contains(analyzedTabCurves.Findings, f => f.Contains("vector drawings", StringComparison.OrdinalIgnoreCase) && f.Contains(AnalysisGap.Marker, StringComparison.Ordinal));

        // Curves split across multiple content streams (5 + 5) must still report the vector gap.
        var half = Encoding.ASCII.GetBytes("q 1 1 2 2 3 3 c 4 4 5 5 6 6 c 7 7 8 8 9 9 c 1 2 3 4 5 6 c 2 3 4 5 6 7 c f Q");
        var splitPdf =
            "%PDF-1.4\n" +
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" +
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" +
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents [4 0 R 5 0 R] >>\nendobj\n" +
            $"4 0 obj\n<< /Length {half.Length} >>\nstream\n{Encoding.ASCII.GetString(half)}\nendstream\nendobj\n" +
            $"5 0 obj\n<< /Length {half.Length} >>\nstream\n{Encoding.ASCII.GetString(half)}\nendstream\nendobj\n" +
            "trailer\n<< /Root 1 0 R >>\n%%EOF\n";
        var analyzedSplit = analyzer.Analyze("split_curves.pdf", Encoding.ASCII.GetBytes(splitPdf));
        Assert.Equal(ThreatVerdict.Unknown, analyzedSplit.Verdict);
        Assert.Contains(analyzedSplit.Findings, f => f.Contains("vector drawings", StringComparison.OrdinalIgnoreCase) && f.Contains(AnalysisGap.Marker, StringComparison.Ordinal));
    }

    // =========================================================================
    // (2C) BULK CLOSE AUDIT LEDGER TRANSPARENCY
    // =========================================================================

    [Fact]
    public async Task BulkClose_TagsAuditEntriesWithBulkCloseAndBatchSize()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"nl-r14-bulk-{Guid.NewGuid():N}.db");
        try
        {
            await using var factory = CreateApiFactory(dbPath);
            using var analyst = await SignInAnalystAsync(factory);

            var ids = new List<string>();
            for (var i = 0; i < 2; i++)
            {
                var resp = await analyst.PostAsJsonAsync(
                    "/api/v1/cases",
                    new CreateCaseRequest($"Bulk Case {i}", $"https://bulk-{i}.invalid/a", TargetUrl: null, Severity: null, RunPhishingInspection: false, RunCyberbro: false),
                    NineLivesJsonContext.Default.CreateCaseRequest);
                var c = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase);
                ids.Add(c!.CaseId);
            }

            var bulk = await analyst.PostAsJsonAsync(
                "/api/v1/cases/close",
                new CloseCasesRequest(
                    CaseClassification.FalsePositive,
                    "Routine newsletters",
                    [new SeenCase(ids[0], 0), new SeenCase(ids[1], 0)]),
                NineLivesJsonContext.Default.CloseCasesRequest);
            Assert.Equal(HttpStatusCode.OK, bulk.StatusCode);

            var audit = await analyst.GetFromJsonAsync("/api/v1/audit?actor=alice@corp.example&limit=20", NineLivesJsonContext.Default.AuditQueryResponse);
            var closeEntries = audit!.Entries.Where(e => e.Action == "case.update" && ids.Contains(e.ResourceId)).ToList();
            Assert.Equal(2, closeEntries.Count);
            foreach (var entry in closeEntries)
            {
                var details = JsonSerializer.Deserialize(entry.DetailsJson, NineLivesJsonContext.Default.DictionaryStringString)!;
                Assert.Equal("true", details["bulkClose"]);
                Assert.Equal("2", details["bulkBatchSize"]);
            }
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static string BuildHtmlEmail(string htmlBody) =>
        "From: News <news@acme.example>\r\n" +
        "To: Alice <alice@corp.example>\r\n" +
        "Subject: Newsletter\r\n" +
        "MIME-Version: 1.0\r\n" +
        "Content-Type: text/html; charset=utf-8\r\n\r\n" +
        $"<html><body>{htmlBody}</body></html>";

    private static SqliteAuditAndCaseStore OpenStore(string path) => new(
        Options.Create(new StorageOptions { SqliteConnectionString = $"Data Source={path};Pooling=False", AuditLogExportPath = string.Empty }),
        new AuditHashChain(),
        NullLogger<SqliteAuditAndCaseStore>.Instance);

    private static IDisposable UseDatabase(string path)
    {
        var previousConn = Environment.GetEnvironmentVariable("Storage__SqliteConnectionString");
        var previousExport = Environment.GetEnvironmentVariable("Storage__AuditLogExportPath");
        Environment.SetEnvironmentVariable("Storage__SqliteConnectionString", $"Data Source={path};Pooling=False");
        Environment.SetEnvironmentVariable("Storage__AuditLogExportPath", string.Empty);
        return new EnvReset(previousConn, previousExport);
    }

    private sealed class EnvReset(string? conn, string? export) : IDisposable
    {
        public void Dispose()
        {
            Environment.SetEnvironmentVariable("Storage__SqliteConnectionString", conn);
            Environment.SetEnvironmentVariable("Storage__AuditLogExportPath", export);
        }
    }

    private static WebApplicationFactory<Program> CreateApiFactory(string dbPath, string? protectedDomain = null) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ASPNETCORE_ENVIRONMENT", "Development");
            builder.UseSetting("Storage:SqliteConnectionString", $"Data Source={dbPath};Cache=Shared");
            builder.UseSetting("Storage:AuditLogExportPath", string.Empty);
            builder.UseSetting("Security:SessionEncryptionKeyBase64", SessionKey);
            builder.UseSetting("Security:RequireHttpsCookies", "false");
            builder.UseSetting("Security:SessionCookieName", "ninelives_session");
            builder.UseSetting("Security:EnableDevBootstrapAuth", "true");
            builder.UseSetting("Security:RateLimitRequestsPerMinute", "1000");
            builder.UseSetting("Security:ApiKeys:0:Name", "admin-r14");
            builder.UseSetting("Security:ApiKeys:0:Secret", AdminKey);
            builder.UseSetting("Security:ApiKeys:0:Roles:0", NineLivesRoles.PlatformAdmin);
            builder.UseSetting("Security:ApiKeys:1:Name", "soar-r14");
            builder.UseSetting("Security:ApiKeys:1:Secret", SoarKey);
            builder.UseSetting("Security:ApiKeys:1:Roles:0", NineLivesRoles.SoarAutomation);
            builder.UseSetting("Kasm:DryRunMode", "true");
            builder.UseSetting("Cyberbro:Enabled", "false");
            if (!string.IsNullOrWhiteSpace(protectedDomain))
            {
                builder.UseSetting("Defender:ProtectedDomains:0", protectedDomain);
            }
        });

    private static async Task<HttpClient> SignInAnalystAsync(WebApplicationFactory<Program> factory)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = true });
        client.DefaultRequestHeaders.Add("X-Requested-With", "NineLives");
        using var content = new StringContent("{\"email\":\"alice@corp.example\",\"roles\":[\"SocAnalyst\"]}", Encoding.UTF8, "application/json");
        var resp = await client.PostAsync("/api/v1/auth/dev-login", content);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return client;
    }

    private static void CleanupDb(string dbPath)
    {
        SqliteConnection.ClearAllPools();
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            try { File.Delete(dbPath + suffix); } catch { /* ignore */ }
        }
    }
}
