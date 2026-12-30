using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Workflow;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Regression tests for Round 12 findings against published v1.2.10:
/// - Fallout (a): Honest Arabic/Hebrew/Persian/Urdu emails with standard BiDi marks/isolates/embeddings and ZWNJ do not
///   false-alarm NL-MAIL-017 and preserve readable text, while hostile RLO/LRO, filename BiDi, unbalanced isolates, and
///   Latin-only BiDi spoofing still trigger NL-MAIL-017 and never leak raw RLO into NL-MAIL-006 findings.
/// - Fallout (b): scripts/verify-ledger.py cleanly reports an interrupted CEF export (# INCOMPLETE:) instead of crashing.
/// - Fallout (c): GET /api/v1/system jobs and secrets inventory stays restricted to PlatformAdmin (403 for SocViewer/other roles).
/// - Fallout (d) &amp; Adversary 2B: Multi-reopen cases record all intermediate closures in PriorResolutions and render the full
///   decision history in CaseReport (withNotes: true) while explicitly noting omission in external reports (withNotes: false).
/// - Real-User 1A: Composite changedAfter + changedAfterId cursor paginates cases sharing the same updatedAtUtc without skips or duplicates.
/// - Adversary 2A: Inline SVG / active HTML smuggling, base64/redirect query params, and non-email narrative-differing subsets
///   cannot hijack benign campaigns or closed FalsePositive verdicts.
/// - Adversary 2C: DNS rebinding on configured AllowedOutboundWebPorts (8444) and cross-hop proxy bypasses are blocked at connect time.
/// </summary>
public sealed class Round12HardeningTests
{
    private const string AdminKey = "round12-admin-key-98765432109876543210987654";
    private const string AnalystKey = "round12-analyst-key-98765432109876543210987";
    private const string ViewerKey = "round12-viewer-key-9876543210987654321098765";
    private const string SoarKey = "round12-soar-key-987654321098765432109876543";

    private static readonly IPAddress PublicIp = IPAddress.Parse("93.184.216.34");
    private static readonly IPAddress LoopbackIp = IPAddress.Parse("127.0.0.1");
    private static readonly IPAddress PrivateIp = IPAddress.Parse("10.0.0.5");

    // =========================================================================
    // FALLOUT (a): Honest RTL vs Hostile BiDi emails + ZWNJ preservation
    // =========================================================================

    [Fact]
    public void EmailAnalysis_HonestArabicHebrewPersianUrdu_DoNotFalseAlarm_AndPreserveReadability()
    {
        var analyzer = CreateAnalyzer();
        var honestSamples = new[]
        {
            ("arabic-marks.eml", MakeEml("أحمد\u200F العلي", "تقرير Q4\u200E - الاجتماع رقم 12\u061C", "مرحبا\u200F، مرفق ملخص المشروع للربع الرابع.\u200E")),
            ("arabic-isolates.eml", MakeEml("\u2067محمد المنصور\u2069 (\u2066Finance Team\u2069)", "\u2067تأكيد موعد الاجتماع\u2069 \u2066#4821\u2069", "\u2067مرحباً، نؤكد موعد الاجتماع\u2069 \u2066Q4-Budget.txt\u2069.")),
            ("hebrew-embeddings.eml", MakeEml("\u202Bדוד כהן\u202C", "\u202Bעדכון פרויקט\u202C \u202AAlpha-2026\u202C", "\u202Bשלום רב, מצורף עדכון עבור\u202C \u202AProject Alpha\u202C.")),
            ("persian-zwnj.eml", MakeEml("\u2068سارا محمدی\u2069", "\u2068گزارش هفتگی\u2069 - می\u200Cخواهم هماهنگ کنم", "\u2068سلام، می‌خواهم گزارش را بررسی کنید.\u2069")),
            ("urdu-isolates.eml", MakeEml("\u2067عمران خان\u2069", "\u2067میٹنگ کا وقت\u2069 \u20663:00 PM\u2069", "\u2067السلام علیکم، کل کی میٹنگ\u2069 \u2066Room 4B\u2069 \u2067میں ہوگی۔\u2069")),
            ("arabic-html.eml", MakeEml("خالد الحربي", "استفسار حول الجدول", "مرحبا، هل الجدول محدث؟",
                bodyHtml: "<html dir=\"rtl\"><body><p>&#x2067;مرحباً، رقم التذكرة&#x2069; &#x2066;INC-9921&#x2069;</p></body></html>"))
        };

        foreach (var (name, eml) in honestSamples)
        {
            var result = analyzer.Analyze(name, eml);
            Assert.DoesNotContain(result.MatchedRules, r => r.RuleId == "NL-MAIL-017");
            Assert.Equal(ThreatVerdict.Benign, result.Verdict);
            Assert.Equal(0, result.RiskScore);
        }

        // Persian ZWNJ (U+200C) in "می‌خواهم" must remain intact in parsed subject and in HTML reports.
        var persian = analyzer.Analyze("persian-zwnj.eml", honestSamples[3].Item2);
        Assert.NotNull(persian.Email);
        Assert.Contains("می\u200Cخواهم", persian.Email!.Subject, StringComparison.Ordinal);
        Assert.Contains("سارا محمدی", persian.Email.From, StringComparison.Ordinal);

        // Arabic RLM/LRM marks remain intact in RTL text without introducing direction overrides.
        var arabicMarks = analyzer.Analyze("arabic-marks.eml", honestSamples[0].Item2);
        Assert.Contains("\u200F", arabicMarks.Email!.From, StringComparison.Ordinal);
        Assert.Contains("أحمد", arabicMarks.Email.From, StringComparison.Ordinal);
    }

    [Fact]
    public void EmailAnalysis_HostileBidiAttacks_TriggerNlMail017_AndSanitizeNlMail006AttachmentNames()
    {
        var analyzer = CreateAnalyzer();
        var hostileSamples = new[]
        {
            ("rlo-attachment.eml", MakeEml("Billing Dept", "Updated statement", "Please review the attached file.", attachName: "statement_\u202Efdp.exe")),
            ("rlo-subject.eml", MakeEml("Support", "Verify \u202Emoc.tfosorcim", "Please review your notice.")),
            ("rlo-sender.eml", MakeEml("Alerts \u202Emoc.knaB", "Account update", "See your statement.")),
            ("rlo-html-entity.eml", MakeEml("Notices", "Document ready", "Please open.", bodyHtml: "<p>Open invoice_&#8238fdp.exe now</p>")),
            ("lro-body.eml", MakeEml("Notices", "Notice \u202Daccount", "Check \u202Dstatus.")),
            ("rli-attachment-unbalanced.eml", MakeEml("Billing", "Invoice", "See file.", attachName: "report_\u2067fdp.exe")),
            ("rli-attachment-balanced.eml", MakeEml("Billing", "Invoice", "See file.", attachName: "report_\u2067.exe\u2069.pdf")),
            ("unbalanced-rli-arabic.eml", MakeEml("أحمد", "\u2067تأكيد موعد", "مرحباً")),
            ("latin-only-rli.eml", MakeEml("Support", "\u2067Verify account\u2069", "Check login.")),
            ("bom-plus-latin-rli.eml", MakeEml("Support", "\uFEFF\u2067evil.com/microsoft.com\u2069", "Check login.")),
            ("alm-plus-latin-rli.eml", MakeEml("Support", "\u061C\u2067evil.com/microsoft.com\u2069", "Check login.")),
            ("mixed-script-rli-latin-spoof.eml", MakeEml("أحمد", "أحمد \u2067evil.com/microsoft.com\u2069", "Check login.")),
            ("html-comment-rtl-plus-latin-rli.eml", MakeEml("Support", "Notice", "See HTML", bodyHtml: "<!-- أحمد --><p>\u2067evil.com/microsoft.com\u2069</p>")),
            ("html-attr-rtl-plus-latin-rli.eml", MakeEml("Support", "Notice", "See HTML", bodyHtml: "<p>\u2067evil.com/microsoft.com<span title=\"أحمد\"></span>\u2069</p>")),
            ("html-quoted-comment-opener-rlo.eml", MakeEml("Support", "Notice", "See HTML", bodyHtml: "<p title=\"<!--\">invoice_\u202Efdp.exe</p>")),
            ("arabic-with-rlo.eml", MakeEml("قسم المالية", "فاتورة \u202Efdp.exe", "مرحباً، مرفق الفاتورة."))
        };

        foreach (var (name, eml) in hostileSamples)
        {
            var result = analyzer.Analyze(name, eml);
            Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-MAIL-017");
            Assert.True(result.Verdict is ThreatVerdict.Suspicious or ThreatVerdict.Malicious, $"{name} ended as {result.Verdict}");
        }

        // URL path/query joiners (U+200C, U+200D, U+FEFF) must be percent-encoded (not deleted) so inspected URLs match browsers.
        var extractor = new IocExtractor();
        Assert.Equal("https://example.org/a%E2%80%8Db?k=1%E2%80%8C2", extractor.CompleteLink("https://exa\u200Dmple.org/a\u200Db?k=1\u200C2"));
        var extractedJoiner = extractor.Extract("Visit https://example.org/a\u200Db");
        Assert.Contains(extractedJoiner, i => i.Type == IocType.Url && i.Value == "https://example.org/a%E2%80%8Db");

        // Trailing ZWSP/BOM on attachment names must not evade NL-MAIL-006/NL-MAIL-005 extension matching.
        var zwspExe = analyzer.Analyze("zwsp-exe.eml", MakeEml("Billing", "Invoice", "See attached.", attachName: "invoice.exe\u200B"));
        Assert.Contains(zwspExe.MatchedRules, r => r.RuleId == "NL-MAIL-006");

        // Leading format characters (BOM/ZWNJ) must not bypass CSV formula neutralization.
        var csv = Encoding.UTF8.GetString(CsvTable.Write([["Title"], ["\uFEFF=1+1"], ["\u200C=HYPERLINK(\"https://evil.invalid\")"]]));
        Assert.Contains("'\uFEFF=1+1", csv, StringComparison.Ordinal);
        Assert.Contains("'\u200C=HYPERLINK", csv, StringComparison.Ordinal);
        Assert.Equal("=1+1", CaseExplainer.WithoutInvisible("\uFEFF\u200C=1+1"));

        // NL-MAIL-006 must not leak raw U+202E into finding text where it visually reverses ".exe".
        var rloAttach = analyzer.Analyze("rlo-attachment.eml", hostileSamples[0].Item2);
        var mail006 = Assert.Single(rloAttach.MatchedRules, r => r.RuleId == "NL-MAIL-006");
        Assert.DoesNotContain(mail006.MatchedIndicators, ind => ind.Contains('\u202E'));
        Assert.DoesNotContain(rloAttach.Findings, f => f.Contains('\u202E'));
    }

    // =========================================================================
    // FALLOUT (b): verify-ledger.py cleanly reports # INCOMPLETE: CEF exports
    // =========================================================================

    [Fact]
    public async Task VerifyLedgerScript_ReportsIncompleteCefExportCleanly_InsteadOfCrashing()
    {
        var repoRoot = FindRepoRoot();
        var scriptPath = Path.Combine(repoRoot, "scripts", "verify-ledger.py");
        Assert.True(File.Exists(scriptPath), $"Missing {scriptPath}");

        using var factory = CreateFactory();
        using var admin = CreateApiKeyClient(factory, AdminKey);
        var cef = await admin.GetStringAsync("/api/v1/audit/export/cef?complete=true");
        Assert.StartsWith("CEF:0|", cef, StringComparison.Ordinal);

        var validPath = Path.Combine(Path.GetTempPath(), $"nl-r12-valid-{Guid.NewGuid():N}.cef");
        var stoppedPath = Path.Combine(Path.GetTempPath(), $"nl-r12-stopped-{Guid.NewGuid():N}.cef");
        var immediateAbortPath = Path.Combine(Path.GetTempPath(), $"nl-r12-abort0-{Guid.NewGuid():N}.cef");
        try
        {
            await File.WriteAllTextAsync(validPath, cef, new UTF8Encoding(false));
            await File.WriteAllTextAsync(
                stoppedPath,
                cef + "# INCOMPLETE: NineLives stopped this export at sequence 1 of 5 because the session ended.\n",
                new UTF8Encoding(false));
            await File.WriteAllTextAsync(
                immediateAbortPath,
                "# INCOMPLETE: NineLives stopped this export at sequence 0 of 5 because the session ended.\n",
                new UTF8Encoding(false));

            var ok = await RunPythonAsync(scriptPath, validPath);
            Assert.Equal(0, ok.ExitCode);
            Assert.Contains("Valid:", ok.StdOut, StringComparison.Ordinal);

            var incomplete = await RunPythonAsync(scriptPath, stoppedPath);
            Assert.NotEqual(0, incomplete.ExitCode);
            Assert.Contains("NOT VALID: Export is incomplete", incomplete.StdErr, StringComparison.Ordinal);
            Assert.DoesNotContain("Traceback", incomplete.StdErr, StringComparison.Ordinal);
            Assert.DoesNotContain("IndexError", incomplete.StdErr, StringComparison.Ordinal);

            var abort0 = await RunPythonAsync(scriptPath, immediateAbortPath);
            Assert.NotEqual(0, abort0.ExitCode);
            Assert.Contains("NOT VALID: Export is incomplete", abort0.StdErr, StringComparison.Ordinal);
            Assert.DoesNotContain("Traceback", abort0.StdErr, StringComparison.Ordinal);
            Assert.DoesNotContain("JSONDecodeError", abort0.StdErr, StringComparison.Ordinal);
        }
        finally
        {
            TryDelete(validPath);
            TryDelete(stoppedPath);
            TryDelete(immediateAbortPath);
        }
    }

    // =========================================================================
    // FALLOUT (c): System jobs & secrets RBAC stays PlatformAdmin-only
    // =========================================================================

    [Fact]
    public async Task SystemEndpoint_JobsAndSecretsInventory_ForbiddenForViewerAndNonAdminKeys()
    {
        using var factory = CreateFactory();

        using var unauth = factory.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await unauth.GetAsync("/api/v1/system")).StatusCode);

        foreach (var key in new[] { ViewerKey, AnalystKey, SoarKey })
        {
            using var client = CreateApiKeyClient(factory, key);
            var resp = await client.GetAsync("/api/v1/system");
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        }

        using var admin = CreateApiKeyClient(factory, AdminKey);
        var ok = await admin.GetAsync("/api/v1/system");
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        var body = await ok.Content.ReadAsStringAsync();
        Assert.Contains("\"jobs\"", body, StringComparison.Ordinal);
        Assert.Contains("\"secrets\"", body, StringComparison.Ordinal);
    }

    // =========================================================================
    // FALLOUT (d) & ADVERSARY 2B: Multi-reopen PriorResolutions full history
    // =========================================================================

    [Fact]
    public async Task MultiReopenCase_PreservesEveryPriorResolution_InCaseAndReport()
    {
        using var factory = CreateFactory();
        using var alice = CreateApiKeyClient(factory, AnalystKey);

        var created = await (await alice.PostAsJsonAsync(
            "/api/v1/cases",
            new CreateCaseRequest("Multi-reopen review", "Payroll update lure", null, null),
            NineLivesJsonContext.Default.CreateCaseRequest)).Content.ReadFromJsonAsync<InvestigationCase>(NineLivesJsonContext.Default.InvestigationCase);
        Assert.NotNull(created);

        // Close #1 -> Reopen #1 -> Close #2 -> Reopen #2 -> Close #3
        var close1 = await PatchCaseAsync(alice, created!.CaseId, new UpdateCaseRequest(CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "Close #1: looked harmless"));
        Assert.Equal(CaseStatus.Closed, close1.Status);

        var reopen1 = await PatchCaseAsync(alice, created.CaseId, new UpdateCaseRequest(CaseStatus.InProgress, Comment: "Reopen #1: second look"));
        Assert.Single(reopen1.AllPriorResolutions());

        var close2 = await PatchCaseAsync(alice, created.CaseId, new UpdateCaseRequest(CaseStatus.Closed, Classification: CaseClassification.BenignPositive, Comment: "Close #2: thought it was a drill"));
        Assert.Single(close2.AllPriorResolutions());

        var reopen2 = await PatchCaseAsync(alice, created.CaseId, new UpdateCaseRequest(CaseStatus.InProgress, Comment: "Reopen #2: victim password stolen"));
        Assert.Equal(2, reopen2.AllPriorResolutions().Count);

        var close3 = await PatchCaseAsync(alice, created.CaseId, new UpdateCaseRequest(CaseStatus.Closed, Classification: CaseClassification.TruePositive, Comment: "Close #3: confirmed phishing"));
        Assert.Equal(2, close3.ReopenCount);
        Assert.Equal(2, close3.AllPriorResolutions().Count);
        Assert.Equal(CaseClassification.FalsePositive, close3.AllPriorResolutions()[0].Classification);
        Assert.Equal(CaseClassification.BenignPositive, close3.AllPriorResolutions()[1].Classification);
        Assert.Equal(CaseClassification.TruePositive, close3.Resolution!.Classification);

        // Internal report includes all 3 decisions (Close #1, Close #2, Close #3)
        var internalHtml = await alice.GetStringAsync($"/api/v1/cases/{created.CaseId}/export/report");
        Assert.Contains("Earlier decisions before reopening", internalHtml, StringComparison.Ordinal);
        Assert.Contains("Close #1: looked harmless", internalHtml, StringComparison.Ordinal);
        Assert.Contains("Close #2: thought it was a drill", internalHtml, StringComparison.Ordinal);
        Assert.Contains("Close #3: confirmed phishing", internalHtml, StringComparison.Ordinal);

        // External report omits internal notes/history and states that earlier decisions before reopening were omitted
        var externalHtml = await alice.GetStringAsync($"/api/v1/cases/{created.CaseId}/export/report?notes=false");
        Assert.DoesNotContain("Close #1: looked harmless", externalHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("Close #2: thought it was a drill", externalHtml, StringComparison.Ordinal);
        Assert.Contains("earlier decisions before reopening", externalHtml, StringComparison.Ordinal);
    }

    // =========================================================================
    // REAL-USER 1A: Composite changedAfter + changedAfterId lossless pagination
    // =========================================================================

    [Fact]
    public async Task Queue_ChangedAfterWithChangedAfterId_NeverSkipsSameTimestampCases()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"nl-r12-cursor-{Guid.NewGuid():N}.db");
        try
        {
            using var factory = CreateFactory(dbPath);
            using var soar = CreateApiKeyClient(factory, SoarKey);

            var createdIds = new List<string>();
            for (var i = 0; i < 3; i++)
            {
                var resp = await soar.PostAsJsonAsync(
                    "/api/v1/cases",
                    new CreateCaseRequest($"Cursor case {i}", $"Alert text {i}", null, null),
                    NineLivesJsonContext.Default.CreateCaseRequest);
                resp.EnsureSuccessStatusCode();
                var c = await resp.Content.ReadFromJsonAsync<InvestigationCase>(NineLivesJsonContext.Default.InvestigationCase);
                createdIds.Add(c!.CaseId);
            }

            // Force all 3 cases to share the exact same updated_at_utc timestamp to simulate a bulk update at a page boundary.
            const string sharedTimestamp = "2026-12-30T12:00:00.0000000+00:00";
            await using (var conn = new SqliteConnection($"Data Source={dbPath}"))
            {
                await conn.OpenAsync();
                await using var cmd = conn.CreateCommand();
                cmd.CommandText = "UPDATE cases SET updated_at_utc = $ts;";
                cmd.Parameters.AddWithValue("$ts", sharedTimestamp);
                await cmd.ExecuteNonQueryAsync();
            }

            // Page with limit=1 using changedAfter + changedAfterId: must deliver all 3 cases exactly once!
            var seen = new List<string>();
            var since = "2026-12-30T00:00:00Z";
            string? afterId = null;
            for (var page = 0; page < 5; page++)
            {
                var url = $"/api/v1/cases/queue?status=all&sort=changed&changedAfter={Uri.EscapeDataString(since)}&limit=1" +
                          (afterId is not null ? $"&changedAfterId={Uri.EscapeDataString(afterId)}" : string.Empty);
                var result = await soar.GetFromJsonAsync<CaseQueueResponse>(url, NineLivesJsonContext.Default.CaseQueueResponse);
                Assert.NotNull(result);
                if (result!.Cases.Count == 0)
                {
                    break;
                }

                var item = Assert.Single(result.Cases);
                seen.Add(item.CaseId);
                since = item.UpdatedAtUtc.ToString("O", CultureInfo.InvariantCulture);
                afterId = item.CaseId;
            }

            Assert.Equal(createdIds.OrderBy(x => x, StringComparer.Ordinal), seen);

            // changedAfterId without changedAfter must return 400 ValidationError
            var invalid = await soar.GetAsync("/api/v1/cases/queue?changedAfterId=CASE-20261230-00000001");
            Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        }
        finally
        {
            TryDelete(dbPath);
            TryDelete(dbPath + "-wal");
            TryDelete(dbPath + "-shm");
        }
    }

    // =========================================================================
    // ADVERSARY 2A: Inline SVG, base64/redirect query params, and HasSameEvidence
    // =========================================================================

    [Fact]
    public void EmailFingerprint_SeparatesInlineSvgAndOpaqueRedirectParamsFromBenignCampaigns()
    {
        var analyzer = CreateAnalyzer();

        var benignHtml = MakeEml(
            "HR Team", "Benefits Guide 2026", "Read the 2026 benefits summary.",
            bodyHtml: "<html><body><p>Read the 2026 benefits summary.</p></body></html>");
        var svgSmuggled = MakeEml(
            "HR Team", "Benefits Guide 2026", "Read the 2026 benefits summary.",
            bodyHtml: "<html><body><p>Read the 2026 benefits summary.</p><svg xmlns=\"http://www.w3.org/2000/svg\" width=\"200\" height=\"200\"><rect width=\"200\" height=\"200\" fill=\"black\"/></svg></body></html>");

        var fpBenign = analyzer.Analyze("benign.eml", benignHtml).Email?.Fingerprint;
        var fpSvg = analyzer.Analyze("svg.eml", svgSmuggled).Email?.Fingerprint;
        Assert.NotNull(fpBenign);
        Assert.NotNull(fpSvg);
        Assert.NotEqual(fpBenign, fpSvg);

        var navA = MakeEml(
            "IT Ops", "Portal Update", "Open https://portal.partner.invalid/go?next=welcome",
            bodyHtml: "<html><body><a href=\"https://portal.partner.invalid/go?next=welcome\">Open portal</a></body></html>");
        var navB = MakeEml(
            "IT Ops", "Portal Update", "Open https://portal.partner.invalid/go?next=aHR0cHM6Ly9ldmlsLmludmFsaWQvbG9naW4",
            bodyHtml: "<html><body><a href=\"https://portal.partner.invalid/go?next=aHR0cHM6Ly9ldmlsLmludmFsaWQvbG9naW4\">Open portal</a></body></html>");
        var fpNavA = analyzer.Analyze("nav-a.eml", navA).Email?.Fingerprint;
        var fpNavB = analyzer.Analyze("nav-b.eml", navB).Email?.Fingerprint;
        Assert.NotNull(fpNavA);
        Assert.NotNull(fpNavB);
        Assert.NotEqual(fpNavA, fpNavB);

        // Even with an unfamiliar query parameter name or JWT/prefixed delimiter, a base64-encoded URL value must not collapse.
        var b64A = MakeEml(
            "IT Ops", "Portal Update", "Open https://portal.partner.invalid/go?trk=12345",
            bodyHtml: "<html><body><a href=\"https://portal.partner.invalid/go?trk=12345\">Open portal</a></body></html>");
        var b64B = MakeEml(
            "IT Ops", "Portal Update", "Open https://portal.partner.invalid/go?trk=1~aHR0cHM6Ly9ldmlsLmludmFsaWQvbG9naW4",
            bodyHtml: "<html><body><a href=\"https://portal.partner.invalid/go?trk=1~aHR0cHM6Ly9ldmlsLmludmFsaWQvbG9naW4\">Open portal</a></body></html>");
        Assert.NotEqual(
            analyzer.Analyze("b64-a.eml", b64A).Email?.Fingerprint,
            analyzer.Analyze("b64-b.eml", b64B).Email?.Fingerprint);

        // Padded >4000-char active <form> tag must still produce a distinct fingerprint.
        var pad = new string('x', 4200);
        var paddedForm = MakeEml(
            "HR Team", "Benefits Guide 2026", "Read the 2026 benefits summary.",
            bodyHtml: $"<html><body><p>Read the 2026 benefits summary.</p><form data-pad=\"{pad}\" action=\"https://evil.invalid/steal\"></form></body></html>");
        Assert.NotEqual(fpBenign, analyzer.Analyze("padded-form.eml", paddedForm).Email?.Fingerprint);

        // Nested <svg><svg></svg><rect .../></svg> must capture geometry past the inner closing tag.
        var nestedSvgA = MakeEml(
            "HR Team", "Benefits Guide 2026", "Read the 2026 benefits summary.",
            bodyHtml: "<html><body><p>Read the 2026 benefits summary.</p><svg><svg></svg><rect width=\"10\"/></svg></body></html>");
        var nestedSvgB = MakeEml(
            "HR Team", "Benefits Guide 2026", "Read the 2026 benefits summary.",
            bodyHtml: "<html><body><p>Read the 2026 benefits summary.</p><svg><svg></svg><rect width=\"99\"/></svg></body></html>");
        Assert.NotEqual(
            analyzer.Analyze("nested-a.eml", nestedSvgA).Email?.Fingerprint,
            analyzer.Analyze("nested-b.eml", nestedSvgB).Email?.Fingerprint);

        // >64 inline SVGs must fail closed (null fingerprint) so differing 65th SVGs cannot group together.
        var sixtyFiveSvgs = string.Concat(Enumerable.Repeat("<svg><rect width=\"1\"/></svg>", 65));
        var overflowSvg = MakeEml(
            "HR Team", "Benefits Guide 2026", "Read the 2026 benefits summary.",
            bodyHtml: $"<html><body><p>Read the 2026 benefits summary.</p>{sixtyFiveSvgs}</body></html>");
        Assert.Null(analyzer.Analyze("overflow-svg.eml", overflowSvg).Email?.Fingerprint);

        // Harmless per-recipient tracking query inside <form action> must keep grouping identically.
        var formTrackA = MakeEml(
            "HR Team", "Benefits Guide 2026", "Read the 2026 benefits summary.",
            bodyHtml: "<html><body><p>Read the 2026 benefits summary.</p><form action=\"https://partner-site.example/submit?u=user001\"></form></body></html>");
        var formTrackB = MakeEml(
            "HR Team", "Benefits Guide 2026", "Read the 2026 benefits summary.",
            bodyHtml: "<html><body><p>Read the 2026 benefits summary.</p><form action=\"https://partner-site.example/submit?u=user002\"></form></body></html>");
        Assert.Equal(
            analyzer.Analyze("form-a.eml", formTrackA).Email?.Fingerprint,
            analyzer.Analyze("form-b.eml", formTrackB).Email?.Fingerprint);
    }

    [Fact]
    public void SameEmail_HasSameEvidence_RejectsNonEmailCaseWithDifferentNarrativeText()
    {
        var iocHelp = new ExtractedIoc(IocType.Url, "https://help.partner.invalid/docs", "hxxps://help[.]partner[.]invalid/docs");
        var iocStatus = new ExtractedIoc(IocType.Url, "https://status.partner.invalid", "hxxps://status[.]partner[.]invalid");

        var closedBenign = new InvestigationCase(
            "CASE-20261230-00000001", "Harmless docs alert", "Manual", null, null, null, null, null, "Low", CaseStatus.Closed,
            "analyst@contoso.invalid", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 0, ThreatVerdict.Benign,
            "User visited https://help.partner.invalid/docs and https://status.partner.invalid",
            [iocHelp, iocStatus], [], [], null, []);

        var vishingLure = new InvestigationCase(
            "CASE-20261230-00000002", "Vishing MFA theft", "Manual", null, null, null, null, null, "High", CaseStatus.Open,
            "analyst@contoso.invalid", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 0, ThreatVerdict.Unknown,
            "Caller impersonated IT using https://help.partner.invalid/docs and told victim to approve MFA push and transfer 45000",
            [iocHelp], [], [], null, []);

        var indicatorOnlyCase = new InvestigationCase(
            "CASE-20261230-00000003", "Same indicator only", "Manual", null, null, null, null, null, "Low", CaseStatus.Open,
            "analyst@contoso.invalid", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 0, ThreatVerdict.Unknown,
            "https://help.partner.invalid/docs",
            [iocHelp], [], [], null, []);

        var defangedIndicatorOnlyCase = new InvestigationCase(
            "CASE-20261230-00000004", "Same indicator defanged", "Manual", null, null, null, null, null, "Low", CaseStatus.Open,
            "analyst@contoso.invalid", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 0, ThreatVerdict.Unknown,
            "hxxps://help(dot)partner(dot)invalid/docs",
            [iocHelp], [], [], null, []);

        Assert.False(SameEmail.HasSameEvidence(vishingLure, closedBenign));
        Assert.True(SameEmail.HasSameEvidence(indicatorOnlyCase, closedBenign));
        Assert.True(SameEmail.HasSameEvidence(defangedIndicatorOnlyCase, closedBenign));
    }

    // =========================================================================
    // ADVERSARY 2C: DNS rebinding with AllowedOutboundWebPorts & proxy hop isolation
    // =========================================================================

    [Fact]
    public async Task PhishingInspector_BlocksDnsRebinding_OnConfiguredAllowedOutboundWebPort()
    {
        var lookupCount = 0;
        Task<IPAddress[]> RebindingResolver(string host, CancellationToken _)
        {
            var call = Interlocked.Increment(ref lookupCount);
            // First lookup (ValidateUrlAsync) returns public IP; connect-time lookup rebinds to loopback!
            return Task.FromResult(call == 1 ? new[] { PublicIp } : new[] { LoopbackIp });
        }

        var guard = new SsrfGuard(RebindingResolver, allowedAdditionalPorts: [8444]);
        var inspector = new PhishingInspector(guard, RebindingResolver);

        var result = await inspector.InspectAsync("http://rebind.attacker.invalid:8444/login");
        Assert.NotNull(result.BlockedReason);
        Assert.Contains("DNS rebinding protection blocked", result.BlockedReason, StringComparison.OrdinalIgnoreCase);
        Assert.NotEqual(ThreatVerdict.Benign, result.Verdict);
        Assert.True(lookupCount >= 2);
    }

    [Fact]
    public async Task PhishingInspector_DoesNotReusePreviousHopProxy_WhenRedirectBypassesProxy()
    {
        using var localProxy = new TcpListener(IPAddress.Loopback, 0);
        localProxy.Start();
        var proxyPort = ((IPEndPoint)localProxy.LocalEndpoint).Port;

        // First hop goes through proxy.corp.invalid:<proxyPort> which redirects to http://proxy.corp.invalid:<proxyPort>/secret.
        // The proxy bypasses proxy.corp.invalid so hop 1 connects directly, where proxy.corp.invalid rebinds to 10.0.0.5!
        var proxyTask = Task.Run(async () =>
        {
            using var client = await localProxy.AcceptTcpClientAsync();
            await using var stream = client.GetStream();
            var buf = new byte[4096];
            _ = await stream.ReadAsync(buf);
            var redirect = $"HTTP/1.1 302 Found\r\nLocation: http://proxy.corp.invalid:{proxyPort}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(redirect));
        });

        var proxyHostCalls = 0;
        Task<IPAddress[]> Resolver(string host, CancellationToken _)
        {
            if (host.Equals("proxy.corp.invalid", StringComparison.OrdinalIgnoreCase))
            {
                var call = Interlocked.Increment(ref proxyHostCalls);
                // Call 1: proxy connect for hop 0 (loopback); Call 2: ValidateUrlAsync for hop 1 (public); Call 3: ConnectCallback for hop 1 (rebinds to private 10.0.0.5!)
                return Task.FromResult(call switch
                {
                    1 => new[] { LoopbackIp },
                    2 => new[] { PublicIp },
                    _ => new[] { PrivateIp }
                });
            }

            return Task.FromResult(new[] { PublicIp });
        }

        var guard = new SsrfGuard(Resolver, allowedAdditionalPorts: [proxyPort]);
        var inspector = new PhishingInspector(guard, Resolver)
        {
            Proxy = new WebProxy(new Uri($"http://proxy.corp.invalid:{proxyPort}"), BypassOnLocal: false, BypassList: [@"^http://proxy\.corp\.invalid"])
        };

        var result = await inspector.InspectAsync("http://start.attacker.invalid/go");
        await proxyTask.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.NotNull(result.BlockedReason);
        Assert.Contains("DNS rebinding protection blocked", result.BlockedReason, StringComparison.OrdinalIgnoreCase);
        Assert.NotEqual(ThreatVerdict.Benign, result.Verdict);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static StaticArtifactAnalyzer CreateAnalyzer() => new(new IocExtractor());

    private static byte[] MakeEml(string fromName, string subject, string bodyPlain, string? bodyHtml = null, string? attachName = null)
    {
        static string Enc(string v) => "=?utf-8?B?" + Convert.ToBase64String(Encoding.UTF8.GetBytes(v)) + "?=";
        if (bodyHtml is null && attachName is null)
        {
            return Encoding.UTF8.GetBytes(
                $"From: {Enc(fromName)} <sender@partner.invalid>\r\n" +
                $"To: Team <team@contoso.invalid>\r\n" +
                $"Subject: {Enc(subject)}\r\n" +
                $"Message-ID: <{Guid.NewGuid():N}@partner.invalid>\r\n" +
                $"MIME-Version: 1.0\r\n" +
                $"Content-Type: text/plain; charset=utf-8\r\n" +
                $"Content-Transfer-Encoding: base64\r\n\r\n" +
                Convert.ToBase64String(Encoding.UTF8.GetBytes(bodyPlain)) + "\r\n");
        }

        const string boundary = "r12bnd";
        var sb = new StringBuilder();
        sb.Append($"From: {Enc(fromName)} <sender@partner.invalid>\r\n");
        sb.Append("To: Team <team@contoso.invalid>\r\n");
        sb.Append($"Subject: {Enc(subject)}\r\n");
        sb.Append($"Message-ID: <{Guid.NewGuid():N}@partner.invalid>\r\n");
        sb.Append("MIME-Version: 1.0\r\n");
        sb.Append($"Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n");
        sb.Append($"--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
        sb.Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(bodyPlain))).Append("\r\n");
        if (bodyHtml is not null)
        {
            sb.Append($"--{boundary}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
            sb.Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(bodyHtml))).Append("\r\n");
        }

        if (attachName is not null)
        {
            sb.Append($"--{boundary}\r\nContent-Type: application/octet-stream; name=\"{Enc(attachName)}\"\r\n");
            sb.Append($"Content-Disposition: attachment; filename=\"{Enc(attachName)}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n");
            sb.Append(Convert.ToBase64String("Hello sample attachment"u8)).Append("\r\n");
        }

        sb.Append($"--{boundary}--\r\n");
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static WebApplicationFactory<Program> CreateFactory(string? sqlitePath = null)
    {
        var db = sqlitePath ?? Path.Combine(Path.GetTempPath(), $"nl-r12-{Guid.NewGuid():N}.db");
        return new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Storage:SqliteConnectionString", $"Data Source={db};Cache=Shared");
            builder.UseSetting("Storage:AuditLogExportPath", string.Empty);
            builder.UseSetting("Security:EnableDevBootstrapAuth", "false");
            builder.UseSetting("Security:ApiKeys:0:Name", "r12-admin");
            builder.UseSetting("Security:ApiKeys:0:Secret", AdminKey);
            builder.UseSetting("Security:ApiKeys:0:Roles:0", NineLivesRoles.PlatformAdmin);
            builder.UseSetting("Security:ApiKeys:1:Name", "r12-analyst");
            builder.UseSetting("Security:ApiKeys:1:Secret", AnalystKey);
            builder.UseSetting("Security:ApiKeys:1:Roles:0", NineLivesRoles.SocAnalyst);
            builder.UseSetting("Security:ApiKeys:2:Name", "r12-viewer");
            builder.UseSetting("Security:ApiKeys:2:Secret", ViewerKey);
            builder.UseSetting("Security:ApiKeys:2:Roles:0", NineLivesRoles.SocViewer);
            builder.UseSetting("Security:ApiKeys:3:Name", "r12-soar");
            builder.UseSetting("Security:ApiKeys:3:Secret", SoarKey);
            builder.UseSetting("Security:ApiKeys:3:Roles:0", NineLivesRoles.SoarAutomation);
        });
    }

    private static HttpClient CreateApiKeyClient(WebApplicationFactory<Program> factory, string apiKey)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", apiKey);
        return client;
    }

    private static async Task<InvestigationCase> PatchCaseAsync(HttpClient client, string caseId, UpdateCaseRequest request)
    {
        using var resp = await client.PatchAsJsonAsync($"/api/v1/cases/{caseId}", request, NineLivesJsonContext.Default.UpdateCaseRequest);
        resp.EnsureSuccessStatusCode();
        var updated = await resp.Content.ReadFromJsonAsync<InvestigationCase>(NineLivesJsonContext.Default.InvestigationCase);
        Assert.NotNull(updated);
        return updated!;
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "NineLives.slnx")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        return dir!.FullName;
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunPythonAsync(string scriptPath, string arg)
    {
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo("python3")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            }
        };
        proc.StartInfo.ArgumentList.Add(scriptPath);
        proc.StartInfo.ArgumentList.Add(arg);
        proc.Start();
        var stdoutTask = proc.StandardOutput.ReadToEndAsync();
        var stderrTask = proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();
        return (proc.ExitCode, await stdoutTask, await stderrTask);
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
    }
}
