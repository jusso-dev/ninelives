using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Api;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Persistence;
using NineLives.Security.Configuration;
using NineLives.Security.Saml;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Regression tests for Round 13 findings against published v1.2.11:
/// - (0a) Campaign grouping: 150-mail realistic campaigns with personalized greetings (including when
///   Defender:ProtectedDomains is unset or display names contain digits) and per-recipient tracking links
///   (including Base64-encoded recipient emails) collapse into a single campaign group, while Base64 redirect
///   URLs and external unverified senders stay strictly separate.
/// - (0c) Pre-v1.2.11 multi-reopen cases without PriorResolutions reconstruct all intermediate closures from Activity
///   in both InvestigationCase.AllPriorResolutions() and CaseReport HTML.
/// - (1B) Server/domain migration: StartupConfigurationValidator warns when Sentinel:PublicPortalBaseUrl or
///   Neko:PublicBaseUrl names a different host than Saml2:AssertionConsumerServiceUrl.
/// - (2A) Backup tampering before --restore: edited case verdicts/classifications, shortened audit logs (even with
///   rewritten sqlite_sequence), and injected sessions rows are caught/cleared by DatabaseMaintenance.RestoreAsync.
/// - (2B) Automation key privilege boundaries: ApiKey callers cannot change severity, assignedTo, or
///   isReporterAnswered on a human-closed case (409 Conflict), while adding a plain note still succeeds.
/// - (2C) Hidden-HTML summary cloaking: benign filler hidden via color:transparent, rgba(...,0), height:0+overflow:hidden,
///   position:absolute off-screen left:-9999px, font-size:1px, or CSS class display:none cannot push the real phishing
///   body out of email.text or CaseReport.
/// </summary>
[Collection("DatabaseMaintenance")]
public sealed class Round13HardeningTests
{
    private const string AdminKey = "round13-admin-key-98765432109876543210987654";
    private const string AnalystKey = "round13-analyst-key-98765432109876543210987";
    private const string SoarKey = "round13-soar-key-987654321098765432109876543";

    private static readonly string SessionKey = Convert.ToBase64String(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());

    // =========================================================================
    // (0a) 150-MAIL REALISTIC CAMPAIGN COLLAPSES INTO ONE GROUP
    // =========================================================================

    [Fact]
    public void CampaignGrouping_150RealisticPersonalizedEmails_CollapseIntoSingleCampaignKey()
    {
        // Note: default empty ProtectedDomains — relies on confirmed outer report matching reporting mailbox domain.
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());
        var fingerprints = new HashSet<string?>(StringComparer.Ordinal);

        for (var i = 0; i < 150; i++)
        {
            var email = $"emp{i:D3}@corp.example";
            var displayName = $"Employee {i:D3}";
            var b64Email = Convert.ToBase64String(Encoding.UTF8.GetBytes(email));
            var b64Json = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{{\"uid\":{i},\"email\":\"{email}\"}}"));
            var inner =
                "From: Billing Notice <billing@vendor-promo.invalid>\r\n" +
                $"To: {displayName} <{email}>\r\n" +
                "Subject: Q4 Invoice Reminder\r\n" +
                $"Message-ID: <camp-{i:D3}@vendor-promo.invalid>\r\n" +
                "MIME-Version: 1.0\r\n" +
                "Content-Type: text/html; charset=utf-8\r\n\r\n" +
                "<html><body>" +
                "<svg width=\"24\" height=\"24\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"10\" fill=\"#0052cc\"/></svg>" +
                $"<p>Hello {displayName},</p>" +
                $"<p>Review your invoice: <a href=\"https://portal.vendor-promo.invalid/invoice?utm_source=email&amp;rid=track{i:D3}&amp;u={b64Email}&amp;t={b64Json}\">View Invoice</a></p>" +
                "</body></html>";

            var outer = WrapReportedEmail(displayName, email, inner, authenticated: true);
            var analyzed = analyzer.Analyze($"report_{i:D3}.eml", Encoding.UTF8.GetBytes(outer));
            var reported = StaticArtifactAnalyzer.FindReportedEmail(analyzed);
            Assert.NotNull(reported?.Email);
            Assert.False(string.IsNullOrWhiteSpace(reported!.Email!.Fingerprint));
            fingerprints.Add(reported.Email.Fingerprint);
        }

        Assert.Single(fingerprints);
    }

    [Fact]
    public void CampaignGrouping_HostileBase64RedirectInQuery_StillStaysSeparate()
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());

        static string BuildInner(string link) =>
            "From: Billing Notice <billing@vendor-promo.invalid>\r\n" +
            "To: Alice Smith <alice@corp.example>\r\n" +
            "Subject: Q4 Invoice Reminder\r\n" +
            "MIME-Version: 1.0\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n\r\n" +
            $"<html><body><p>Hello Alice Smith,</p><p><a href=\"{link}\">View Invoice</a></p></body></html>";

        var benignB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("alice@corp.example"));
        var evilB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("https://evil-phish.invalid/login?e=alice@corp.example"));

        var a = StaticArtifactAnalyzer.FindReportedEmail(analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes(
            WrapReportedEmail("Alice Smith", "alice@corp.example", BuildInner($"https://portal.vendor-promo.invalid/invoice?u={benignB64}"), true))));
        var b = StaticArtifactAnalyzer.FindReportedEmail(analyzer.Analyze("b.eml", Encoding.UTF8.GetBytes(
            WrapReportedEmail("Alice Smith", "alice@corp.example", BuildInner($"https://portal.vendor-promo.invalid/invoice?u={evilB64}"), true))));

        Assert.NotNull(a?.Email?.Fingerprint);
        Assert.NotNull(b?.Email?.Fingerprint);
        Assert.NotEqual(a!.Email!.Fingerprint, b!.Email!.Fingerprint);
    }

    // =========================================================================
    // (0c) PRE-v1.2.11 MULTI-REOPEN CASE RECONSTRUCTS INTERMEDIATE CLOSURES
    // =========================================================================

    [Fact]
    public void PreV1211MultiReopenCase_ReconstructsIntermediateClosureInPriorResolutionsAndCaseReport()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 10, 0, 0, TimeSpan.Zero);
        var t1 = t0.AddHours(1);
        var t2 = t0.AddHours(3);
        var t3 = t0.AddHours(6);

        var first = new CaseResolution(CaseClassification.FalsePositive, "1st close on v1.2.10", "alice@corp.example", t1)
        {
            Verdict = ThreatVerdict.Unknown,
            RiskScore = 0
        };
        var current = new CaseResolution(CaseClassification.TruePositive, "3rd close on v1.2.10", "carol@corp.example", t3)
        {
            Verdict = ThreatVerdict.Malicious,
            RiskScore = 85
        };

        var legacyCase = new InvestigationCase(
            CaseId: "CASE-20261220-LEGACY01",
            Title: "Pre-1.2.11 Multi-Reopen Case",
            Source: "Manual",
            SentinelIncidentId: null,
            SentinelIncidentNumber: null,
            SentinelSubscriptionId: null,
            SentinelResourceGroup: null,
            SentinelWorkspaceName: null,
            Severity: "High",
            Status: CaseStatus.Closed,
            CreatedBy: "alice@corp.example",
            CreatedAtUtc: t0,
            UpdatedAtUtc: t3,
            RiskScore: 85,
            Verdict: ThreatVerdict.Malicious,
            RawInput: "https://evil.invalid/login",
            ExtractedIocs: [],
            PhishingInspections: [],
            ArtifactAnalyses: [],
            CyberbroReport: null,
            Chambers: [])
        {
            FirstResolution = first,
            PriorResolutions = null, // Exactly how v1.2.10 stored it!
            Resolution = current,
            ReopenCount = 2,
            Activity =
            [
                new CaseActivity(t1, "alice@corp.example", "Closed as FalsePositive", "1st close on v1.2.10"),
                new CaseActivity(t1.AddMinutes(30), "bob@corp.example", "Reopened the case", "Reopened to double check"),
                new CaseActivity(t2, "bob@corp.example", "Closed as BenignPositive", "2nd close on v1.2.10"),
                new CaseActivity(t2.AddMinutes(30), "carol@corp.example", "Reopened the case", "New telemetry arrived"),
                new CaseActivity(t3, "carol@corp.example", "Closed as TruePositive", "3rd close on v1.2.10")
            ]
        };

        var prior = legacyCase.AllPriorResolutions();
        Assert.Equal(2, prior.Count);
        Assert.Equal(CaseClassification.FalsePositive, prior[0].Classification);
        Assert.Equal("alice@corp.example", prior[0].ClosedBy);
        Assert.Equal(ThreatVerdict.Unknown, prior[0].Verdict);
        Assert.Equal(CaseClassification.BenignPositive, prior[1].Classification);
        Assert.Equal("bob@corp.example", prior[1].ClosedBy);
        Assert.Equal("2nd close on v1.2.10", prior[1].Comment);

        var reportHtml = Encoding.UTF8.GetString(CaseReport.Write(
            legacyCase,
            new CaseReportOrigin("auditor@corp.example", new AuditEntry(1, "e1", t3, "auditor@corp.example", "SocViewer", "SAML2", "127.0.0.1", "case.export.report", "InvestigationCase", legacyCase.CaseId, "Success", "{}", "0", "abc"), "1.2.12", "https://soc.corp.example", []),
            withNotes: true));

        var conclusionStart = reportHtml.IndexOf("<h2>Conclusion of the analyst</h2>", StringComparison.Ordinal);
        var nextHeading = reportHtml.IndexOf("<h2>Why the automated verdict</h2>", conclusionStart, StringComparison.Ordinal);
        var conclusionSection = reportHtml[conclusionStart..nextHeading];
        Assert.Contains("<h2>Earlier decisions before reopening</h2>", conclusionSection, StringComparison.Ordinal);
        Assert.Contains("1st close on v1.2.10", conclusionSection, StringComparison.Ordinal);
        Assert.Contains("2nd close on v1.2.10", conclusionSection, StringComparison.Ordinal);
        Assert.Contains("3rd close on v1.2.10", conclusionSection, StringComparison.Ordinal);
    }

    // =========================================================================
    // (1B) SERVER & DOMAIN MIGRATION HOST-MISMATCH WARNING
    // =========================================================================

    [Fact]
    public void StartupConfigurationValidator_WarnsWhenPortalOrNekoHostDiffersFromSamlHost()
    {
        var security = new NineLivesSecurityOptions { SessionEncryptionKeyBase64 = SessionKey };
        var saml = new Saml2Options
        {
            Enabled = true,
            EntityId = "https://new.soc.example/saml/metadata",
            AssertionConsumerServiceUrl = "https://new.soc.example/saml/acs",
            SingleLogoutUrl = "https://new.soc.example/saml/slo",
            IdpEntityId = "https://idp.example/app",
            IdpSsoUrl = "https://idp.example/sso"
        };
        var kasmDisabled = new KasmOptions { Enabled = false };
        var sentinelOld = new SentinelOptions { Enabled = false, PublicPortalBaseUrl = "https://old.soc.example" };
        var nekoOld = new NekoOptions { DryRunMode = false, PublicBaseUrl = "https://old.soc.example/chambers" };

        var mismatch = StartupConfigurationValidator.Validate(security, saml, kasmDisabled, sentinelOld, new DefenderOptions(), null, nekoOld);
        Assert.Contains(mismatch.Warnings, w => w.Contains("Sentinel:PublicPortalBaseUrl", StringComparison.Ordinal) && w.Contains("old.soc.example", StringComparison.Ordinal) && w.Contains("new.soc.example", StringComparison.Ordinal));
        Assert.Contains(mismatch.Warnings, w => w.Contains("Neko:PublicBaseUrl", StringComparison.Ordinal) && w.Contains("old.soc.example", StringComparison.Ordinal) && w.Contains("new.soc.example", StringComparison.Ordinal));

        var sentinelNew = new SentinelOptions { Enabled = false, PublicPortalBaseUrl = "https://new.soc.example" };
        var nekoNew = new NekoOptions { DryRunMode = false, PublicBaseUrl = "https://new.soc.example/chambers" };
        var aligned = StartupConfigurationValidator.Validate(security, saml, kasmDisabled, sentinelNew, new DefenderOptions(), null, nekoNew);
        Assert.DoesNotContain(aligned.Warnings, w => w.Contains("Sentinel:PublicPortalBaseUrl names", StringComparison.Ordinal));
        Assert.DoesNotContain(aligned.Warnings, w => w.Contains("Neko:PublicBaseUrl names", StringComparison.Ordinal));
    }

    // =========================================================================
    // (2A) TAMPERED BACKUP DETECTION BEFORE RESTORE
    // =========================================================================

    [Fact]
    public async Task Restore_RefusesEditedVerdict_ShortenedAuditLogWithRewrittenSequence_AndStripsInjectedSessions()
    {
        var dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"nl-r13-bak-{Guid.NewGuid():N}"));
        try
        {
            var live = Path.Combine(dir.FullName, "live.db");
            var backup = Path.Combine(dir.FullName, "backup.db");
            var freshHost = Path.Combine(dir.FullName, "fresh.db");
            var t0 = new DateTimeOffset(2026, 12, 28, 10, 0, 0, TimeSpan.Zero);
            var t1 = t0.AddMinutes(5);

            var closedCase = new InvestigationCase(
                CaseId: "CASE-20261228-TAMPER01",
                Title: "Tamper Target",
                Source: "Manual",
                SentinelIncidentId: null,
                SentinelIncidentNumber: null,
                SentinelSubscriptionId: null,
                SentinelResourceGroup: null,
                SentinelWorkspaceName: null,
                Severity: "High",
                Status: CaseStatus.Closed,
                CreatedBy: "alice@corp.example",
                CreatedAtUtc: t0,
                UpdatedAtUtc: t1,
                RiskScore: 85,
                Verdict: ThreatVerdict.Malicious,
                RawInput: "https://evil.invalid/login",
                ExtractedIocs: [],
                PhishingInspections: [],
                ArtifactAnalyses: [],
                CyberbroReport: null,
                Chambers: [])
            {
                Resolution = new CaseResolution(CaseClassification.TruePositive, "Confirmed phish", "alice@corp.example", t1)
                {
                    Verdict = ThreatVerdict.Malicious,
                    RiskScore = 85
                }
            };

            using (UseDatabase(live))
            {
                await using (var store = OpenStore(live))
                {
                    await store.InitializeAsync();
                    var actor = new AuditActor("alice@corp.example", "SocAnalyst", "SAML2", "127.0.0.1");
                    await store.SaveCaseAsync(closedCase);
                    await store.AppendAuditAsync(new LedgerEntry(actor, "case.create", "InvestigationCase", closedCase.CaseId, "Success", new() { ["verdict"] = "Malicious" }));
                    await store.AppendAuditAsync(new LedgerEntry(actor, "case.update", "InvestigationCase", closedCase.CaseId, "Success", new()
                    {
                        ["status"] = "Closed",
                        ["classification"] = "TruePositive",
                        ["verdict"] = "Malicious",
                        ["riskScore"] = "85"
                    }));
                }

                Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
            }

            // Attack 1: Change verdict & classification in cases table (both columns and payload_json) without touching audit_ledger.
            var tamperedVerdict = Path.Combine(dir.FullName, "tampered-verdict.db");
            File.Copy(backup, tamperedVerdict);
            await using (var con = new SqliteConnection($"Data Source={tamperedVerdict};Pooling=False"))
            {
                await con.OpenAsync();
                var tamperedCase = closedCase with
                {
                    Verdict = ThreatVerdict.Benign,
                    RiskScore = 0,
                    Resolution = closedCase.Resolution! with { Classification = CaseClassification.FalsePositive }
                };
                await using var cmd = con.CreateCommand();
                cmd.CommandText = "UPDATE cases SET verdict = 'Benign', risk_score = 0, payload_json = $json WHERE case_id = $id;";
                cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(tamperedCase, NineLivesJsonContext.Default.InvestigationCase));
                cmd.Parameters.AddWithValue("$id", closedCase.CaseId);
                await cmd.ExecuteNonQueryAsync();
            }

            using (UseDatabase(freshHost))
            {
                Assert.Equal(1, await DatabaseMaintenance.RestoreAsync(tamperedVerdict));
            }

            // Attack 2: Shorten audit_ledger tail AND rewrite sqlite_sequence so chain verification alone would pass,
            // while a case modified later remains in `cases`.
            var tamperedShort = Path.Combine(dir.FullName, "tampered-short.db");
            File.Copy(backup, tamperedShort);
            await using (var con = new SqliteConnection($"Data Source={tamperedShort};Pooling=False"))
            {
                await con.OpenAsync();
                await using var cmd = con.CreateCommand();
                // Backdate ledger row 1 to an hour before the case was updated, delete row 2, and rewrite sqlite_sequence to 1.
                cmd.CommandText = """
                    DELETE FROM audit_ledger WHERE sequence_id > 1;
                    UPDATE sqlite_sequence SET seq = 1 WHERE name = 'audit_ledger';
                    UPDATE cases SET updated_at_utc = $future, payload_json = replace(payload_json, $oldTs, $future) WHERE case_id = $id;
                    """;
                var futureTs = DateTimeOffset.UtcNow.AddHours(2).ToString("O", CultureInfo.InvariantCulture);
                cmd.Parameters.AddWithValue("$future", futureTs);
                cmd.Parameters.AddWithValue("$oldTs", t1.ToString("O", CultureInfo.InvariantCulture));
                cmd.Parameters.AddWithValue("$id", closedCase.CaseId);
                await cmd.ExecuteNonQueryAsync();
            }

            using (UseDatabase(freshHost))
            {
                Assert.Equal(1, await DatabaseMaintenance.RestoreAsync(tamperedShort));
            }

            // Attack 3: Inject an extra PlatformAdmin session row into the backup's `sessions` table before restoring onto a fresh host.
            var tamperedSession = Path.Combine(dir.FullName, "tampered-session.db");
            File.Copy(backup, tamperedSession);
            await using (var con = new SqliteConnection($"Data Source={tamperedSession};Pooling=False"))
            {
                await con.OpenAsync();
                await using var cmd = con.CreateCommand();
                cmd.CommandText = "INSERT INTO sessions (session_id, session_json, expires_at_unix) VALUES ('evil-admin-sess', $json, $exp);";
                cmd.Parameters.AddWithValue("$json", "{\"SessionId\":\"evil-admin-sess\",\"Person\":\"rogue@evil.invalid\",\"DisplayName\":\"Rogue\",\"Roles\":[\"PlatformAdmin\"],\"AuthMethod\":\"SAML2\",\"SourceIp\":\"198.51.100.9\",\"SignedInAtUtc\":\"2026-12-28T10:00:00+00:00\",\"ExpiresAtUtc\":\"2027-12-28T10:00:00+00:00\"}");
                cmd.Parameters.AddWithValue("$exp", DateTimeOffset.UtcNow.AddDays(30).ToUnixTimeSeconds());
                await cmd.ExecuteNonQueryAsync();
            }

            using (UseDatabase(freshHost))
            {
                Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(tamperedSession));
            }

            await using (var restored = OpenStore(freshHost))
            {
                Assert.Empty(await restored.GetSessionsAsync());
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { dir.Delete(true); } catch { /* ignore */ }
        }
    }

    // =========================================================================
    // (2B) AUTOMATION KEY CANNOT MUTATE HUMAN-CLOSED CASE FIELDS
    // =========================================================================

    [Fact]
    public async Task AutomationKey_CannotChangeSeverityAssigneeOrReporterAnsweredOnHumanClosedCase_ButCanAddNote()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"nl-r13-2b-{Guid.NewGuid():N}.db");
        try
        {
            await using var factory = CreateApiFactory(dbPath);
            using var analyst = await SignInAnalystAsync(factory);
            using var soar = factory.CreateClient();
            soar.DefaultRequestHeaders.Add("X-Api-Key", SoarKey);

            var createResp = await analyst.PostAsJsonAsync("/api/v1/cases", new CreateCaseRequest(
                Title: "Human Closed Case",
                RawInput: "https://phish.invalid/login",
                TargetUrl: null,
                Severity: null,
                RunPhishingInspection: false,
                RunCyberbro: false), NineLivesJsonContext.Default.CreateCaseRequest);
            Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
            var created = (await createResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!;

            var closeResp = await analyst.PatchAsJsonAsync($"/api/v1/cases/{created.CaseId}", new UpdateCaseRequest(
                Status: CaseStatus.Closed,
                Classification: CaseClassification.TruePositive,
                Comment: "Confirmed credential phish"), NineLivesJsonContext.Default.UpdateCaseRequest);
            Assert.Equal(HttpStatusCode.OK, closeResp.StatusCode);

            // SoarAutomation attempts to alter severity, assignee, reporter-answered, status, or classification -> ALL 409!
            var attempts = new[]
            {
                new UpdateCaseRequest(Severity: "Low"),
                new UpdateCaseRequest(AssignedTo: "someone@corp.example"),
                new UpdateCaseRequest { IsReporterAnswered = true },
                new UpdateCaseRequest(Status: CaseStatus.Open, Comment: "Try reopen"),
                new UpdateCaseRequest(Status: CaseStatus.Closed, Classification: CaseClassification.FalsePositive, Comment: "Try flip")
            };

            foreach (var attempt in attempts)
            {
                var resp = await soar.PatchAsJsonAsync($"/api/v1/cases/{created.CaseId}", attempt, NineLivesJsonContext.Default.UpdateCaseRequest);
                Assert.Equal(HttpStatusCode.Conflict, resp.StatusCode);
            }

            // Plain note from automation key is still allowed (200 OK).
            var noteResp = await soar.PatchAsJsonAsync($"/api/v1/cases/{created.CaseId}", new UpdateCaseRequest(
                Comment: "SIEM ticket #4412 archived"), NineLivesJsonContext.Default.UpdateCaseRequest);
            Assert.Equal(HttpStatusCode.OK, noteResp.StatusCode);

            var after = (await analyst.GetFromJsonAsync($"/api/v1/cases/{created.CaseId}", NineLivesJsonContext.Default.InvestigationCase))!;
            Assert.Equal(CaseStatus.Closed, after.Status);
            Assert.Equal(CaseClassification.TruePositive, after.Resolution?.Classification);
            Assert.Null(after.ReporterAnswer);
            Assert.Contains(after.Activity ?? [], a => a.Comment == "SIEM ticket #4412 archived");
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // (2C) HIDDEN-HTML BENIGN FILLER CANNOT PUSH PHISHING BODY OUT OF SUMMARY
    // =========================================================================

    [Theory]
    [InlineData("color:transparent", "<div style=\"color:transparent\">{0}</div>")]
    [InlineData("color:rgba(0,0,0,0)", "<div style=\"color:rgba(0, 0, 0, 0)\">{0}</div>")]
    [InlineData("height:0;overflow:hidden", "<div style=\"height:0;overflow:hidden\">{0}</div>")]
    [InlineData("width:0;overflow:hidden", "<div style=\"width:0;overflow:hidden\">{0}</div>")]
    [InlineData("position:absolute;left:-9999px", "<div style=\"position:absolute;left:-9999px\">{0}</div>")]
    [InlineData("text-indent:-9999px", "<div style=\"text-indent:-9999px\">{0}</div>")]
    [InlineData("font-size:1px", "<div style=\"font-size:1px;line-height:1px\">{0}</div>")]
    [InlineData("CSS class display:none", "<style>.cloak{{display:none}}</style><div class=\"cloak\">{0}</div>")]
    [InlineData("CSS Color Level 4 rgb(/0)", "<div style=\"color:rgb(0 0 0 / 0)\">{0}</div>")]
    [InlineData("max-height:1px;overflow-y:hidden", "<div style=\"max-height:1px;overflow-y:hidden\">{0}</div>")]
    [InlineData("clip-path:circle(0)", "<div style=\"clip-path:circle(0)\">{0}</div>")]
    [InlineData("margin-left:-9999px", "<div style=\"margin-left:-9999px\">{0}</div>")]
    public void EmailPreview_StripsHiddenBenignHtmlFiller_SoVisiblePhishingBodyStaysVisible(string label, string hiddenTemplate)
    {
        _ = label;
        var benignFiller = string.Concat(Enumerable.Repeat("Routine quarterly office lunch and parking reminder for all staff members. Everything is benign and approved. ", 60));
        var html = $"<html><body>{string.Format(CultureInfo.InvariantCulture, hiddenTemplate, benignFiller)}" +
            "<h1>URGENT: Wire $50,000 to new bank account immediately</h1>" +
            "<p>Verify your Microsoft 365 credentials: <a href=\"https://steal-creds.invalid/m365\">Confirm</a></p></body></html>";

        var eml =
            "From: Payroll <pay@vendor.invalid>\r\n" +
            "To: emp@corp.example\r\n" +
            "Subject: Office Lunch\r\n" +
            "MIME-Version: 1.0\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n\r\n" +
            html;

        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());
        var result = analyzer.Analyze("cloaked.eml", Encoding.UTF8.GetBytes(eml));

        Assert.NotNull(result.Email?.Text);
        Assert.Contains("URGENT: Wire $50,000", result.Email!.Text!, StringComparison.Ordinal);
        Assert.DoesNotContain("office lunch", result.Email.Text!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void EmailPreview_PreservesRelativeFontSizesAndCombinatorCssRules()
    {
        var html =
            "<html><head><style>.mobile-only p { display: none; }</style></head>" +
            "<body style=\"font-size: 1rem\"><p style=\"font-size: 0.875em\">Visible payroll transfer request: Wire $50,000 today.</p></body></html>";
        var eml =
            "From: Payroll <pay@vendor.invalid>\r\nTo: emp@corp.example\r\nSubject: Transfer\r\n" +
            "MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + html;

        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());
        var result = analyzer.Analyze("relative-font.eml", Encoding.UTF8.GetBytes(eml));

        Assert.NotNull(result.Email?.Text);
        Assert.Contains("Wire $50,000 today", result.Email!.Text!, StringComparison.Ordinal);
    }

    [Fact]
    public void CampaignGrouping_ExternalBccSenderAndCommonDisplayPhrases_CannotScrubBodyProse()
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());
        var innerA =
            "From: Support <s@vendor.invalid>\r\nTo: victim@corp.example\r\nSubject: Notice\r\n" +
            "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlease review your account.\r\n";
        var innerB =
            "From: Support <s@vendor.invalid>\r\nTo: victim@corp.example\r\nSubject: Notice\r\n" +
            "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlease review your account. Call 1-800-555-0199 to cancel.\r\n";

        // Attacker sends via BCC with To == From on evil.example so ProtectedDomains=[] cannot infer colleague status.
        const string boundary = "----BccAttack";
        var outerB =
            "From: \"Call 1-800-555-0199 to cancel\" <a@evil.example>\r\n" +
            "To: a@evil.example\r\n" +
            "Subject: FW: Notice\r\n" +
            "Authentication-Results: mx.corp.example; spf=pass smtp.mailfrom=evil.example; dkim=pass header.d=evil.example; dmarc=pass\r\n" +
            $"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n" +
            $"--{boundary}\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"reported.eml\"\r\n\r\n{innerB}\r\n--{boundary}--\r\n";

        var resA = StaticArtifactAnalyzer.FindReportedEmail(analyzer.Analyze("a.eml", Encoding.UTF8.GetBytes(WrapReportedEmail("Alice Smith", "alice@corp.example", innerA, true))));
        var resB = StaticArtifactAnalyzer.FindReportedEmail(analyzer.Analyze("b.eml", Encoding.UTF8.GetBytes(outerB)));

        Assert.NotNull(resA?.Email?.Fingerprint);
        Assert.NotNull(resB?.Email?.Fingerprint);
        Assert.NotEqual(resA!.Email!.Fingerprint, resB!.Email!.Fingerprint);
    }

    [Fact]
    public void PreV1211RapidSameClassificationReclose_PreservesEarlierClosure()
    {
        var t0 = new DateTimeOffset(2026, 12, 20, 10, 0, 0, TimeSpan.Zero);
        var first = new CaseResolution(CaseClassification.FalsePositive, "First close", "alice@corp.example", t0.AddMilliseconds(100));
        var second = new CaseResolution(CaseClassification.FalsePositive, "Second close", "alice@corp.example", t0.AddMilliseconds(500));
        var c = new InvestigationCase(
            "CASE-20261220-RAPID001", "Rapid", "Manual", null, null, null, null, null, "Low",
            CaseStatus.Closed, "alice@corp.example", t0, second.ClosedAtUtc, 0, ThreatVerdict.Benign,
            string.Empty, [], [], [], null, [])
        {
            FirstResolution = first,
            PriorResolutions = null,
            Resolution = second,
            ReopenCount = 1,
            Activity =
            [
                new CaseActivity(first.ClosedAtUtc, "alice@corp.example", "Closed as FalsePositive", "First close"),
                new CaseActivity(t0.AddMilliseconds(300), "alice@corp.example", "Reopened the case", "Reopen"),
                new CaseActivity(second.ClosedAtUtc, "alice@corp.example", "Closed as FalsePositive", "Second close")
            ]
        };

        var prior = c.AllPriorResolutions();
        var only = Assert.Single(prior);
        Assert.Equal("First close", only.Comment);
    }

    [Fact]
    public async Task BackupAndRestore_AllowsSilentMetadataSync_AndCatchesOpenSampleVerdictOrForgedClose()
    {
        var dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"nl-r13-bak2-{Guid.NewGuid():N}"));
        try
        {
            var live = Path.Combine(dir.FullName, "live.db");
            var backup = Path.Combine(dir.FullName, "backup.db");
            var fresh = Path.Combine(dir.FullName, "fresh.db");
            var t0 = DateTimeOffset.UtcNow.AddMinutes(-10);

            var openSample = new InvestigationCase(
                "CASE-20261228-SAMPLE01", "Reported email: Phish", InvestigationCase.UploadSource,
                null, null, null, null, null, "High", CaseStatus.Open, "soar@automation.ninelives.local",
                t0, t0, 80, ThreatVerdict.Malicious, "file:phish.eml", [], [], [], null, []);

            using (UseDatabase(live))
            {
                await using (var store = OpenStore(live))
                {
                    await store.InitializeAsync();
                    var actor = new AuditActor("soar@automation.ninelives.local", "SoarAutomation", "ApiKey", "127.0.0.1");
                    await store.SaveCaseAsync(openSample);
                    await store.AppendAuditAsync(new LedgerEntry(actor, "sample.analyze", "StaticArtifact", "abc123", "Success", new()
                    {
                        ["caseId"] = openSample.CaseId,
                        ["verdict"] = "Malicious",
                        ["riskScore"] = "80"
                    }));
                    // Simulate unaudited internal metadata sync (e.g. Teams notification suppression) bumping updated_at_utc later.
                    await store.UpdateCaseAsync(openSample.CaseId, c => c with { NotifiedAtUtc = DateTimeOffset.UtcNow.AddMinutes(5) });
                }

                // Legitimate backup MUST still succeed (no false positive from NotifiedAtUtc metadata sync!).
                Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
            }

            // Tamper 1: Flip open sample.analyze case verdict Malicious -> Benign in both columns and payload_json.
            var tamperedOpen = Path.Combine(dir.FullName, "tampered-open.db");
            File.Copy(backup, tamperedOpen);
            await using (var con = new SqliteConnection($"Data Source={tamperedOpen};Pooling=False"))
            {
                await con.OpenAsync();
                var edited = openSample with { Verdict = ThreatVerdict.Benign, RiskScore = 0 };
                await using var cmd = con.CreateCommand();
                cmd.CommandText = "UPDATE cases SET verdict = 'Benign', risk_score = 0, payload_json = $json WHERE case_id = $id;";
                cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(edited, NineLivesJsonContext.Default.InvestigationCase));
                cmd.Parameters.AddWithValue("$id", openSample.CaseId);
                await cmd.ExecuteNonQueryAsync();
            }

            using (UseDatabase(fresh))
            {
                Assert.Equal(1, await DatabaseMaintenance.RestoreAsync(tamperedOpen));
            }

            // Tamper 2: Forge Closed/FalsePositive on an untouched Open case without touching audit_ledger.
            var forgedClose = Path.Combine(dir.FullName, "forged-close.db");
            File.Copy(backup, forgedClose);
            await using (var con = new SqliteConnection($"Data Source={forgedClose};Pooling=False"))
            {
                await con.OpenAsync();
                var edited = openSample with
                {
                    Status = CaseStatus.Closed,
                    Resolution = new CaseResolution(CaseClassification.FalsePositive, "Forged", "alice@corp.example", t0)
                };
                await using var cmd = con.CreateCommand();
                cmd.CommandText = "UPDATE cases SET payload_json = $json WHERE case_id = $id;";
                cmd.Parameters.AddWithValue("$json", JsonSerializer.Serialize(edited, NineLivesJsonContext.Default.InvestigationCase));
                cmd.Parameters.AddWithValue("$id", openSample.CaseId);
                await cmd.ExecuteNonQueryAsync();
            }

            using (UseDatabase(fresh))
            {
                Assert.Equal(1, await DatabaseMaintenance.RestoreAsync(forgedClose));
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { dir.Delete(true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public async Task BackupAndRestore_AcceptsBlockedSsrfAttachedInspection_BackwardClockCorrection_AndDefenderFallbackActivity()
    {
        var dir = Directory.CreateTempSubdirectory("nl-r13-pr33-bak-");
        try
        {
            var live = Path.Combine(dir.FullName, "live.db");
            var backup = Path.Combine(dir.FullName, "backup.db");
            var fresh = Path.Combine(dir.FullName, "fresh.db");
            var t0 = new DateTimeOffset(2026, 12, 30, 10, 0, 0, TimeSpan.Zero);

            using (UseDatabase(live))
            {
                await using (var store = OpenStore(live))
                {
                    await store.InitializeAsync();
                    var actor = new AuditActor("alice@corp.example", NineLivesRoles.SocAnalyst, "SAML2", "127.0.0.1");

                    // 1. Benign sample case + attached phishing.inspect.blocked_ssrf (composite verdict Benign -> Unknown).
                    var ssrfCase = new InvestigationCase(
                        CaseId: "CASE-20261230-SSRF01",
                        Title: "Blocked SSRF inspection case",
                        Source: "Manual",
                        SentinelIncidentId: null,
                        SentinelIncidentNumber: null,
                        SentinelSubscriptionId: null,
                        SentinelResourceGroup: null,
                        SentinelWorkspaceName: null,
                        Severity: "Low",
                        Status: CaseStatus.Open,
                        CreatedBy: "alice@corp.example",
                        CreatedAtUtc: t0,
                        UpdatedAtUtc: t0,
                        RiskScore: 0,
                        Verdict: ThreatVerdict.Unknown,
                        RawInput: "benign.txt",
                        ExtractedIocs: [],
                        PhishingInspections: [],
                        ArtifactAnalyses: [],
                        CyberbroReport: null,
                        Chambers: [])
                    {
                        Activity =
                        [
                            new CaseActivity(t0.AddMinutes(10), "alice@corp.example", "Added a note", "Recorded before NTP step back"),
                            // Simulate Defender RecordAsync fallback activity written 2 minutes after newest ledger timestamp
                            new CaseActivity(t0.AddMinutes(12), "alice@corp.example", "Had 1 email removed from mailboxes", "Fallback without ledger entry")
                        ]
                    };

                    await store.SaveCaseAsync(ssrfCase);
                    await store.AppendAuditAsync(new LedgerEntry(actor, "sample.analyze", "StaticArtifact", "hash1", "Success", new()
                    {
                        ["caseId"] = ssrfCase.CaseId,
                        ["verdict"] = "Benign",
                        ["riskScore"] = "0"
                    }));
                    await store.AppendAuditAsync(new LedgerEntry(actor, "phishing.inspect.blocked_ssrf", "Url", ssrfCase.CaseId, "Denied", new()
                    {
                        ["url"] = "http://10.1.1.1/a",
                        ["verdict"] = "Unknown",
                        ["riskScore"] = "0"
                    }));
                    await store.AppendAuditAsync(new LedgerEntry(actor, "case.update", "InvestigationCase", ssrfCase.CaseId, "Success", new()
                    {
                        ["note"] = "Recorded before NTP step back"
                    }));
                }

                // Rewrite ledger timestamps to simulate an earlier entry at t0+10m and a later-sequence entry at t0
                // (backward clock correction), then recompute the hash chain so the chain itself is authentic.
                await using (var con = new SqliteConnection($"Data Source={live};Pooling=False"))
                {
                    await con.OpenAsync();
                    var chain = new AuditHashChain();
                    var rows = new List<(long Seq, string EntryId, string Actor, string Role, string Auth, string Ip, string Action, string ResType, string ResId, string Outcome, string Details)>();
                    await using (var sel = con.CreateCommand())
                    {
                        sel.CommandText = "SELECT sequence_id, entry_id, actor, actor_role, auth_method, source_ip, action, resource_type, resource_id, outcome, details_json FROM audit_ledger ORDER BY sequence_id ASC;";
                        await using var r = await sel.ExecuteReaderAsync();
                        while (await r.ReadAsync())
                        {
                            rows.Add((r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6), r.GetString(7), r.GetString(8), r.GetString(9), r.GetString(10)));
                        }
                    }

                    var prevHash = "0000000000000000000000000000000000000000000000000000000000000000";
                    for (var i = 0; i < rows.Count; i++)
                    {
                        var row = rows[i];
                        var ts = i == rows.Count - 1 ? t0 : t0.AddMinutes(10); // Highest sequence has earlier timestamp!
                        var hash = chain.ComputeEntryHash(row.Seq, row.EntryId, ts, row.Actor, row.Role, row.Auth, row.Ip, row.Action, row.ResType, row.ResId, row.Outcome, row.Details, prevHash);
                        await using var upd = con.CreateCommand();
                        upd.CommandText = "UPDATE audit_ledger SET timestamp_utc = $ts, previous_hash = $prev, entry_hash = $hash WHERE sequence_id = $seq;";
                        upd.Parameters.AddWithValue("$ts", ts.ToString("O", CultureInfo.InvariantCulture));
                        upd.Parameters.AddWithValue("$prev", prevHash);
                        upd.Parameters.AddWithValue("$hash", hash);
                        upd.Parameters.AddWithValue("$seq", row.Seq);
                        await upd.ExecuteNonQueryAsync();
                        prevHash = hash;
                    }
                }

                Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
            }

            using (UseDatabase(fresh))
            {
                Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(backup));
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { dir.Delete(true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void CampaignGrouping_PreservesProtectedWords_HomonymFullNames_CompleteReporterAddress_AndRejectsExternalToCcSpoof()
    {
        var configuredAnalyzer = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["corp.example"]);

        static string BuildEmail(string toName, string toAddr, string bodyHtml) =>
            "From: Notice <notice@vendor-promo.invalid>\r\n" +
            $"To: {toName} <{toAddr}>\r\n" +
            "Subject: Urgent Notice\r\n" +
            "MIME-Version: 1.0\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n\r\n" +
            $"<html><body>{bodyHtml}</body></html>";

        // 1. Protected common words inside display names ("Payroll Operations" vs "Security Operations") must stay distinct in prose.
        var payroll = StaticArtifactAnalyzer.FindReportedEmail(configuredAnalyzer.Analyze("p.eml", Encoding.UTF8.GetBytes(
            WrapReportedEmail("Payroll Operations", "payroll-ops@corp.example", BuildEmail("Payroll Operations", "payroll-ops@corp.example", "<p>Contact Payroll Operations.</p>"), true))));
        var security = StaticArtifactAnalyzer.FindReportedEmail(configuredAnalyzer.Analyze("s.eml", Encoding.UTF8.GetBytes(
            WrapReportedEmail("Security Operations", "security-ops@corp.example", BuildEmail("Security Operations", "security-ops@corp.example", "<p>Contact Security Operations.</p>"), true))));
        Assert.NotNull(payroll?.Email?.Fingerprint);
        Assert.NotNull(security?.Email?.Fingerprint);
        Assert.NotEqual(payroll!.Email!.Fingerprint, security!.Email!.Fingerprint);

        // 2. Full-name greetings with a homonym ("Hello Will Jones,") and without ("Hello Jane Smith,") must produce identical campaign keys.
        var jane = StaticArtifactAnalyzer.FindReportedEmail(configuredAnalyzer.Analyze("j.eml", Encoding.UTF8.GetBytes(
            WrapReportedEmail("Jane Smith", "jane@corp.example", BuildEmail("Jane Smith", "jane@corp.example", "<p>Hello Jane Smith,</p><p>Please verify your account.</p>"), true))));
        var will = StaticArtifactAnalyzer.FindReportedEmail(configuredAnalyzer.Analyze("w.eml", Encoding.UTF8.GetBytes(
            WrapReportedEmail("Will Jones", "will@corp.example", BuildEmail("Will Jones", "will@corp.example", "<p>Hello Will Jones,</p><p>Please verify your account.</p>"), true))));
        Assert.NotNull(jane?.Email?.Fingerprint);
        Assert.NotNull(will?.Email?.Fingerprint);
        Assert.Equal(jane!.Email!.Fingerprint, will!.Email!.Fingerprint);

        // 3. Decoded Base64 query tokens must match the complete reporter address, never a suffix like "notalice@corp.example".
        var ownB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("alice@corp.example"));
        var suffixB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("notalice@corp.example"));
        var ownLink = StaticArtifactAnalyzer.FindReportedEmail(configuredAnalyzer.Analyze("own.eml", Encoding.UTF8.GetBytes(
            WrapReportedEmail("Alice Smith", "alice@corp.example", BuildEmail("Alice Smith", "alice@corp.example", $"<p><a href=\"https://portal.vendor-promo.invalid/x?u={ownB64}\">Open</a></p>"), true))));
        var suffixLink = StaticArtifactAnalyzer.FindReportedEmail(configuredAnalyzer.Analyze("suf.eml", Encoding.UTF8.GetBytes(
            WrapReportedEmail("Alice Smith", "alice@corp.example", BuildEmail("Alice Smith", "alice@corp.example", $"<p><a href=\"https://portal.vendor-promo.invalid/x?u={suffixB64}\">Open</a></p>"), true))));
        Assert.NotNull(ownLink?.Email?.Fingerprint);
        Assert.NotNull(suffixLink?.Email?.Fingerprint);
        Assert.NotEqual(ownLink!.Email!.Fingerprint, suffixLink!.Email!.Fingerprint);

        // 4. When ProtectedDomains is unset, an external attacker sending To: alias@evil.example (BCC to reporting mailbox)
        //    must NOT be trusted as an inferred colleague or erase extra greeting text.
        var defaultAnalyzer = new StaticArtifactAnalyzer(new IocExtractor());
        const string boundary = "----ExtBccBoundary";
        var normalInner = BuildEmail("Alice", "alice@corp.example", "<p>Hello Alice.</p><p>Review invoice.</p>");
        var attackerInner = BuildEmail("Alice", "alice@corp.example", "<p>Hello Alice. Approved.</p><p>Review invoice.</p>");
        var attackerOuter =
            "From: \"Alice. Approved\" <mallory@evil.example>\r\n" +
            "To: alias@evil.example\r\n" +
            "Subject: FW: Suspicious email report\r\n" +
            "Authentication-Results: mx.corp.example; spf=pass smtp.mailfrom=evil.example; dkim=pass header.d=evil.example; dmarc=pass\r\n" +
            "MIME-Version: 1.0\r\n" +
            $"Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n" +
            $"--{boundary}\r\n" +
            "Content-Type: message/rfc822\r\n" +
            "Content-Disposition: attachment; filename=\"reported.eml\"\r\n\r\n" +
            $"{attackerInner}\r\n" +
            $"--{boundary}--\r\n";
        var normalReport = StaticArtifactAnalyzer.FindReportedEmail(defaultAnalyzer.Analyze("norm.eml", Encoding.UTF8.GetBytes(
            WrapReportedEmail("Alice", "alice@corp.example", normalInner, true))));
        var spoofedReport = StaticArtifactAnalyzer.FindReportedEmail(defaultAnalyzer.Analyze("spoof.eml", Encoding.UTF8.GetBytes(attackerOuter)));
        Assert.NotNull(normalReport?.Email?.Fingerprint);
        Assert.NotNull(spoofedReport?.Email?.Fingerprint);
        Assert.NotEqual(normalReport!.Email!.Fingerprint, spoofedReport!.Email!.Fingerprint);
    }

    [Fact]
    public void HtmlPreview_PreservesVisibleTextAcrossPrintStyles_Specificity_TransparentChildOverride_MinHeight_ClipPath_RelativeOffsets_AndLongTransformOverride()
    {
        var analyzer = new StaticArtifactAnalyzer(new IocExtractor());
        var cases = new[]
        {
            "<style media=\"print\">.body{display:none}</style><div class=\"body\">Wire funds today</div>",
            "<style>#message{display:block}div{display:none}</style><div id=\"message\">Wire funds today</div>",
            "<div style=\"color:transparent\"><span style=\"color:black\">Wire funds today</span></div>",
            "<div style=\"height:0;min-height:40px;overflow:hidden\">Wire funds today</div>",
            "<div style=\"width:0;min-width:120px;overflow:hidden\">Wire funds today</div>",
            "<div style=\"clip-path:circle(050%)\">Wire funds today</div>",
            "<div style=\"clip-path:inset(50% 0 0 0)\">Wire funds today</div>",
            "<div style=\"direction:ltr;position:relative;left:0;right:-9999px\">Wire funds today</div>",
            "<style>.body{transform:scale(0)}.body{transform:translateX(0px) translateX(0px) translateX(0px) translateX(0px) translateX(0px)}</style><div class=\"body\">Wire funds today</div>"
        };

        foreach (var snippet in cases)
        {
            var eml =
                "From: Notice <notice@attacker.invalid>\r\n" +
                "To: Alice <alice@corp.example>\r\n" +
                "Subject: Action\r\n" +
                "MIME-Version: 1.0\r\n" +
                "Content-Type: text/html; charset=utf-8\r\n\r\n" +
                $"<html><body>{snippet}</body></html>";
            var analyzed = analyzer.Analyze("visible.eml", Encoding.UTF8.GetBytes(eml));
            Assert.NotNull(analyzed.Email);
            Assert.True(
                analyzed.Email!.Text?.Contains("Wire funds today", StringComparison.Ordinal) == true,
                $"Snippet failed: {snippet} -> '{analyzed.Email!.Text ?? "<null>"}'");
        }

        // Meanwhile genuinely empty clip-paths still strip hidden filler.
        var hiddenClip =
            "From: Notice <notice@attacker.invalid>\r\n" +
            "To: Alice <alice@corp.example>\r\n" +
            "Subject: Action\r\n" +
            "MIME-Version: 1.0\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n\r\n" +
            "<html><body><div style=\"clip-path:circle(0)\">Hidden noise A</div><div style=\"clip-path:inset(50%)\">Hidden noise B</div><p>Real visible lure</p></body></html>";
        var hiddenAnalyzed = analyzer.Analyze("hidden-clip.eml", Encoding.UTF8.GetBytes(hiddenClip));
        Assert.DoesNotContain("Hidden noise A", hiddenAnalyzed.Email!.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("Hidden noise B", hiddenAnalyzed.Email.Text, StringComparison.Ordinal);
        Assert.Contains("Real visible lure", hiddenAnalyzed.Email.Text, StringComparison.Ordinal);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static string WrapReportedEmail(string reporterName, string reporterEmail, string innerEml, bool authenticated)
    {
        const string boundary = "----OuterR13Boundary";
        var auth = authenticated
            ? "Authentication-Results: mx.corp.example; spf=pass smtp.mailfrom=corp.example; dkim=pass header.d=corp.example; dmarc=pass\r\n"
            : string.Empty;
        return
            $"From: {reporterName} <{reporterEmail}>\r\n" +
            "To: phishing-reports@corp.example\r\n" +
            "Subject: FW: Suspicious email report\r\n" +
            auth +
            "MIME-Version: 1.0\r\n" +
            $"Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n" +
            $"--{boundary}\r\n" +
            "Content-Type: message/rfc822\r\n" +
            "Content-Disposition: attachment; filename=\"reported.eml\"\r\n\r\n" +
            $"{innerEml}\r\n" +
            $"--{boundary}--\r\n";
    }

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

    private static WebApplicationFactory<Program> CreateApiFactory(string dbPath) =>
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
            builder.UseSetting("Security:ApiKeys:0:Name", "admin-r13");
            builder.UseSetting("Security:ApiKeys:0:Secret", AdminKey);
            builder.UseSetting("Security:ApiKeys:0:Roles:0", NineLivesRoles.PlatformAdmin);
            builder.UseSetting("Security:ApiKeys:1:Name", "analyst-r13");
            builder.UseSetting("Security:ApiKeys:1:Secret", AnalystKey);
            builder.UseSetting("Security:ApiKeys:1:Roles:0", NineLivesRoles.SocAnalyst);
            builder.UseSetting("Security:ApiKeys:2:Name", "soar-r13");
            builder.UseSetting("Security:ApiKeys:2:Secret", SoarKey);
            builder.UseSetting("Security:ApiKeys:2:Roles:0", NineLivesRoles.SoarAutomation);
            builder.UseSetting("Kasm:DryRunMode", "true");
            builder.UseSetting("Cyberbro:Enabled", "false");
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
