using System.Net;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Cyberbro;
using NineLives.Orchestrator.Persistence;
using NineLives.Orchestrator.Workflow;
using NineLives.Security.Auth;
using NineLives.Security.Logging;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Round 17 hardening regression tests covering:
/// (0a) Eliminating false alarms on 50+ honest non-clicker reports across 7 languages while keeping 0 misses on real clickers;
/// (0b) Security:ExternalReportContact team address on external HTML reports (notes=false) + pre-export UI disclosure;
/// (0c) Re-check Links retrying previously timed-out/incomplete URLs even when other links are unvisited, and KeepStronger replacing
///      an incomplete Unknown timeout (score 15) with a completed 200 OK Benign result;
/// (2A) Per-reporter 3-case clicker-urgency fairness cap in sort=urgent + Security:MutedReporters flood stop (400 ReporterMuted);
/// (2B) CyberbroClient hardening against unrequested observables, duplicate conflicting answers, and >4 MiB oversized payloads;
/// (2C) Personal one-click action links (unsubscribe, approve, reset-password, RSVP) skipped on auto-fetch with AnalysisGap
///      and sensitive personal query tokens stripped by SentLink.Of & Redactor.Sanitize.
/// </summary>
public sealed class Round17HardeningTests
{
    private static readonly string SessionKey = Convert.ToBase64String(Encoding.UTF8.GetBytes("r17-session-key-0123456789abcdef"));
    private const string AdminKey = "r17-admin-key-secret-0123456789abcdef";

    // =========================================================================
    // (0a) 50+ HONEST NON-CLICKER REPORTS VS REAL CLICKERS ACROSS 7 LANGUAGES
    // =========================================================================

    [Theory]
    [InlineData("I clicked Report in Outlook to send this to you.")]
    [InlineData("I clicked the Report Phishing button as instructed.")]
    [InlineData("I clicked forward to send this suspicious email to SOC.")]
    [InlineData("I clicked delete and reported it here.")]
    [InlineData("I clicked Junk on this message.")]
    [InlineData("Looks fake — I only clicked Report, nothing inside.")]
    [InlineData("I opened a ticket with the service desk about this.")]
    [InlineData("I opened a support case #4412 for this vendor.")]
    [InlineData("I opened the email in Outlook preview pane, did not touch links.")]
    [InlineData("I opened Outlook this morning and saw this waiting.")]
    [InlineData("I opened this message on my phone just to read it.")]
    [InlineData("Just opened the message to forward it to security.")]
    [InlineData("I ran a virus scan just in case, nothing found.")]
    [InlineData("I ran it by my manager and we think it is phishing.")]
    [InlineData("I transferred the caller to reception and reported their follow-up email.")]
    [InlineData("Can you check if anyone clicked this link?")]
    [InlineData("Did someone click on this already?")]
    [InlineData("What happens if I clicked a link like this?")]
    [InlineData("My manager asked if I clicked it — I am forwarding for review.")]
    [InlineData("Automatic reply: I am out of the office until 5 January. If you opened a support ticket, it will be answered on my return.")]
    [InlineData("Automatische Antwort: Ich bin abwesend. Falls Sie ein Ticket geöffnet haben, wenden Sie sich an das Team.")]
    [InlineData("Réponse automatique : Je suis absent jusqu'au 5 janvier. Si vous avez ouvert un ticket, merci de patienter.")]
    [InlineData("Please check this email.\n\n--\nJane Doe | Branch Opened 2019\nContoso Pty Ltd")]
    [InlineData("Suspicious invoice attached.\n\n--\nAlex Chen | Paid Media Manager\nContoso Marketing")]
    [InlineData("Forwarding this.\n\nCONFIDENTIALITY NOTICE: If you received this in error, do not click any links and delete it immediately.")]
    [InlineData("Is this genuine?\n\n> Bob wrote:\n> I clicked the link yesterday.")]
    [InlineData("Checking this for finance.\n-----Original Message-----\nFrom: Vendor\nWe paid your account.")]
    [InlineData("Is this one of the phishing drills where we get flagged if we clicked?")]
    [InlineData("This email asks me to enter my password to view a document.")]
    [InlineData("Looks like it wants me to sign in to a fake SharePoint page.")]
    [InlineData("Is this Pulse survey email from HR genuine?")]
    [InlineData("Spam from some marketing clique.")]
    [InlineData("Ich habe auf Melden geklickt und die E-Mail weitergeleitet.")]
    [InlineData("Ich habe ein Ticket beim Helpdesk geöffnet.")]
    [InlineData("Ich habe auf Phishing melden geklickt.")]
    [InlineData("Was wäre, wenn jemand auf den Link geklickt hätte?")]
    [InlineData("Ich habe nichts angeklickt und keine Datei geöffnet.")]
    [InlineData("J'ai cliqué sur Signaler le hameçonnage dans Outlook.")]
    [InlineData("J'ai ouvert un ticket au support informatique.")]
    [InlineData("Je n'ai pas cliqué sur le lien et je n'ai rien ouvert.")]
    [InlineData("Hice clic en Informar de suplantación de identidad.")]
    [InlineData("Abrí un ticket con soporte sobre este correo.")]
    [InlineData("No hice clic en el enlace ni abrí el archivo.")]
    [InlineData("Ho cliccato su Segnala phishing in Outlook.")]
    [InlineData("Ho aperto un ticket con il supporto IT.")]
    [InlineData("Non ho cliccato sul link e non ho aperto nulla.")]
    [InlineData("Ik heb op Phishing rapporteren geklikt in Outlook.")]
    [InlineData("Ik heb een ticket geopend bij de servicedesk.")]
    [InlineData("Ik heb niet geklikt en geen bijlage geopend.")]
    [InlineData("Kliknąłem przycisk Zgłoś phishing w programie Outlook.")]
    [InlineData("Otworzyłem zgłoszenie w dziale IT.")]
    [InlineData("I clicked 'Report' in Outlook.")]
    [InlineData("I clicked \"Report Phishing\" button.")]
    [InlineData("If you clicked a link in error, contact IT immediately.")]
    [InlineData("Ich habe auf den Melden-Button geklickt.")]
    [InlineData("Hice clic en el botón de informar.")]
    [InlineData("Kliknąłem w przycisk Zgłoś phishing.")]
    [InlineData("Mijn manager vroeg of ik heb geklikt.")]
    [InlineData("Me preguntó si hice clic en el enlace.")]
    [InlineData("Opened anything? No.")]
    [InlineData("Has anyone clicked this link?")]
    [InlineData("Nie kliknąłem w link i nie otworzyłem załącznika.")]
    public void ReporterInteraction_DoesNotFalseAlarmOnHonestReportingAndMailClientNotes(string message)
    {
        Assert.False(ReporterInteraction.WasReported(message), $"Expected false for honest report: {message}");
    }

    [Theory]
    [InlineData("I clicked the link in this email by mistake.")]
    [InlineData("Clicked by mistake.")]
    [InlineData("> Vendor wrote:\n> Please verify\n\nSorry, I clicked the link and typed my password.")]
    [InlineData("I opened the attached invoice PDF and enabled macros.")]
    [InlineData("Ich habe versehentlich auf den Link geklickt.")]
    [InlineData("Je n'ai pas fait attention et j'ai cliqué sur le lien.")]
    [InlineData("Hice clic en el enlace e ingresé mi contraseña.")]
    [InlineData("Ho cliccato sul link e ho inserito la mia password.")]
    [InlineData("Ik heb op de link geklikt en mijn wachtwoord ingevoerd.")]
    [InlineData("I clicked the link - what should I do?")]
    [InlineData("I entered my password — am I compromised?")]
    [InlineData("I clicked the link so should I change my password?")]
    [InlineData("I clicked the link and then clicked Report.")]
    [InlineData("I opened the attachment and opened a ticket.")]
    [InlineData("I ran the macro and ran a virus scan.")]
    [InlineData("I clicked the unsubscribe link.")]
    [InlineData("Please check my account because I clicked the link.")]
    [InlineData("I clicked the link and wonder if I need a reset.")]
    [InlineData("My boss asked why I clicked the link.")]
    [InlineData("Ich habe auf den Link geklickt und auf Melden geklickt.")]
    [InlineData("Ich habe auf den Link geklickt und wäre dankbar für Hilfe.")]
    [InlineData("Falls es wichtig ist: ich habe auf den Link geklickt.")]
    [InlineData("J'ai cliqué sur le lien et j'ai cliqué sur Signaler.")]
    [InlineData("Can you help because I clicked the link and entered my password?")]
    [InlineData("Is it bad that I clicked the link?")]
    [InlineData("What should I do now that I clicked the link?")]
    [InlineData("My manager asked if I clicked it and I told her I entered my password.")]
    [InlineData("I clicked the Block link in the email.")]
    [InlineData("I opened the email attachment.")]
    [InlineData("Ich habe die E-Mail und den Anhang geöffnet.")]
    [InlineData("Ik heb de mail en de bijlage geopend.")]
    [InlineData("Ho inserito la password e il capo ha chiesto se qualcuno ha cliccato.")]
    [InlineData("Kliknąłem w link i wpisałem swoje hasło.")]
    public void ReporterInteraction_StillCatchesAllRealClickersAcrossSevenLanguages(string message)
    {
        Assert.True(ReporterInteraction.WasReported(message), $"Expected true for real clicker: {message}");
    }

    // =========================================================================
    // (0b) EXTERNAL REPORT TEAM CONTACT & PRE-EXPORT DISCLOSURE
    // =========================================================================

    [Fact]
    public void ExternalReport_UsesConfiguredTeamContactInsteadOfAnalystEmail_WhileInternalKeepsAnalyst()
    {
        var now = DateTimeOffset.UtcNow;
        var c = new InvestigationCase(
            "CASE-20261231-R17EXT01", "Supplier Inquiry", "Manual", null, null, null, null, null, "Medium", CaseStatus.Closed,
            "jane.analyst@corp.example", now, now, 30, ThreatVerdict.Suspicious, "https://evil.invalid/a",
            [], [], [], null,
            [new DetonationChamber("CHM-1", "CASE-20261231-R17EXT01", "kasm-1", "kasm-1", NekoBrowserProfile.Firefox, "https://evil.invalid/a", null, 0, 0, "https://kasm:443", string.Empty, string.Empty, ChamberStatus.Burned, "op.one@corp.example", now, now.AddMinutes(15), now.AddMinutes(2), "done") { OpenedBy = [new ChamberOpening("op.two@corp.example", now.AddMinutes(1))] }],
            AssignedTo: "bob.analyst@corp.example",
            Resolution: new CaseResolution(CaseClassification.TruePositive, "Confirmed phish", "carol.analyst@corp.example", now) { Verdict = ThreatVerdict.Suspicious, RiskScore = 30 },
            TriagedAtUtc: now);
        var origin = new CaseReportOrigin(
            "jane.analyst@corp.example",
            new AuditEntry(77, "aud_r17ext", now, "jane.analyst@corp.example", "SocAnalyst", "SAML2", "127.0.0.1", "case.export.report", "InvestigationCase", c.CaseId, "Success", "{}", "0000", "1111"),
            "1.2.16", "https://soc.corp.example", [], ExternalContact: "soc-team@corp.example");

        var externalHtml = Encoding.UTF8.GetString(CaseReport.Write(c, origin, withNotes: false));
        Assert.Contains("soc-team@corp.example", externalHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("jane.analyst@corp.example", externalHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("bob.analyst@corp.example", externalHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("carol.analyst@corp.example", externalHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("op.one@corp.example", externalHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("op.two@corp.example", externalHtml, StringComparison.Ordinal);

        var internalHtml = Encoding.UTF8.GetString(CaseReport.Write(c, origin, withNotes: true));
        Assert.Contains("jane.analyst@corp.example", internalHtml, StringComparison.Ordinal);
        Assert.Contains("bob.analyst@corp.example", internalHtml, StringComparison.Ordinal);
        Assert.Contains("carol.analyst@corp.example", internalHtml, StringComparison.Ordinal);

        // Console UI renders an always-visible pre-export disclosure note right under Export Without Notes.
        var appJs = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "NineLives.Api", "wwwroot", "app.js"));
        Assert.Contains("external-export-note", appJs, StringComparison.Ordinal);
        Assert.Contains("Unknown is not an all-clear", appJs, StringComparison.Ordinal);
    }

    // =========================================================================
    // (0c) RE-CHECK LINKS RETRIES INCOMPLETE URLS & REPLACES TIMED-OUT UNKNOWN
    // =========================================================================

    [Fact]
    public async Task RecheckCaseLinks_RetriesPreviouslyTimedOutUrlEvenWithUnvisitedLinks_AndReplacesUnknownWithBenign()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"ninelives-r17-recheck-{Guid.NewGuid():N}.db");
        try
        {
            var store = new SqliteAuditAndCaseStore(
                Options.Create(new StorageOptions { SqliteConnectionString = $"Data Source={dbPath};Cache=Shared", AuditLogExportPath = string.Empty }),
                new AuditHashChain(),
                NullLogger<SqliteAuditAndCaseStore>.Instance);
            await store.InitializeAsync();

            var ssrf = new SsrfGuard(dnsResolver: (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
            var calledUrls = new List<string>();
            var inspector = new PhishingInspector(ssrf, (_, _) => new DelegateHandler(req =>
            {
                calledUrls.Add(req.RequestUri!.AbsoluteUri);
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("<!doctype html><html><head><title>Recovered</title></head><body><p>Ordinary page.</p></body></html>", Encoding.UTF8, "text/html")
                };
            }));

            var iocExtractor = new IocExtractor();
            var workflow = new DetonationWorkflowService(
                iocExtractor,
                inspector,
                new StaticArtifactAnalyzer(iocExtractor),
                new DisabledCyberbroClient(),
                new DisabledNekoOrchestrator(),
                new DisabledSentinelClient(),
                new DisabledDefenderClient(),
                new IndicatorPolicy(ssrf, Options.Create(new DefenderOptions()), Options.Create(new SentinelOptions())),
                store,
                Options.Create(new NineLivesSecurityOptions()),
                Options.Create(new SentinelOptions()),
                NullLogger<DetonationWorkflowService>.Instance);

            var now = DateTimeOffset.UtcNow;
            var timedOutUrl = "https://first.example.com/start";
            var unvisitedUrl = "https://second.example.com/page";
            var timedOutInspection = new PhishingInspectionResult(
                timedOutUrl,
                FinalUrl: "https://other-hop.example.com/next",
                RedirectChain: [timedOutUrl, "https://other-hop.example.com/next"],
                ResolvedIpAddresses: ["93.184.216.34"],
                TlsSubject: null, TlsIssuer: null, TlsValidFromUtc: null, TlsValidToUtc: null,
                IsPunycode: false, HttpStatusCode: 302,
                Findings: ["Cross-domain redirect detected between initial and final URL.", $"The redirect chain timed out at hop 1, so the destination page {AnalysisGap.Marker}. Try Re-check Links or open the link in a detonation chamber."],
                RiskScore: 15,
                Verdict: ThreatVerdict.Unknown,
                InspectedAtUtc: now);

            var existing = new InvestigationCase(
                "CASE-20261231-R17REC01", "Timed out link case", "Manual", null, null, null, null, null, "Low", CaseStatus.Open,
                "analyst@corp.example", now, now, 15, ThreatVerdict.Unknown, $"{timedOutUrl}\n{unvisitedUrl}",
                [
                    new ExtractedIoc(IocType.Url, timedOutUrl, CaseExplainer.Defang(timedOutUrl)),
                    new ExtractedIoc(IocType.Url, unvisitedUrl, CaseExplainer.Defang(unvisitedUrl))
                ],
                [timedOutInspection], [], null, [], TriagedAtUtc: now);
            await store.SaveCaseAsync(existing);

            var principal = new AuthenticatedPrincipal("analyst@corp.example", "analyst@corp.example", "Analyst", [NineLivesRoles.SocAnalyst], "SAML2", "sid-r17", now, now.AddHours(1));
            var updated = await workflow.RecheckCaseLinksAsync(existing.CaseId, principal, "127.0.0.1");

            Assert.NotNull(updated);
            // Both the previously timed-out URL and the unvisited URL must be inspected.
            Assert.Contains(timedOutUrl, calledUrls);
            Assert.Contains(unvisitedUrl, calledUrls);
            // KeepStronger must replace the timed-out Unknown (score 15) with the completed 200 OK Benign result (score 0).
            var refreshed = updated!.PhishingInspections.Single(p => p.OriginalUrl == timedOutUrl);
            Assert.Equal(ThreatVerdict.Benign, refreshed.Verdict);
            Assert.Equal(200, refreshed.HttpStatusCode);
            Assert.DoesNotContain(refreshed.Findings, AnalysisGap.IsIn);
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    [Fact]
    public async Task RecheckCaseLinks_PrioritizesUnvisitedUrlAheadOfTenIncompleteUrls()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"ninelives-r17-starve-{Guid.NewGuid():N}.db");
        try
        {
            var store = new SqliteAuditAndCaseStore(
                Options.Create(new StorageOptions { SqliteConnectionString = $"Data Source={dbPath};Cache=Shared", AuditLogExportPath = string.Empty }),
                new AuditHashChain(),
                NullLogger<SqliteAuditAndCaseStore>.Instance);
            await store.InitializeAsync();

            var ssrf = new SsrfGuard(dnsResolver: (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
            var calledUrls = new List<string>();
            var inspector = new PhishingInspector(ssrf, (_, _) => new DelegateHandler(req =>
            {
                calledUrls.Add(req.RequestUri!.AbsoluteUri);
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("<!doctype html><html><body>OK</body></html>", Encoding.UTF8, "text/html")
                };
            }));

            var iocExtractor = new IocExtractor();
            var workflow = new DetonationWorkflowService(
                iocExtractor,
                inspector,
                new StaticArtifactAnalyzer(iocExtractor),
                new DisabledCyberbroClient(),
                new DisabledNekoOrchestrator(),
                new DisabledSentinelClient(),
                new DisabledDefenderClient(),
                new IndicatorPolicy(ssrf, Options.Create(new DefenderOptions()), Options.Create(new SentinelOptions())),
                store,
                Options.Create(new NineLivesSecurityOptions()),
                Options.Create(new SentinelOptions()),
                NullLogger<DetonationWorkflowService>.Instance);

            var now = DateTimeOffset.UtcNow;
            var incompleteUrls = Enumerable.Range(1, 10).Select(i => $"https://slow{i}.example.com/p").ToList();
            var eleventhUnvisited = "https://eleventh.example.com/new";
            var allIocs = incompleteUrls.Append(eleventhUnvisited)
                .Select(u => new ExtractedIoc(IocType.Url, u, CaseExplainer.Defang(u)))
                .ToList();
            var incompleteResults = incompleteUrls.Select(u => new PhishingInspectionResult(
                u, null, [u], ["93.184.216.34"], null, null, null, null, false, 0,
                [$"Request timed out, so {AnalysisGap.Marker}."], 0, ThreatVerdict.Unknown, now)).ToList();

            var existing = new InvestigationCase(
                "CASE-20261231-R17STR01", "Eleven links", "Manual", null, null, null, null, null, "Low", CaseStatus.Open,
                "analyst@corp.example", now, now, 0, ThreatVerdict.Unknown, string.Join('\n', incompleteUrls.Append(eleventhUnvisited)),
                allIocs, incompleteResults, [], null, [], TriagedAtUtc: now);
            await store.SaveCaseAsync(existing);

            var principal = new AuthenticatedPrincipal("analyst@corp.example", "analyst@corp.example", "Analyst", [NineLivesRoles.SocAnalyst], "SAML2", "sid-r17s", now, now.AddHours(1));
            var updated = await workflow.RecheckCaseLinksAsync(existing.CaseId, principal, "127.0.0.1");

            Assert.NotNull(updated);
            Assert.Contains(eleventhUnvisited, calledUrls);
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // (2A) PER-REPORTER FLOOD FAIRNESS CAP + SECURITY:MUTEDREPORTERS
    // =========================================================================

    [Fact]
    public async Task CompromisedMailboxFlood_CapsUrgentFloorPerReporterToThree_AndMutedReportersRefusesFloodWith400()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"ninelives-r17-flood-{Guid.NewGuid():N}.db");
        try
        {
            await using var factory = CreateApiFactory(dbPath, mutedReporter: "muted-flood@corp.example");
            using var admin = factory.CreateClient();
            admin.DefaultRequestHeaders.Add("X-API-Key", AdminKey);

            // 1. Muted reporter is refused immediately (400 ReporterMuted) for both attached-.eml reports and plain forwards,
            //    and writes a sample.reporter_muted audit entry while other staff succeed (200).
            using (var mutedContent = new ByteArrayContent(BuildReportedEml("m1", "I clicked the link!", "muted-flood@corp.example")))
            {
                mutedContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
                var mutedResp = await admin.PostAsync("/api/v1/artifacts/analyze?fileName=m1.eml&runPhishingInspection=false&runCyberbroHashLookup=false", mutedContent);
                Assert.Equal(HttpStatusCode.BadRequest, mutedResp.StatusCode);
                var body = await mutedResp.Content.ReadAsStringAsync();
                Assert.Contains("ReporterMuted", body, StringComparison.Ordinal);
            }

            using (var plainMuted = new ByteArrayContent(Encoding.UTF8.GetBytes("From: Muted <muted-flood@corp.example>\r\nTo: phish@corp.example\r\nSubject: Plain flood\r\n\r\nPlain flood body\r\n")))
            {
                plainMuted.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
                var plainResp = await admin.PostAsync("/api/v1/artifacts/analyze?fileName=m2.eml&runPhishingInspection=false&runCyberbroHashLookup=false", plainMuted);
                Assert.Equal(HttpStatusCode.BadRequest, plainResp.StatusCode);
                Assert.Contains("ReporterMuted", await plainResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);
            }

            var auditJson = await admin.GetStringAsync("/api/v1/audit?limit=20");
            Assert.Contains("sample.reporter_muted", auditJson, StringComparison.Ordinal);

            // 2. Unmuted compromised mailbox sends 15 fake "I clicked" reports; then 1 honest victim sends 1 real clicker report.
            for (var i = 0; i < 15; i++)
            {
                using var content = new ByteArrayContent(BuildReportedEml($"fl{i}", $"I clicked the link on flood {i}!", "hijacked@corp.example"));
                content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
                var resp = await admin.PostAsync($"/api/v1/artifacts/analyze?fileName=fl{i}.eml&runPhishingInspection=false&runCyberbroHashLookup=false", content);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            }

            string honestCaseId;
            using (var honestContent = new ByteArrayContent(BuildReportedEml("honest", "I clicked the link and typed my password!", "real-victim@corp.example")))
            {
                honestContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
                var resp = await admin.PostAsync("/api/v1/artifacts/analyze?fileName=honest.eml&runPhishingInspection=false&runCyberbroHashLookup=false", honestContent);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
                honestCaseId = (await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!.CaseId!;
            }

            // With the 3-per-reporter clicker fairness cap, the honest victim must sit in the top 5 (not buried behind all 15 flood reports).
            var queue = await admin.GetFromJsonAsync("/api/v1/cases/queue?status=active&sort=urgent&groupCampaigns=true&limit=25", NineLivesJsonContext.Default.CaseQueueResponse);
            Assert.NotNull(queue);
            var pos = queue!.Cases.Select(c => c.CaseId).ToList().IndexOf(honestCaseId);
            Assert.True(pos is >= 0 and <= 3, $"Honest victim should rank in top 4 ahead of capped flood reports, got pos={pos}.");
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    // =========================================================================
    // (2B) DISHONEST / BROKEN CYBERBRO STAND-IN HARDENING
    // =========================================================================

    [Fact]
    public async Task CyberbroClient_RejectsUnrequestedObservables_KeepsStrongestDuplicate_AndCapsOversizedPayload()
    {
        var iocExtractor = new IocExtractor();

        CyberbroClient MakeClient(Func<HttpRequestMessage, HttpResponseMessage> responder)
        {
            var httpClient = new HttpClient(new DelegateHandler(responder)) { BaseAddress = new Uri("http://cyberbro.local/") };
            return new CyberbroClient(
                new FixedHttpClientFactory(httpClient),
                iocExtractor,
                Options.Create(new CyberbroOptions { Enabled = true, BaseUrl = "http://cyberbro.local", PollIntervalMs = 100, TimeoutSeconds = 5, DefaultEngines = ["virustotal"] }),
                NullLogger<CyberbroClient>.Instance);
        }

        // 1. Unrequested observable must be rejected (never injected into our case).
        var wrongClient = MakeClient(req =>
        {
            if (req.Method == HttpMethod.Post)
            {
                return JsonResp("""{"analysis_id":"cb-wrong"}""");
            }

            if (req.RequestUri!.AbsolutePath.Contains("is_analysis_complete", StringComparison.Ordinal))
            {
                return JsonResp("""{"complete":true}""");
            }

            return JsonResp("""[{"observable":"other-customer.invalid","virustotal":{"total_malicious":25,"detection_ratio":"25/70"}}]""");
        });
        var wrongReport = await wrongClient.AnalyzeAsync("https://asked-target.invalid/login");
        Assert.False(wrongReport.Completed);
        Assert.Empty(wrongReport.EngineResults);
        Assert.DoesNotContain("other-customer.invalid", wrongReport.SubmittedIndicators);

        // 2. Duplicate conflicting answers (Benign first, Malicious second) must keep Malicious.
        var dupClient = MakeClient(req =>
        {
            if (req.Method == HttpMethod.Post)
            {
                return JsonResp("""{"analysis_id":"cb-dup"}""");
            }

            if (req.RequestUri!.AbsolutePath.Contains("is_analysis_complete", StringComparison.Ordinal))
            {
                return JsonResp("""{"complete":true}""");
            }

            return JsonResp("""[{"observable":"dup.example.com","virustotal":{"total_malicious":0,"detection_ratio":"0/70"}},{"observable":"dup.example.com","virustotal":{"total_malicious":14,"detection_ratio":"14/70"}}]""");
        });
        var dupReport = await dupClient.AnalyzeAsync("dup.example.com");
        Assert.True(dupReport.Completed);
        var vt = Assert.Single(dupReport.EngineResults);
        Assert.Equal(ThreatVerdict.Malicious, vt.Verdict);

        // 3. Oversized (> 4 MiB) payload must fail cleanly without unbounded buffering.
        var hugeClient = MakeClient(req =>
        {
            if (req.Method == HttpMethod.Post)
            {
                return JsonResp("""{"analysis_id":"cb-huge"}""");
            }

            if (req.RequestUri!.AbsolutePath.Contains("is_analysis_complete", StringComparison.Ordinal))
            {
                return JsonResp("""{"complete":true}""");
            }

            var oversized = new string('A', CyberbroClient.MaxResultsResponseBytes + 1024);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(oversized, Encoding.UTF8, "application/json")
            };
        });
        var hugeReport = await hugeClient.AnalyzeAsync("huge.example.com");
        Assert.False(hugeReport.Completed);
        Assert.Contains("4 MiB", hugeReport.ErrorMessage ?? string.Empty, StringComparison.Ordinal);

        static HttpResponseMessage JsonResp(string json) => new(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
    }

    // =========================================================================
    // (2C) PERSONAL-TOKEN ACTION LINKS NOT AUTO-FETCHED & TOKENS STRIPPED
    // =========================================================================

    [Theory]
    [InlineData("https://mail.vendor.example/unsubscribe?u=alice&sig=SECRET_1")]
    [InlineData("https://workflow.vendor.example/approve?request=42&token=SECRET_2")]
    [InlineData("https://id.vendor.example/reset-password?code=SECRET_3")]
    [InlineData("https://id.vendor.example/reset-password/9f8a7b6c5d4e3f2a")]
    [InlineData("https://id.vendor.example/reset-password/abcdefghijklmnop")]
    [InlineData("https://id.vendor.example/magic-link/header.payload.signature")]
    [InlineData("https://cal.vendor.example/rsvp?invite=77&response=accept&key=SECRET_4")]
    [InlineData("https://app.vendor.example/link?action=approve&id=99")]
    public async Task PhishingInspector_DoesNotAutoFetchPersonalActionLinks_AndMarksUnknownNotChecked(string actionUrl)
    {
        var ssrf = new SsrfGuard(dnsResolver: (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
        var fetched = false;
        var inspector = new PhishingInspector(ssrf, (_, _) => new DelegateHandler(_ =>
        {
            fetched = true;
            return new HttpResponseMessage(HttpStatusCode.OK);
        }));

        var result = await inspector.InspectAsync(actionUrl);

        Assert.False(fetched, $"PhishingInspector must NOT send an HTTP GET to personal action URL: {actionUrl}");
        Assert.NotEqual(ThreatVerdict.Benign, result.Verdict);
        Assert.Contains(result.Findings, AnalysisGap.IsIn);
    }

    [Fact]
    public async Task PhishingInspector_StopsRedirectChainBeforePersonalActionTarget_AndAllowsNonActionPrefixPaths()
    {
        var ssrf = new SsrfGuard(dnsResolver: (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
        var fetched = new List<string>();
        var inspector = new PhishingInspector(ssrf, (_, _) => new DelegateHandler(req =>
        {
            fetched.Add(req.RequestUri!.AbsoluteUri);
            if (req.RequestUri.AbsolutePath == "/c/track")
            {
                var redirect = new HttpResponseMessage(HttpStatusCode.Found);
                redirect.Headers.Location = new Uri("https://workflow.vendor.example/approve?request=42&token=SECRET_HOP");
                return redirect;
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("<!doctype html><html><body><p>Normal vendor page</p></body></html>", Encoding.UTF8, "text/html")
            };
        }));

        var hopResult = await inspector.InspectAsync("https://links.vendor.example/c/track");
        Assert.Single(fetched);
        Assert.DoesNotContain(fetched, u => u.Contains("SECRET_HOP", StringComparison.Ordinal));
        Assert.NotEqual(ThreatVerdict.Benign, hopResult.Verdict);
        Assert.Contains(hopResult.Findings, AnalysisGap.IsIn);

        // Non-action paths that merely start with "approved-" or "unsubscribe-" must still be fetched normally.
        fetched.Clear();
        var normalResult = await inspector.InspectAsync("https://docs.vendor.example/approved-vendors?page=2");
        Assert.Single(fetched);
        Assert.Equal(ThreatVerdict.Benign, normalResult.Verdict);
    }

    [Fact]
    public async Task PhishingInspector_AttackerUsingUnsubscribePathOnLookalikeDomain_StillScoresSuspiciousOrHigher()
    {
        var ssrf = new SsrfGuard(dnsResolver: (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
        var inspector = new PhishingInspector(ssrf, (_, _) => new DelegateHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)));

        var result = await inspector.InspectAsync("https://micros0ft-verify.sbs/unsubscribe?token=abc");
        Assert.True(result.Verdict is ThreatVerdict.Suspicious or ThreatVerdict.Malicious);
        Assert.Contains(result.Findings, AnalysisGap.IsIn);
    }

    [Theory]
    [InlineData("https://workflow.hr.example/approve?request=42&token=SECRET_999", "https://workflow.hr.example/approve?request=42")]
    [InlineData("https://workflow.hr.example/approve?request=42;token=SECRET_999", "https://workflow.hr.example/approve?request=42")]
    [InlineData("https://workflow.hr.example/approve??token=SECRET_999&", "https://workflow.hr.example/approve")]
    [InlineData("https://id.hr.example/reset-password?code=SECRET_888", "https://id.hr.example/reset-password")]
    [InlineData("https://id.hr.example/reset-password?reset-token=SECRET_888&api-key=SECRET_111", "https://id.hr.example/reset-password")]
    [InlineData("https://cal.hr.example/rsvp?invite=77&response=accept&key=SECRET_777", "https://cal.hr.example/rsvp?invite=77&response=accept")]
    [InlineData("https://mail.hr.example/unsubscribe?u=alice&sig=SECRET_666", "https://mail.hr.example/unsubscribe?u=alice")]
    public void SentLink_StripsSensitivePersonalTokenQueryParameters(string input, string expected)
    {
        Assert.Equal(expected, SentLink.Of(input));
        var sanitized = Redactor.Sanitize(input);
        Assert.DoesNotContain("SECRET_", sanitized, StringComparison.Ordinal);
        // Redactor must not corrupt ordinary diagnostic messages such as "Status code: 500".
        Assert.Equal("Status code: 500", Redactor.Sanitize("Status code: 500"));
    }

    [Fact]
    public async Task FindCasesWithBlockAsync_StillFindsSharedBlockWhenRawUrlsDifferOnlyByStrippedTokenParam()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"ninelives-r17-block-{Guid.NewGuid():N}.db");
        try
        {
            var store = new SqliteAuditAndCaseStore(
                Options.Create(new StorageOptions { SqliteConnectionString = $"Data Source={dbPath};Cache=Shared", AuditLogExportPath = string.Empty }),
                new AuditHashChain(),
                NullLogger<SqliteAuditAndCaseStore>.Instance);
            await store.InitializeAsync();

            var now = DateTimeOffset.UtcNow;
            var urlA = "https://evil.example/approve?request=42&token=TOKEN_A";
            var urlB = "https://evil.example/approve?request=42&token=TOKEN_B";
            var caseA = new InvestigationCase(
                "CASE-20261231-R17BLK01", "Block A", "Manual", null, null, null, null, null, "High", CaseStatus.Open,
                "analyst@corp.example", now, now, 70, ThreatVerdict.Malicious, urlA,
                [new ExtractedIoc(IocType.Url, urlA, CaseExplainer.Defang(urlA))],
                [], [], null, [],
                DefenderBlocks: [new DefenderIndicatorBlock(urlA, IocType.Url, true, "def-1", "Block", now.AddDays(30), "admin@corp.example", now, null)],
                TriagedAtUtc: now);
            await store.SaveCaseAsync(caseA);

            var matches = await store.FindCasesWithBlockAsync(urlB, now);
            Assert.Contains("CASE-20261231-R17BLK01", matches);
        }
        finally
        {
            CleanupDb(dbPath);
        }
    }

    private static byte[] BuildReportedEml(string tag, string note, string reporter) =>
        Encoding.UTF8.GetBytes(
            "Received: from mail.corp.example by mx.corp.example for <phish@corp.example>; Thu, 31 Dec 2026 04:00:00 +0000\r\n" +
            "Authentication-Results: mx.corp.example; spf=pass smtp.mailfrom=corp.example; dkim=pass header.d=corp.example; dmarc=pass\r\n" +
            $"From: Staff <{reporter}>\r\nTo: phish@corp.example\r\nSubject: FW: Item {tag}\r\n" +
            $"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B{tag}\"\r\n\r\n" +
            $"--B{tag}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{note}\r\n" +
            $"--B{tag}\r\nContent-Type: message/rfc822; name=\"inner.eml\"\r\nContent-Disposition: attachment; filename=\"inner.eml\"\r\n\r\n" +
            $"From: Vendor <v@outside.invalid>\r\nTo: {reporter}\r\nSubject: Item {tag}\r\nMIME-Version: 1.0\r\n" +
            $"Content-Type: text/plain; charset=utf-8\r\n\r\nUnique body {tag}\r\n--B{tag}--\r\n");

    private static WebApplicationFactory<Program> CreateApiFactory(string dbPath, string? mutedReporter = null) =>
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
            builder.UseSetting("Security:ApiKeys:0:Name", "admin-r17");
            builder.UseSetting("Security:ApiKeys:0:Secret", AdminKey);
            builder.UseSetting("Security:ApiKeys:0:Roles:0", NineLivesRoles.PlatformAdmin);
            builder.UseSetting("Defender:ProtectedDomains:0", "corp.example");
            builder.UseSetting("Kasm:DryRunMode", "true");
            builder.UseSetting("Cyberbro:Enabled", "false");
            if (!string.IsNullOrWhiteSpace(mutedReporter))
            {
                builder.UseSetting("Security:MutedReporters:0", mutedReporter);
            }
        });

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "NineLives.slnx")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }

    private static void CleanupDb(string dbPath)
    {
        SqliteConnection.ClearAllPools();
        foreach (var suffix in new[] { string.Empty, "-wal", "-shm" })
        {
            try
            {
                if (File.Exists(dbPath + suffix))
                {
                    File.Delete(dbPath + suffix);
                }
            }
            catch
            {
                // Best-effort cleanup in tests.
            }
        }
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private sealed class FixedHttpClientFactory(HttpClient client) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => client;
    }

    private sealed class DisabledCyberbroClient : NineLives.Core.Interfaces.ICyberbroClient
    {
        public Task<CyberbroAnalysisReport> AnalyzeAsync(string rawText, IReadOnlyList<string>? engines = null, CancellationToken ct = default) =>
            Task.FromResult(new CyberbroAnalysisReport(string.Empty, false, [], [], 0, 0, DateTimeOffset.UtcNow, "Disabled"));
    }

    private sealed class DisabledNekoOrchestrator : NineLives.Core.Interfaces.INekoChamberOrchestrator
    {
        public Task<DetonationChamber> LaunchChamberAsync(string caseId, string? targetUrl, string? sampleSha256, NekoBrowserProfile profile, int? ttlMinutes, AuditActor actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<DetonationChamber?> RecordOpeningAsync(string chamberId, AuditActor actor, CancellationToken ct = default) => Task.FromResult<DetonationChamber?>(null);
        public Task<DetonationChamber?> ExtendChamberAsync(string chamberId, int minutes, AuditActor actor, CancellationToken ct = default) => Task.FromResult<DetonationChamber?>(null);
        public Task<DetonationChamber?> BurnChamberAsync(string chamberId, string reason, AuditActor actor, CancellationToken ct = default) => Task.FromResult<DetonationChamber?>(null);
        public Task<DetonationChamber?> BurnActiveChamberAsync(string chamberId, string reason, AuditActor actor, CancellationToken ct = default) => Task.FromResult<DetonationChamber?>(null);
        public Task<DetonationChamber?> QuarantineChamberAsync(string chamberId, string reason, AuditActor actor, bool terminateUpstreamSession = false, CancellationToken ct = default) => Task.FromResult<DetonationChamber?>(null);
        public Task<DetonationChamber?> ReleaseChamberAsync(string chamberId, string reason, AuditActor actor, CancellationToken ct = default) => Task.FromResult<DetonationChamber?>(null);
        public Task<int> ReapExpiredChambersAsync(CancellationToken ct = default) => Task.FromResult(0);
        public Task<string?> GetRoomPasswordAsync(DetonationChamber chamber, CancellationToken ct = default) => Task.FromResult<string?>(null);
    }

    private sealed class DisabledSentinelClient : NineLives.Core.Interfaces.ISentinelSoarClient
    {
        public bool CanShipAudit => false;
        public Task<SentinelWriteBackResult> WriteCaseSummaryToSentinelAsync(InvestigationCase investigationCase, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<long?> ShipAuditEntriesToDcrAsync(IReadOnlyList<AuditEntry> entries, CancellationToken ct = default) => Task.FromResult<long?>(null);
    }

    private sealed class DisabledDefenderClient : NineLives.Core.Interfaces.IDefenderClient
    {
        public bool IsEnabled => false;
        public bool CanRemoveEmails => false;
        public Task<DefenderExposure> HuntAsync(InvestigationCase investigationCase, string actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<EmailCopies> FindEmailCopiesAsync(InvestigationCase investigationCase, string actor, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<EmailMoveResult> MoveEmailsAsync(InvestigationCase investigationCase, IReadOnlyList<EmailCopy> copies, bool back, string reason, string actor) => throw new NotSupportedException();
        public DefenderBlockOptionsResponse GetBlockOptions(InvestigationCase investigationCase) => new(0, 0, []);
        public Task<IReadOnlyList<DefenderIndicatorBlock>> BlockAsync(InvestigationCase investigationCase, IReadOnlyList<string> indicators, string reason, string actor, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DefenderIndicatorBlock>>([]);
        public Task<string?> UnblockAsync(string indicatorId) => Task.FromResult<string?>(null);
    }
}
