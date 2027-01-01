using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Api;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Kasm;
using NineLives.Orchestrator.Neko;
using NineLives.Orchestrator.Persistence;
using NineLives.Orchestrator.Sentinel;
using NineLives.Security.Auth;
using NineLives.Security.Configuration;
using NineLives.Security.Middleware;
using Xunit;

namespace NineLives.Tests;

public sealed class ProductionHardeningTests : IClassFixture<ProductionHardeningTests.ApiFactory>
{
    internal const string SoarApiKey = "nl_hardening_soar_api_key_0123456789";
    private const string Operator = "operator@corp.local";

    private readonly ApiFactory _factory;

    public ProductionHardeningTests(ApiFactory factory)
    {
        _factory = factory;
    }

    // =========================================================================
    // Live session URLs only leave through the audited token endpoint
    // =========================================================================

    [Fact]
    public async Task ChamberResponses_NeverExposeLiveSessionUrlOutsideTokenEndpoint()
    {
        using var client = await SignedInClientAsync([NineLivesRoles.PlatformAdmin]);

        using var createResp = await client.PostAsJsonAsync(
            "/api/v1/cases",
            new CreateCaseRequest(
                Title: "Session URL exposure",
                RawInput: null,
                TargetUrl: "https://1.1.1.1/login",
                Severity: null,
                RunCyberbro: false,
                RunPhishingInspection: false,
                LaunchDetonationChamber: true),
            NineLivesJsonContext.Default.CreateCaseRequest);
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
        var created = await createResp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase);
        var chamberId = Assert.Single(created!.Chambers).ChamberId;

        using var viewer = await SignedInClientAsync([NineLivesRoles.SocViewer]);
        foreach (var path in new[] { "/api/v1/chambers", $"/api/v1/chambers/{chamberId}", "/api/v1/cases", $"/api/v1/cases/{created.CaseId}" })
        {
            var body = await viewer.GetStringAsync(path);
            Assert.Contains(chamberId, body);
            Assert.DoesNotContain("/connect/kasm/", body);
        }

        using var tokenResp = await client.PostAsync($"/api/v1/chambers/{chamberId}/token", content: null);
        Assert.Contains("/connect/kasm/", await tokenResp.Content.ReadAsStringAsync());

        foreach (var action in new[] { "quarantine", "release", "burn" })
        {
            using var resp = await client.PostAsync($"/api/v1/chambers/{chamberId}/{action}", content: null);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.DoesNotContain("/connect/kasm/", await resp.Content.ReadAsStringAsync());
        }
    }

    [Fact]
    public void SentinelComment_LinksToPortalInsteadOfLiveSession()
    {
        var chamber = NewChamber("chm-sentinel01", "kasm-1") with
        {
            AccessUrl = "https://kasm.example/#/connect/kasm/kasm-1/user/secret-session-token"
        };

        var markdown = SentinelSoarClient.BuildIncidentCommentMarkdown(NewCase([chamber]), "https://soar.example");

        Assert.Contains("chm-sentinel01", markdown);
        Assert.DoesNotContain("secret-session-token", markdown);
    }

    // =========================================================================
    // A burn is only reported once the upstream session is gone
    // =========================================================================

    [Fact]
    public async Task KasmBurn_WhenDestroyFails_BlocksAccessKeepsQuotaAndRetriesUntilDestroyed()
    {
        await using var store = await CreateStoreAsync();
        var kasm = new FakeKasm { DestroyResponse = () => Json("""{"error_message":"Agent unavailable"}""") };
        using var orchestrator = CreateKasm(store, kasm);
        var chamber = await LaunchAsync(orchestrator);

        await Assert.ThrowsAsync<UpstreamServiceException>(() => orchestrator.BurnChamberAsync(chamber.ChamberId, "done", TestActor.Named(Operator)));

        Assert.Equal(ChamberStatus.Terminating, (await store.GetChamberAsync(chamber.ChamberId))!.Status);
        Assert.Single(await store.ListChambersAsync(activeOnly: true));

        // Retries run before the TTL expires, and do not fill the ledger with one failure every 30 seconds.
        Assert.Equal(0, await orchestrator.ReapExpiredChambersAsync());
        Assert.Equal(0, await orchestrator.ReapExpiredChambersAsync());
        Assert.Equal(["Failed"], await BurnOutcomesAsync(store));

        kasm.DestroyResponse = () => Json("{}");
        Assert.Equal(1, await orchestrator.ReapExpiredChambersAsync());

        var burned = await store.GetChamberAsync(chamber.ChamberId);
        Assert.Equal(ChamberStatus.Burned, burned!.Status);
        Assert.Equal("done", burned.BurnReason);
        Assert.Equal(["Failed", "Success"], await BurnOutcomesAsync(store));
    }

    [Theory]
    [InlineData(HttpStatusCode.OK, """{"error_message":"Invalid kasm_id (7540775ad7d54634b8e7f5ec38b6373a)"}""")]
    [InlineData(HttpStatusCode.NotFound, "")]
    public async Task KasmBurn_WhenSessionIsAlreadyGone_Succeeds(HttpStatusCode status, string body)
    {
        await using var store = await CreateStoreAsync();
        var kasm = new FakeKasm { DestroyResponse = () => Json(body, status) };
        using var orchestrator = CreateKasm(store, kasm);
        var chamber = await LaunchAsync(orchestrator);

        var burned = await orchestrator.BurnChamberAsync(chamber.ChamberId, "done", TestActor.Named(Operator));

        Assert.Equal(ChamberStatus.Burned, burned!.Status);
    }

    [Theory]
    [InlineData(HttpStatusCode.InternalServerError, ChamberStatus.Terminating)]
    [InlineData(HttpStatusCode.NoContent, ChamberStatus.Burned)]
    [InlineData(HttpStatusCode.NotFound, ChamberStatus.Burned)]
    public async Task NekoBurn_ReflectsWhetherDockerRemovedTheContainer(HttpStatusCode removeStatus, ChamberStatus expected)
    {
        await using var store = await CreateStoreAsync();
        using var orchestrator = new NekoChamberOrchestrator(
            new FakeHttpClientFactory(_ => new HttpResponseMessage(removeStatus) { Content = new StringContent(string.Empty) }),
            Options.Create(new NekoOptions()),
            store,
            new SsrfGuard(),
            NullLogger<NekoChamberOrchestrator>.Instance);
        await store.SaveChamberAsync(NewChamber("chm-neko01", "container-1"));

        var error = await Record.ExceptionAsync(() => orchestrator.BurnChamberAsync("chm-neko01", "done", TestActor.Named(Operator)));

        Assert.Equal(expected == ChamberStatus.Terminating, error is UpstreamServiceException);
        Assert.Equal(expected, (await store.GetChamberAsync("chm-neko01"))!.Status);
    }

    // =========================================================================
    // Launch: no orphaned sessions, no stale links
    // =========================================================================

    [Fact]
    public async Task KasmLaunch_WhenCallerDisconnectsWhileSessionStarts_DestroysTheSession()
    {
        await using var store = await CreateStoreAsync();
        using var disconnect = new CancellationTokenSource();
        var kasm = new FakeKasm { OnStatus = disconnect.Cancel, Status = "starting" };
        using var orchestrator = CreateKasm(store, kasm);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => LaunchAsync(orchestrator, disconnect.Token));

        Assert.Equal(1, kasm.DestroyCalls);
        Assert.Equal(ChamberStatus.Failed, Assert.Single(await store.ListChambersAsync()).Status);
        Assert.Empty(await store.ListChambersAsync(activeOnly: true));
        Assert.Equal(("chamber.launch", "Failed"), (await store.GetAuditEntriesAsync(1)).Select(e => (e.Action, e.Outcome)).Single());
    }

    [Fact]
    public async Task KasmLaunch_FailsAndKasmDoesNotEndTheSession_KeepsRetrying()
    {
        await using var store = await CreateStoreAsync();
        var kasm = new FakeKasm { Status = "failed", DestroyResponse = () => Json("{}", HttpStatusCode.BadGateway) };
        using var orchestrator = CreateKasm(store, kasm);

        await Assert.ThrowsAsync<InvalidOperationException>(() => LaunchAsync(orchestrator));
        Assert.Equal(ChamberStatus.Terminating, Assert.Single(await store.ListChambersAsync()).Status);

        kasm.DestroyResponse = () => Json("{}");
        Assert.Equal(1, await orchestrator.ReapExpiredChambersAsync());
        Assert.Empty(await store.ListChambersAsync(activeOnly: true));
    }

    [Fact]
    public async Task KasmLaunch_InterruptedByARestart_IsEndedByTheReaper()
    {
        await using var store = await CreateStoreAsync();
        var kasm = new FakeKasm();
        using var orchestrator = CreateKasm(store, kasm);
        var now = DateTimeOffset.UtcNow;
        await store.SaveChamberAsync(NewChamber("chm-left", "kasm-left") with { Status = ChamberStatus.Provisioning, CreatedAtUtc = now.AddMinutes(-6), ExpiresAtUtc = now.AddHours(1) });
        await store.SaveChamberAsync(NewChamber("chm-starting", "kasm-starting") with { Status = ChamberStatus.Provisioning, CreatedAtUtc = now, ExpiresAtUtc = now.AddHours(1) });

        Assert.Equal(1, await orchestrator.ReapExpiredChambersAsync());

        Assert.Equal(1, kasm.DestroyCalls);
        Assert.Equal(["chm-starting"], (await store.ListChambersAsync(limit: 1)).Select(c => c.ChamberId));
        Assert.Equal(ChamberStatus.Burned, (await store.GetChamberAsync("chm-left"))!.Status);
        Assert.Equal(ChamberStatus.Provisioning, (await store.GetChamberAsync("chm-starting"))!.Status);
    }

    [Theory]
    [InlineData("running", ChamberStatus.Running)]
    [InlineData("failed", ChamberStatus.Failed)]
    public async Task KasmLaunch_HeldAndReleasedWhileStarting_FinishesNormally(string outcome, ChamberStatus expected)
    {
        await using var store = await CreateStoreAsync();
        var kasm = new FakeKasm { Status = "starting" };
        using var orchestrator = CreateKasm(store, kasm);
        var launch = LaunchAsync(orchestrator);
        string id;
        do
        {
            await Task.Delay(5);
            id = (await store.ListChambersAsync()).SingleOrDefault()?.ChamberId ?? string.Empty;
        }
        while (id.Length == 0);
        await orchestrator.QuarantineChamberAsync(id, "hold", TestActor.Named(Operator));
        await orchestrator.ReleaseChamberAsync(id, "clear", TestActor.Named(Operator));

        kasm.Status = outcome;
        var error = await Record.ExceptionAsync(() => launch).WaitAsync(TimeSpan.FromSeconds(20));

        var chamber = (await store.GetChamberAsync(id))!;
        Assert.Equal(expected, chamber.Status);
        Assert.Equal(expected == ChamberStatus.Failed, error is not null);
        if (error is null)
        {
            Assert.EndsWith($"/token-{kasm.StatusCalls}", chamber.AccessUrl);
        }
    }

    [Fact]
    public async Task KasmLaunch_WithoutAnAnswer_TellsWhichSessionToLookFor()
    {
        await using var store = await CreateStoreAsync();
        using var orchestrator = CreateKasm(store, new FakeHttpClientFactory(request =>
            request.RequestUri!.Segments[^1] == "request_kasm" ? throw new TaskCanceledException("timeout") : new HttpResponseMessage(HttpStatusCode.NotFound)));

        await Assert.ThrowsAsync<UpstreamServiceException>(() => LaunchAsync(orchestrator));

        var entry = Assert.Single(await store.GetAuditEntriesAsync(1));
        Assert.Equal(("chamber.launch", "Failed"), (entry.Action, entry.Outcome));
        Assert.Contains($"NINELIVES_CHAMBER_ID={entry.ResourceId}", entry.DetailsJson);
    }

    [Fact]
    public async Task KasmLaunch_WhileAnotherSessionStarts_DoesNotWait_AndABurnedOneStaysBurned()
    {
        await using var store = await CreateStoreAsync();
        var kasm = new FakeKasm { Status = "starting" };
        using var orchestrator = CreateKasm(store, kasm);

        var first = LaunchAsync(orchestrator);
        var second = LaunchAsync(orchestrator);
        IReadOnlyList<DetonationChamber> starting;
        do
        {
            await Task.Delay(5);
            starting = await store.ListChambersAsync(activeOnly: true);
        }
        while (starting.Count < 2);
        Assert.All(starting, c => Assert.Equal(ChamberStatus.Provisioning, c.Status));

        await orchestrator.BurnChamberAsync(starting[0].ChamberId, "changed my mind", TestActor.Named(Operator));
        await orchestrator.QuarantineChamberAsync(starting[1].ChamberId, "hold", TestActor.Named(Operator));
        kasm.Status = "running";

        var outcomes = await Task.WhenAll(Record.ExceptionAsync(() => first), Record.ExceptionAsync(() => second)).WaitAsync(TimeSpan.FromSeconds(20));
        Assert.Equal("The chamber was burned while it was starting.", Assert.Single(outcomes, e => e is not null)!.Message);
        Assert.Equal(ChamberStatus.Burned, (await store.GetChamberAsync(starting[0].ChamberId))!.Status);
        Assert.Equal(ChamberStatus.Quarantined, (await store.GetChamberAsync(starting[1].ChamberId))!.Status);
    }

    [Fact]
    public async Task KasmLaunch_UsesLatestLinkAndQuarantineRotatesIt()
    {
        await using var store = await CreateStoreAsync();
        var kasm = new FakeKasm();
        using var orchestrator = CreateKasm(store, kasm);

        // Each status call invalidates earlier links, so the link must come from the last one.
        var chamber = await LaunchAsync(orchestrator);
        Assert.EndsWith("/token-1", chamber.AccessUrl);

        var quarantined = await orchestrator.QuarantineChamberAsync(chamber.ChamberId, "hold", TestActor.Named("admin@corp.local"));
        Assert.EndsWith("/token-2", quarantined!.AccessUrl);

        var released = await orchestrator.ReleaseChamberAsync(chamber.ChamberId, "clear", TestActor.Named("admin@corp.local"));
        Assert.EndsWith("/token-2", released!.AccessUrl);
    }

    [Fact]
    public async Task KasmUnreachable_IsReportedAsUpstreamFailure()
    {
        await using var store = await CreateStoreAsync();
        using var orchestrator = CreateKasm(store, new FakeHttpClientFactory(_ => throw new HttpRequestException("refused")));

        var ex = await Assert.ThrowsAsync<UpstreamServiceException>(() => LaunchAsync(orchestrator));

        Assert.Contains("could not be reached", ex.Message);
    }

    // =========================================================================
    // Quarantine state machine
    // =========================================================================

    [Fact]
    public async Task Quarantine_CanEscalateToTerminationAndThenCannotBeReleased()
    {
        await using var store = await CreateStoreAsync();
        var kasm = new FakeKasm();
        using var orchestrator = CreateKasm(store, kasm);
        var chamber = await LaunchAsync(orchestrator);

        await orchestrator.QuarantineChamberAsync(chamber.ChamberId, "forensic hold", TestActor.Named("admin@corp.local"));
        Assert.Equal(0, kasm.DestroyCalls);

        var escalated = await orchestrator.QuarantineChamberAsync(
            chamber.ChamberId, "confirmed C2", TestActor.Named("admin2@corp.local"), terminateUpstreamSession: true);

        Assert.Equal(1, kasm.DestroyCalls);
        Assert.True(escalated!.UpstreamTerminated);
        Assert.Equal("forensic hold", escalated.QuarantineReason);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            orchestrator.ReleaseChamberAsync(chamber.ChamberId, "clear", TestActor.Named("admin@corp.local")));

        // The session is already gone, so burning does not call Kasm again.
        Assert.Equal(ChamberStatus.Burned, (await orchestrator.BurnChamberAsync(chamber.ChamberId, "done", TestActor.Named(Operator)))!.Status);
        Assert.Equal(1, kasm.DestroyCalls);
    }

    /// <summary>Evidence must not be destroyed because the 15 minutes of a chamber are over.</summary>
    [Fact]
    public async Task Quarantine_StopsTheClockOfTheChamber()
    {
        await using var store = await CreateStoreAsync();
        var kasm = new FakeKasm();
        using var orchestrator = CreateKasm(store, kasm);
        var admin = TestActor.Named("admin@corp.local");
        var chamber = await LaunchAsync(orchestrator);
        var left = chamber.ExpiresAtUtc - DateTimeOffset.UtcNow;

        var held = (await orchestrator.QuarantineChamberAsync(chamber.ChamberId, "evidence", admin))!;
        await store.SaveChamberAsync(held with { CreatedAtUtc = held.CreatedAtUtc.AddHours(-1) });
        await orchestrator.ReapExpiredChambersAsync();
        var kept = (await store.GetChamberAsync(chamber.ChamberId))!;
        var released = (await orchestrator.ReleaseChamberAsync(chamber.ChamberId, "clear", admin))!;

        Assert.Equal(ChamberStatus.Quarantined, kept.Status);
        Assert.InRange(kept.ExpiresAtUtc - DateTimeOffset.UtcNow, TimeSpan.FromHours(23.9), TimeSpan.FromHours(24));
        Assert.InRange(released.ExpiresAtUtc - DateTimeOffset.UtcNow, left - TimeSpan.FromMinutes(1), left);
        Assert.Null(released.HeldSecondsLeft);

        // Nobody is connected to it any more, and Kasm would end it after an hour
        Assert.Contains($"\"kasm_id\":\"{chamber.ContainerId}\"", Assert.Single(kasm.Kept));

        // One that is ended for good leaves nothing to keep, and one that was forgotten goes at last
        held = (await orchestrator.QuarantineChamberAsync(chamber.ChamberId, "again", admin))!;
        await store.SaveChamberAsync(held with { ExpiresAtUtc = DateTimeOffset.UtcNow.AddSeconds(-1) });
        await orchestrator.ReapExpiredChambersAsync();
        var burned = (await store.GetChamberAsync(chamber.ChamberId))!;
        Assert.Equal((ChamberStatus.Burned, "The time for a quarantined session is over: it was burned automatically"), (burned.Status, burned.BurnReason));
        var second = await LaunchAsync(orchestrator);
        var ended = (await orchestrator.QuarantineChamberAsync(second.ChamberId, "confirmed C2", admin, terminateUpstreamSession: true))!;
        Assert.True(ended.UpstreamTerminated && ended.ExpiresAtUtc < DateTimeOffset.UtcNow.AddHours(1));
    }

    [Fact]
    public async Task Quarantine_SaysWhenTheContainerKeepsRunning()
    {
        await using var store = await CreateStoreAsync();
        var docker = (Status: HttpStatusCode.InternalServerError, Body: "cgroup error");
        using var orchestrator = new NekoChamberOrchestrator(
            new FakeHttpClientFactory(request => request.RequestUri!.AbsolutePath switch
            {
                var path when path.EndsWith("/pause", StringComparison.Ordinal) || path.EndsWith("/unpause", StringComparison.Ordinal) =>
                    new HttpResponseMessage(docker.Status) { Content = new StringContent(docker.Body) },
                var path when path.EndsWith("/create", StringComparison.Ordinal) => Json("""{"Id":"container-1"}"""),
                _ => Json("{}")
            }),
            Options.Create(new NekoOptions { DockerApiBaseUrl = "http://docker.local" }),
            store,
            new SsrfGuard(),
            NullLogger<NekoChamberOrchestrator>.Instance);
        var admin = TestActor.Named("admin@corp.local");
        var chamber = await orchestrator.LaunchChamberAsync("CASE-1", null, null, NekoBrowserProfile.Firefox, 10, admin);

        var held = await orchestrator.QuarantineChamberAsync(chamber.ChamberId, "hold", admin);

        Assert.Equal(ChamberStatus.Quarantined, held!.Status);
        Assert.Contains("still running", held.QuarantineWarning);
        Assert.Equal("Degraded", (await store.GetAuditEntriesAsync(1))[0].Outcome);

        // A container that does not resume stays on hold, and one that was never paused can be released
        await Assert.ThrowsAsync<UpstreamServiceException>(() => orchestrator.ReleaseChamberAsync(chamber.ChamberId, "clear", admin));
        Assert.Equal(ChamberStatus.Quarantined, (await store.GetChamberAsync(chamber.ChamberId))!.Status);
        docker.Body = "Container container-1 is not paused";
        Assert.Null((await orchestrator.ReleaseChamberAsync(chamber.ChamberId, "clear", admin))!.QuarantineWarning);
    }

    [Fact]
    public async Task ConcurrentBurnAndQuarantine_NeverResurrectABurnedChamber()
    {
        await using var store = await CreateStoreAsync();
        var kasm = new FakeKasm();
        using var orchestrator = CreateKasm(store, kasm);

        for (var i = 0; i < 20; i++)
        {
            var chamber = await LaunchAsync(orchestrator);
            await Task.WhenAll(
                Task.Run(() => orchestrator.BurnChamberAsync(chamber.ChamberId, "done", TestActor.Named(Operator))),
                Task.Run(() => Record.ExceptionAsync(() =>
                    orchestrator.QuarantineChamberAsync(chamber.ChamberId, "hold", TestActor.Named("admin@corp.local")))));

            Assert.Equal(ChamberStatus.Burned, (await store.GetChamberAsync(chamber.ChamberId))!.Status);
        }
    }

    // =========================================================================
    // Audit ledger and storage
    // =========================================================================

    [Fact]
    public async Task AppendAudit_RecordsTheActionEvenWhenTheRequestWasAborted()
    {
        await using var store = await CreateStoreAsync();

        await store.AppendAuditAsync(
            Operator, "PlatformAdmin", "SAML2", "192.0.2.1", "chamber.burn", "DetonationChamber", "chm-1", "Success", "{}",
            new CancellationToken(canceled: true));

        Assert.Single(await store.GetAuditEntriesAsync());
    }

    [Fact]
    public async Task FailedChamberLaunch_IsInTheLedgerAndInTheStoredCase()
    {
        using var client = await SignedInClientAsync([NineLivesRoles.PlatformAdmin]);

        using var resp = await client.PostAsJsonAsync(
            "/api/v1/cases",
            new CreateCaseRequest(
                Title: "Launch rejected by SSRF guard",
                RawInput: null,
                TargetUrl: "http://169.254.169.254/latest/meta-data/",
                Severity: null,
                RunCyberbro: false,
                RunPhishingInspection: false,
                LaunchDetonationChamber: true),
            NineLivesJsonContext.Default.CreateCaseRequest);
        // An error would make a client send it again, and get a second case
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        var created = (await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!;
        Assert.Contains("This link is not opened.", created.DetonationError);

        var audit = await client.GetFromJsonAsync("/api/v1/audit?limit=200", NineLivesJsonContext.Default.AuditQueryResponse);
        Assert.Contains(audit!.Entries, e =>
            e.Action == "case.create" &&
            e.DetailsJson.Contains("Launch rejected by SSRF guard"));
        var caseId = created.CaseId;
        Assert.Contains(audit.Entries, e => e.Action == "chamber.launch.blocked_ssrf" && e.ResourceId == caseId);
        var stored = await client.GetFromJsonAsync($"/api/v1/cases/{caseId}", NineLivesJsonContext.Default.InvestigationCase);
        Assert.Contains(stored!.Activity!, a => a.Summary == "The isolated browser was not started" && a.Comment!.Contains("This link is not opened."));
    }

    [Fact]
    public async Task FileStore_WithLegacySharedCacheSetting_HandlesConcurrentReadersAndWriters()
    {
        var dir = Directory.CreateTempSubdirectory("ninelives-store-");
        try
        {
            await using var store = CreateStore($"Data Source={Path.Combine(dir.FullName, "nl.db")};Cache=Shared");
            await store.InitializeAsync();

            await Task.WhenAll(Enumerable.Range(0, 8).Select(worker => Task.Run(async () =>
            {
                for (var i = 0; i < 10; i++)
                {
                    await store.SaveChamberAsync(NewChamber($"chm-{worker}-{i}", $"c-{worker}-{i}"));
                    await store.AppendAuditAsync("a", "r", "m", "ip", "x", "t", "id", "Success", "{}");
                    await store.GetStatisticsAsync();
                }
            })));

            var verification = await store.VerifyAuditChainAsync();
            Assert.True(verification.IsValid, verification.FailureReason);
            Assert.Equal(80, verification.TotalEntries);
            Assert.Equal(80, (await store.GetStatisticsAsync()).ActiveChambers);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task AuditBacklog_IsIndependentOfCachedVerificationAndFlagsInvalidPositions()
    {
        await using var store = await CreateStoreAsync();
        var cached = await store.GetRecentAuditVerificationAsync(TimeSpan.FromMinutes(1));
        Assert.Equal(0, cached.TotalEntries);
        await store.AppendAuditAsync("a", "r", "m", "ip", "x", "t", "id", "Success", "{}");
        var pending = await store.GetAuditBacklogAsync();
        Assert.NotNull(pending);
        Assert.Equal((1L, null, 1L), (pending.Head, pending.Acknowledged, pending.Waiting));
        Assert.NotNull(pending.OldestUtc);
        await store.SetAuditShippingPositionAsync(1);
        var accepted = await store.GetAuditBacklogAsync();
        Assert.NotNull(accepted);
        Assert.Equal((1L, 1L, 0L), (accepted.Head, accepted.Acknowledged, accepted.Waiting));
        Assert.Null(accepted.OldestUtc);
        await store.SetAuditShippingPositionAsync(0);
        Assert.Equal(1, (await store.GetAuditBacklogAsync())!.Waiting);
        await store.SetAuditShippingPositionAsync(2);
        Assert.Null(await store.GetAuditBacklogAsync());
    }

    [Fact]
    public async Task RecentVerification_IsReusedWithinMaxAgeAndRefreshedAfterwards()
    {
        await using var store = await CreateStoreAsync();
        var first = await store.GetRecentAuditVerificationAsync(TimeSpan.FromMinutes(1));
        await store.AppendAuditAsync("a", "r", "m", "ip", "x", "t", "id", "Success", "{}");

        Assert.Same(first, await store.GetRecentAuditVerificationAsync(TimeSpan.FromMinutes(1)));
        Assert.Equal(1, (await store.GetRecentAuditVerificationAsync(TimeSpan.Zero)).TotalEntries);
    }

    // =========================================================================
    // Sessions, redirects and error responses
    // =========================================================================

    [Fact]
    public async Task Logout_RevokesTheSessionTokenItself()
    {
        using var client = await SignedInClientAsync([NineLivesRoles.SocViewer]);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/cases")).StatusCode);

        (await client.PostAsync("/api/v1/auth/logout", content: null)).EnsureSuccessStatusCode();

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/cases")).StatusCode);
    }

    [Fact]
    public async Task RevokedSessions_SurviveARestart()
    {
        var dir = Directory.CreateTempSubdirectory("ninelives-revoke-");
        try
        {
            var connectionString = $"Data Source={Path.Combine(dir.FullName, "nl.db")}";
            await using (var before = CreateStore(connectionString))
            {
                await before.RevokeSessionAsync("sess-live", DateTimeOffset.UtcNow.AddHours(1));
                await before.RevokeSessionAsync("sess-expired", DateTimeOffset.UtcNow.AddHours(-1));
            }

            await using var after = CreateStore(connectionString);
            await after.InitializeAsync();

            Assert.True(after.IsSessionRevoked("sess-live"));
            Assert.False(after.IsSessionRevoked("sess-expired"));
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            dir.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("/cases", "/cases")]
    [InlineData("//evil.example", "/")]
    [InlineData("/\t/evil.example", "/")]
    [InlineData("/\\evil.example", "/")]
    [InlineData("https://evil.example", "/")]
    public async Task SamlLogin_OnlyForwardsLocalRelayState(string relayState, string expected)
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        using var resp = await client.GetAsync($"/saml/login?relayState={Uri.EscapeDataString(relayState)}");

        Assert.Equal(HttpStatusCode.Redirect, resp.StatusCode);
        Assert.EndsWith($"&RelayState={Uri.EscapeDataString(expected)}", resp.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task MalformedJson_ReturnsStructuredErrorWithSecurityHeaders()
    {
        using var client = await SignedInClientAsync([NineLivesRoles.PlatformAdmin]);

        using var resp = await client.PostAsync("/api/v1/cases", new StringContent("{ not json", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        Assert.True(resp.Headers.Contains("Content-Security-Policy"));
        var error = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse);
        Assert.Equal("InvalidRequest", error!.Error);
        Assert.False(string.IsNullOrWhiteSpace(error.CorrelationId));
    }

    [Fact]
    public async Task AnalyzeSample_ForUnknownCase_Returns404()
    {
        using var client = await SignedInClientAsync([NineLivesRoles.PlatformAdmin]);

        using var resp = await client.PostAsJsonAsync(
            "/api/v1/artifacts/analyze",
            new AnalyzeSampleRequest("a.txt", "hello"u8.ToArray(), CaseId: "CASE-MISSING", RunCyberbroHashLookup: false),
            NineLivesJsonContext.Default.AnalyzeSampleRequest);

        Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
    }

    [Fact]
    public async Task UnexpectedException_IsNotLeakedToTheCaller()
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        var middleware = new ExceptionHandlingMiddleware(
            _ => throw new InvalidDataException("connection string secret"),
            NullLogger<ExceptionHandlingMiddleware>.Instance);

        await middleware.InvokeAsync(context);

        Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
        var body = Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray());
        Assert.Contains("InternalError", body);
        Assert.DoesNotContain("connection string secret", body);
    }

    // =========================================================================
    // Sentinel webhook timestamps
    // =========================================================================

    [Fact]
    public void WebhookSignature_AcceptsLogicAppsIsoTimestampOnce()
    {
        var validator = CreateHmacValidator();
        var body = "{}"u8.ToArray();
        var timestamp = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", CultureInfo.InvariantCulture);
        var signature = validator.ComputeSignature(body, timestamp);

        Assert.True(validator.ValidateSignature(body, signature, timestamp));
        Assert.False(validator.ValidateSignature(body, signature, timestamp));
    }

    [Theory]
    [InlineData("2020-01-01T00:00:00Z")]
    [InlineData("99999999999999999")]
    [InlineData("yesterday")]
    public void WebhookSignature_RejectsStaleOrInvalidTimestamps(string timestamp)
    {
        var validator = CreateHmacValidator();
        var body = "{}"u8.ToArray();

        Assert.False(validator.ValidateSignature(body, validator.ComputeSignature(body, timestamp), timestamp));
    }

    [Fact]
    public void WebhookSignature_WithoutTimestamp_IsRejectedUnlessExplicitlyAllowed()
    {
        var body = "{}"u8.ToArray();
        var strict = CreateHmacValidator();
        Assert.False(strict.ValidateSignature(body, strict.ComputeSignature(body)));

        var legacy = CreateHmacValidator(requireTimestamp: false);
        Assert.True(legacy.ValidateSignature(body, legacy.ComputeSignature(body)));
    }

    // =========================================================================
    // Network boundaries
    // =========================================================================

    [Theory]
    [InlineData("198.51.100.1, 203.0.113.7", null, "203.0.113.7")] // client-supplied left-hand entry is ignored
    [InlineData("203.0.113.7, 10.219.1.2", null, "203.0.113.7")] // trusted hops are skipped
    [InlineData("203.0.113.7", "198.51.100.1", "203.0.113.7")] // proxy-appended value wins over a forwarded client header
    [InlineData("not-an-ip", "203.0.113.7", "203.0.113.7")]
    [InlineData("not-an-ip", null, "10.219.1.4")]
    [InlineData("198.51.100.1, 203.0.113.7:51044, 10.219.1.2:443", null, "203.0.113.7")] // Azure Application Gateway adds ports
    [InlineData("2001:db8::7", null, "2001:db8::7")]
    [InlineData("[2001:db8::7]:51044", null, "2001:db8::7")]
    public void ClientIp_UsesTheHopReportedByTheTrustedProxy(string forwardedFor, string? realIp, string expected)
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("10.219.1.4");
        context.Request.Headers["X-Forwarded-For"] = forwardedFor;
        if (realIp is not null)
        {
            context.Request.Headers["X-Real-IP"] = realIp;
        }

        Assert.Equal(expected, NineLivesAuthMiddleware.ResolveClientIp(context, ["10.219.1.0/28"]));
    }

    [Theory]
    [InlineData("soar.contoso.example", "https://soar.contoso.example", true)]
    [InlineData("soar.contoso.example:8443", "https://soar.contoso.example:8443", true)]
    [InlineData("soar.contoso.example", "https://soar.contoso.example:8443", false)] // another service on the same machine
    [InlineData("soar.contoso.example:8443", "https://soar.contoso.example", false)]
    [InlineData("soar.contoso.example", "https://soar.contoso.example.evil.example", false)]
    [InlineData("soar.contoso.example", "null", false)]
    public async Task ChangeSentByABrowser_MustComeFromThisSiteIncludingItsPort(string host, string origin, bool allowed)
    {
        var passed = false;
        var middleware = new CsrfOriginValidationMiddleware(
            _ => { passed = true; return Task.CompletedTask; },
            Options.Create(new NineLivesSecurityOptions { SessionCookieName = "session" }),
            NullLogger<CsrfOriginValidationMiddleware>.Instance);
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.Path = "/api/v1/cases";
        context.Request.Host = new HostString(host);
        context.Request.Headers.Cookie = "session=x";
        context.Request.Headers.Origin = origin;

        await middleware.InvokeAsync(context);

        Assert.Equal(allowed, passed);
        Assert.Equal(allowed ? 200 : 403, context.Response.StatusCode);
    }

    /// <summary>
    /// What a page of somebody else can make the browser of an analyst do. A link may lead to a chamber or to Cyberbro, because
    /// people see that. A hidden picture, a frame or an export may not, because it leaves an entry in their name.
    /// </summary>
    [Theory]
    [InlineData("GET", "/api/v1/audit/export.csv", "cross-site", "navigate", "document", false)]
    [InlineData("GET", "/api/v1/audit/export.csv", "same-site", "navigate", "document", false)]
    [InlineData("GET", "/api/v1/audit/export.csv", "same-origin", "navigate", "document", true)]
    [InlineData("GET", "/api/v1/audit/export.csv", "none", "navigate", "document", true)]
    [InlineData("GET", "/api/v1/audit/export.csv", null, null, null, true)]
    [InlineData("HEAD", "/api/v1/audit/export.csv", "cross-site", "no-cors", "image", false)]
    [InlineData("GET", "/API/v1/chambers", "Cross-Site", "navigate", "document", false)]
    [InlineData("GET", "/api/v1/chambers/chm-1/authorize", "cross-site", "navigate", "document", true)]
    [InlineData("GET", "/api/v1/chambers/chm-1/authorize", "cross-site", "navigate", "iframe", false)]
    [InlineData("GET", "/api/v1/chambers/chm-1/authorize", "cross-site", "no-cors", "image", false)]
    [InlineData("GET", "/api/v1/cases/x/authorize", "cross-site", "navigate", "document", false)]
    [InlineData("GET", "/cyberbro", "cross-site", "navigate", "document", true)]
    [InlineData("GET", "/cyberbro", "cross-site", "navigate", "iframe", false)]
    [InlineData("GET", "/cases/CASE-1", "cross-site", "navigate", "document", true)]
    [InlineData("POST", "/api/v1/cases", "cross-site", "cors", "empty", false)]
    [InlineData("POST", "/api/v1/cases", "same-site", "cors", "empty", false)]
    [InlineData("POST", "/api/v1/cases", "same-origin", "cors", "empty", true)]
    [InlineData("DELETE", "/api/v1/cases", null, null, null, false)]
    [InlineData("POST", "/saml/acs", "cross-site", "navigate", "document", true)]
    public async Task AnotherSite_CanOnlyLeadPeopleSomewhere(string method, string path, string? site, string? mode, string? destination, bool allowed)
    {
        async Task<bool> PassesAsync(string? cookie)
        {
            var passed = false;
            var middleware = new CsrfOriginValidationMiddleware(
                _ => { passed = true; return Task.CompletedTask; },
                Options.Create(new NineLivesSecurityOptions { SessionCookieName = "session" }),
                NullLogger<CsrfOriginValidationMiddleware>.Instance);
            var context = new DefaultHttpContext { Response = { Body = new MemoryStream() } };
            (context.Request.Method, context.Request.Path, context.Request.Host) = (method, path, new HostString("soar.contoso.example"));
            foreach (var (name, value) in new[] { ("Cookie", cookie), ("Sec-Fetch-Site", site), ("Sec-Fetch-Mode", mode), ("Sec-Fetch-Dest", destination) })
            {
                if (value is not null)
                {
                    context.Request.Headers[name] = value;
                }
            }

            await middleware.InvokeAsync(context);
            Assert.Equal(passed ? 200 : 403, context.Response.StatusCode);
            return passed;
        }

        Assert.Equal(allowed, await PassesAsync("session=x"));

        // Without a session there is nothing to misuse, and the answer is that somebody has to sign in
        Assert.True(await PassesAsync(cookie: null));
    }

    [Theory]
    [InlineData("168.63.129.16")] // Azure WireServer
    [InlineData("192.88.99.1")]
    [InlineData("2001:0:4136:e378:8000:63bf:3fff:fdd2")] // Teredo
    [InlineData("64:ff9b:1::a00:1")]
    public void SsrfGuard_BlocksPlatformAndTunnelledAddresses(string address)
    {
        Assert.True(new SsrfGuard().IsBlockedIpAddress(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("168.63.129.17")]
    [InlineData("2001:4860:4860::8888")]
    public void SsrfGuard_AllowsNeighbouringPublicAddresses(string address)
    {
        Assert.False(new SsrfGuard().IsBlockedIpAddress(IPAddress.Parse(address)));
    }

    // =========================================================================
    // Startup configuration
    // =========================================================================

    [Fact]
    public void StartupValidation_AcceptsARealisticProductionConfiguration()
    {
        var overHttp = ProductionSecurity();
        overHttp.RequireHttpsCookies = false;
        overHttp.SessionCookieName = "__Host-session";
        Assert.Contains(
            StartupConfigurationValidator.Validate(overHttp, ProductionSaml(), ProductionKasm(), new SentinelOptions(), new DefenderOptions()).Warnings,
            w => w.Contains("nobody stays signed in"));

        // The API key of Kasm can start and end every session
        var kasm = ProductionKasm();
        kasm.BaseUrl = "http://kasm.contoso.example";
        Assert.Contains("is sent without encryption", Assert.Single(StartupConfigurationValidator.Validate(ProductionSecurity(), ProductionSaml(), kasm, new SentinelOptions(), new DefenderOptions()).Warnings));

        var findings = StartupConfigurationValidator.Validate(ProductionSecurity(), ProductionSaml(), ProductionKasm(), new SentinelOptions(), new DefenderOptions());

        Assert.Empty(findings.Errors);
        Assert.Empty(findings.Warnings);
    }

    [Fact]
    public void StartupValidation_RejectsPublishedSecretsAndDeveloperSignIn()
    {
        var security = ProductionSecurity();
        security.SessionEncryptionKeyBase64 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        security.EnableDevBootstrapAuth = true;
        security.ApiKeys = [new ScopedApiKeyConfig { Name = "soar", Secret = "REPLACE_WITH_RANDOM_API_KEY_SECRET" }];

        var findings = StartupConfigurationValidator.Validate(
            security,
            ProductionSaml(),
            ProductionKasm(),
            new SentinelOptions { WebhookHmacSecret = "REPLACE_WITH_SHARED_HMAC_SECRET" },
            new DefenderOptions());

        Assert.Equal(4, findings.Errors.Count);
        Assert.DoesNotContain(findings.Errors, e => e.Contains("REPLACE_WITH") || e.Contains("MDEy"));
    }

    /// <summary>Each by itself, so that none of them can get lost behind another.</summary>
    [Fact]
    public void EachUnsafeSetting_IsNamedAtTheStart()
    {
        static ConfigurationFindings Only(Action<NineLivesSecurityOptions, Saml2Options, KasmOptions, SentinelOptions, NotificationOptions> change)
        {
            var (security, saml, kasm, sentinel, notifications) = (ProductionSecurity(), ProductionSaml(), ProductionKasm(), new SentinelOptions(), new NotificationOptions());
            change(security, saml, kasm, sentinel, notifications);
            return StartupConfigurationValidator.Validate(security, saml, kasm, sentinel, new DefenderOptions { ProtectedDomains = ["contoso.com"] }, notifications);
        }

        static void StopsTheStart(string reason, Action<NineLivesSecurityOptions, Saml2Options, KasmOptions, SentinelOptions, NotificationOptions> change)
        {
            Assert.Contains(reason, Assert.Single(Only(change).Errors), StringComparison.Ordinal);
            Assert.Empty(Only(change).Warnings);
        }

        static void Warns(string reason, Action<NineLivesSecurityOptions, Saml2Options, KasmOptions, SentinelOptions, NotificationOptions> change)
        {
            Assert.Contains(reason, Assert.Single(Only(change).Warnings), StringComparison.Ordinal);
            Assert.Empty(Only(change).Errors);
        }

        const string developmentKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        const string template = "REPLACE_WITH_SOMETHING_RANDOM";
        StopsTheStart("SessionEncryptionKeyBase64 is not set", (s, _, _, _, _) => s.SessionEncryptionKeyBase64 = " ");
        StopsTheStart("anyone can forge sessions", (s, _, _, _, _) => s.SessionEncryptionKeyBase64 = developmentKey);
        StopsTheStart("anyone can forge sessions", (s, _, _, _, _) => s.SessionEncryptionKeyBase64 = developmentKey.Insert(9, "\n "));
        StopsTheStart("anyone can forge sessions", (s, _, _, _, _) => s.SessionEncryptionKeyBase64 = template);
        StopsTheStart("lets anyone sign in as PlatformAdmin", (s, _, _, _, _) => s.EnableDevBootstrapAuth = true);
        StopsTheStart("Security:MetricsToken still holds the published", (s, _, _, _, _) => s.MetricsToken = template);
        StopsTheStart("Security:BlockListToken still holds the published", (s, _, _, _, _) => s.BlockListToken = template);
        StopsTheStart("Security:ApiKeys 'soar' still holds the published", (s, _, _, _, _) => s.ApiKeys[0].Secret = template);
        StopsTheStart("Sentinel:WebhookHmacSecret still holds the published", (_, _, _, s, _) => s.WebhookHmacSecret = template);

        Warns("cookies can be sent over plain HTTP", (s, _, _, _, _) => (s.RequireHttpsCookies, s.SessionCookieName) = (false, "session"));
        Warns("Security:BlockListToken is shorter than 24", (s, _, _, _, _) => s.BlockListToken = new string('x', 23));
        Assert.Empty(Only((s, _, _, _, _) => s.BlockListToken = new string('x', 24)).Warnings);
        Warns("can be replayed indefinitely", (_, _, _, s, _) => (s.WebhookHmacSecret, s.RequireWebhookTimestamp) = (new string('x', 40), false));
        Warns("chambers cannot be launched", (_, _, k, _, _) => k.ApiKey = "");
        Warns("chambers cannot be launched", (_, _, k, _, _) => k.ApiKeySecret = template);
        Warns("so nobody can sign in to the console", (_, s, _, _, _) => s.Enabled = false);
        Warns("the assertion issuer is not checked", (_, s, _, _, _) => s.IdpEntityId = "");
        Warns("SAML sign-in will be rejected", (_, s, _, _, _) => s.IdpSigningCertificatesPem = [template]);
        Warns("not tied to a request made by this service", (_, s, _, _, _) => s.AllowIdpInitiated = true);
        Warns("an account that someone else chose", (_, s, _, _, _) => s.RequireSameBrowser = false);
        Warns("is no https address", (_, _, _, s, n) => (s.PublicPortalBaseUrl, n.WebhookUrl) = ("https://soar.contoso.com", "http://flow.contoso.com/x"));
        Warns("Office 365 connector", (_, _, _, s, n) => (s.PublicPortalBaseUrl, n.WebhookUrl) = ("https://soar.contoso.com", "https://contoso.webhook.office.com/x"));
        Warns("messages to Teams lead nowhere", (_, _, _, s, n) => (s.PublicPortalBaseUrl, n.WebhookUrl) = ("https://soar.example.com", "https://flow.contoso.com/x"));
    }

    [Fact]
    public void StartupValidation_WarnsWhenEveryIdentityProviderUserBecomesAdmin()
    {
        var saml = ProductionSaml();
        saml.RequireMappedRole = false;
        saml.DefaultRole = NineLivesRoles.PlatformAdmin;

        var findings = StartupConfigurationValidator.Validate(ProductionSecurity(), saml, ProductionKasm(), new SentinelOptions(), new DefenderOptions());

        Assert.Empty(findings.Errors);
        Assert.Contains(findings.Warnings, w => w.Contains("Saml2:DefaultRole"));
    }

    /// <summary>Each of these starts without a problem, and then nobody can sign in, or everybody can.</summary>
    [Fact]
    public void SignInThatCannotWork_IsNoticedAtTheStart()
    {
        static string Only(Action<Saml2Options> change)
        {
            var saml = ProductionSaml();
            change(saml);
            var findings = StartupConfigurationValidator.Validate(ProductionSecurity(), saml, ProductionKasm(), new SentinelOptions(), new DefenderOptions());
            Assert.Empty(findings.Errors);
            return Assert.Single(findings.Warnings);
        }

        Assert.StartsWith("Certificate 2 in Saml2:IdpSigningCertificatesPem cannot be read", Only(s => s.IdpSigningCertificatesPem.Add("-----BEGIN CERTIFICATE-----")));
        Assert.Contains("the host of the template, soar.example.com.", Only(s => s.AssertionConsumerServiceUrl = "https://soar.example.com/saml/acs"));
        var own = ProductionSaml();
        own.AssertionConsumerServiceUrl = "https://soar.my-example.com/saml/acs";
        own.SingleLogoutUrl = "https://soar.my-example.com/saml/slo";
        Assert.Empty(StartupConfigurationValidator.Validate(ProductionSecurity(), own, ProductionKasm(), new SentinelOptions(), new DefenderOptions()).Warnings);
        Assert.Contains("the role 'SocAnalist', which does not exist", Only(s => s.GroupToRoleMap["g"] = "SocAnalist"));
        Assert.Contains("gets the role SocViewer (Saml2:DefaultRole) and can read every case", Only(s => s.RequireMappedRole = false));
        Assert.Contains("is not set, so SAML sign-in will be rejected", Only(s => s.IdpSsoUrl = "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/saml2"));
        Assert.True(new Saml2Options().RequireMappedRole);
    }

    [Theory]
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")]
    [InlineData("not a key")]
    public void SessionKeyOfTheWrongLength_IsRefusedWithTheCommandForARightOne(string key)
    {
        var security = ProductionSecurity();
        security.SessionEncryptionKeyBase64 = key;
        security.ApiKeys = [new ScopedApiKeyConfig { Name = "soar", Secret = new string('x', 40), Roles = ["SoarAutomation", "Reader"] }];

        var findings = StartupConfigurationValidator.Validate(security, ProductionSaml(), ProductionKasm(), new SentinelOptions(), new DefenderOptions());

        Assert.Contains("openssl rand -base64 32", Assert.Single(findings.Errors));
        Assert.Contains("the role 'Reader'", Assert.Single(findings.Warnings));
    }

    /// <summary>A file on the server of the monitoring must not open all reported emails.</summary>
    [Fact]
    public async Task MetricsToken_OpensTheMetricsAndNothingElse()
    {
        const string token = "0123456789abcdef0123456789abcdef";
        await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = "Data Source=:memory:",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Kasm:DryRunMode"] = "true",
                ["Cyberbro:Enabled"] = "false",
                ["Security:MetricsToken"] = token
            }));
        });
        async Task<HttpStatusCode> GetAsync(string path, string? bearer)
        {
            using var client = factory.CreateClient();
            client.DefaultRequestHeaders.Authorization = bearer is null ? null : new AuthenticationHeaderValue("Bearer", bearer);
            return (await client.GetAsync(path)).StatusCode;
        }

        Assert.Equal(HttpStatusCode.OK, await GetAsync("/metrics", token));
        foreach (var (path, bearer) in new (string, string?)[] { ("/metrics", null), ("/metrics", token[..^1]), ("/api/v1/cases/queue", token), ("/api/v1/audit", token), ("/api/v1/system", token) })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(path, bearer));
        }

        var limited = ProductionSecurity();
        limited.ApiKeys = [new() { Name = "gateway", Secret = "0123456789abcdef0123456789abcdef", Permissions = ["artifacts:analyze", "artifact:analyse", "admin:system"] }];
        Assert.Equal(
            ["Security:ApiKeys 'gateway' is limited to 'artifact:analyse', which does not exist, so the key cannot do that.", "Security:ApiKeys 'gateway' is limited to 'admin:system', which its role SoarAutomation does not have, so the key cannot do that."],
            StartupConfigurationValidator.Validate(limited, ProductionSaml(), ProductionKasm(), new SentinelOptions(), new DefenderOptions()).Warnings);

        var security = ProductionSecurity();
        security.MetricsToken = "short";
        Assert.Contains("Security:MetricsToken is shorter", Assert.Single(StartupConfigurationValidator.Validate(security, ProductionSaml(), ProductionKasm(), new SentinelOptions(), new DefenderOptions()).Warnings));
    }

    /// <summary>.NET ignores what it does not know, and an administrator believes that it is in force.</summary>
    [Fact]
    public void SettingThatDoesNotExist_IsNamedAtTheStart()
    {
        static IEnumerable<string> Find(params string[] names) => UnknownSettings.Find(new ConfigurationBuilder().AddInMemoryCollection(names.Select(n => KeyValuePair.Create<string, string?>(n, "secret"))).Build());

        Assert.Equal(
            [
                "Defender__ProtectedDomain is not a setting of NineLives, so it has no effect. Did you mean Defender__ProtectedDomains?",
                "Defender__ProtectedDomains has no effect, because it is a list. Write Defender__ProtectedDomains__0 instead.",
                "Security__ApiKeys__0__Role is not a setting of NineLives, so it has no effect. Did you mean Security__ApiKeys__0__Roles?",
                "Sentinal__Enabled has no effect, because NineLives has no settings called Sentinal. Did you mean Sentinel?",
                "Storage__DeleteClosedCaseAfterDays is not a setting of NineLives, so it has no effect. Did you mean Storage__DeleteClosedCasesAfterDays?",
                "Storage__Whatever is not a setting of NineLives, so it has no effect."
            ],
            Find("Storage:DeleteClosedCaseAfterDays", "Storage:Whatever", "Defender:ProtectedDomain:0", "Security:ApiKeys:0:Role", "Sentinal:Enabled").Concat(Find("Defender:ProtectedDomains")).Order(StringComparer.Ordinal));
        Assert.Equal(
            ["Security__ApiKeys__0__Roles has no effect, because it is a list. Write Security__ApiKeys__0__Roles__0 instead.", "Security__ApiKeys__1 has no effect. Write Security__ApiKeys__1__Name, Security__ApiKeys__1__Secret and Security__ApiKeys__1__Roles__0 instead."],
            Find("Security:ApiKeys:0:Roles", "Security:ApiKeys:1"));

        // Without its limit, the key could do everything that its role allows
        Assert.Equal(["Security__ApiKeys__0__Permissions has no effect, because it is a list. Write Security__ApiKeys__0__Permissions__0 instead."], Find("Security:ApiKeys:0:Permissions"));

        // Settings of other programs, whose names are close to ours
        Assert.Empty(Find("Store:Enabled2", "Karma:x", "Nexo:x", "Ask:x", "Kafka:Brokers", "Azure:KeyVault"));
        Assert.Empty(Find("Security:ApiKeys:0:Name", "Security:ApiKeys:0:Roles:0", "defender:protecteddomains:0", "Saml2:GroupToRoleMap:1111", "Logging:LogLevel:Default", "PATH", "Kestrel:Endpoints:Http"));
        Assert.Empty(UnknownSettings.Find(new ConfigurationBuilder().AddJsonFile(Path.Combine(AppContext.BaseDirectory, "appsettings.json")).Build()));

        // The list is written by hand, because a compiled program does not know the names of its own properties
        (string Section, System.Reflection.PropertyInfo[] Settings)[] options =
        [
            (NineLivesSecurityOptions.SectionName, typeof(NineLivesSecurityOptions).GetProperties()), (Saml2Options.SectionName, typeof(Saml2Options).GetProperties()),
            (NekoOptions.SectionName, typeof(NekoOptions).GetProperties()), (KasmOptions.SectionName, typeof(KasmOptions).GetProperties()),
            (CyberbroOptions.SectionName, typeof(CyberbroOptions).GetProperties()), (SentinelOptions.SectionName, typeof(SentinelOptions).GetProperties()),
            (DefenderOptions.SectionName, typeof(DefenderOptions).GetProperties()), (StorageOptions.SectionName, typeof(StorageOptions).GetProperties()),
            (NotificationOptions.SectionName, typeof(NotificationOptions).GetProperties())
        ];
        Assert.Equal(options.Length, UnknownSettings.Names.Count);
        Assert.All(options, option =>
        {
            var settings = option.Settings.Where(p => p.CanWrite).ToList();
            Assert.Equal(settings.Select(p => p.Name).Order(), UnknownSettings.Names[option.Section].Order());
            Assert.All(settings, p => Assert.Equal(p.PropertyType != typeof(string) && p.PropertyType.IsAssignableTo(typeof(System.Collections.IEnumerable)), UnknownSettings.Lists.Contains(p.Name)));
        });
        Assert.Equal(typeof(ScopedApiKeyConfig).GetProperties().Where(p => p.CanWrite).Select(p => p.Name).Order(), ["Name", "Permissions", "Roles", "Secret"]);
    }

    /// <summary>Values that the template once had, and halves of a pair, fail much later and somewhere else.</summary>
    [Theory]
    [InlineData("t", "c", "s", false, "", "", 0)]
    [InlineData("00000000-0000-0000-0000-000000000000", "c", "s", false, "", "", 1)]
    [InlineData("", "", "", true, "", "", 0)]
    [InlineData("", "", "", false, "", "", 1)]
    [InlineData("t", "c", "s", false, "https://dce-ninelives-xxxx.australiaeast-1.ingest.monitor.azure.com", "dcr-00000000000000000000000000000000", 1)]
    [InlineData("t", "c", "s", false, "https://dce-a1b2.australiaeast-1.ingest.monitor.azure.com", "", 1)]
    [InlineData("t", "c", "s", false, "https://dce-a1b2.australiaeast-1.ingest.monitor.azure.com", "dcr-0123456789abcdef0123456789abcdef", 0)]
    public void SentinelThatCannotWork_IsNoticedAtTheStart(string tenant, string client, string secret, bool managed, string endpoint, string rule, int warnings) =>
        Assert.Equal(warnings, StartupConfigurationValidator.Validate(
            ProductionSecurity(), ProductionSaml(), ProductionKasm(),
            new SentinelOptions { Enabled = true, PublicPortalBaseUrl = "https://soar.contoso.com", TenantId = tenant, ClientId = client, ClientSecret = secret, UseManagedIdentity = managed, DceEndpoint = endpoint, DcrImmutableId = rule },
            new DefenderOptions { ProtectedDomains = ["contoso.com"] }).Warnings.Count);

    [Fact]
    public void StartupValidation_WarnsWhenYourOwnDomainsAreNotProtected()
    {
        List<string> WarningsFor(params string[] protectedDomains) => StartupConfigurationValidator.Validate(
            ProductionSecurity(), ProductionSaml(), ProductionKasm(), new SentinelOptions { Enabled = true, UseManagedIdentity = true, PublicPortalBaseUrl = "https://soar.contoso.com" },
            new DefenderOptions { ProtectedDomains = [.. protectedDomains] }).Warnings.ToList();

        Assert.Contains(WarningsFor(""), w => w.Contains("Defender:ProtectedDomains"));
        Assert.Empty(WarningsFor("contoso.com"));
    }

    /// <summary>The identity provider changes to its next certificate around that day, and then nobody can sign in.</summary>
    [Theory]
    [InlineData(new[] { 10 }, true)]
    [InlineData(new[] { -10 }, true)]
    [InlineData(new[] { 10, 700 }, false)]
    [InlineData(new[] { 700, 10 }, false)]
    public void SamlCertificateThatEndsSoon_IsNoticedAtTheStart(int[] days, bool isNoticed)
    {
        using var rsa = RSA.Create(2048);
        var saml = ProductionSaml();
        saml.IdpSigningCertificatesPem = [.. days.Select(d =>
        {
            using var certificate = new CertificateRequest("CN=idp", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-100), DateTimeOffset.UtcNow.AddDays(d));
            return certificate.ExportCertificatePem().ReplaceLineEndings("\\n");
        })];

        var warnings = StartupConfigurationValidator.Validate(ProductionSecurity(), saml, ProductionKasm(), new SentinelOptions(), new DefenderOptions()).Warnings;

        Assert.Equal(isNoticed, warnings.Count == 1);
        Assert.All(warnings, w => Assert.Contains($"ends on {DateTimeOffset.UtcNow.AddDays(days[0]):yyyy-MM-dd}", w));
    }

    [Fact]
    public void SamlCertificate_WithEscapedNewlines_IsLoaded()
    {
        using var rsa = RSA.Create(2048);
        using var cert = new CertificateRequest("CN=idp", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var singleLinePem = cert.ExportCertificatePem().ReplaceLineEndings("\\n");

        var provider = new Security.Saml.Saml2ServiceProvider(
            Options.Create(new Saml2Options { IdpSigningCertificatesPem = [singleLinePem] }),
            NullLogger<Security.Saml.Saml2ServiceProvider>.Instance);
        var unsigned = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            """
            <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
            <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
            <saml:Assertion/></samlp:Response>
            """));

        // Getting as far as the signature check proves the pinned certificate was parsed.
        Assert.Equal("SAML Response and Assertion are both unsigned.", provider.ValidateSamlResponse(unsigned).Error);
    }

    [Theory]
    [InlineData("raw")]
    [InlineData("pem")]
    [InlineData("pem-with-comments")]
    public void PublishedDevelopmentIdpCertificate_IsRefusedInProduction(string format)
    {
        const string devCert = "MIIDXTCCAkWgAwIBAgIJALmVVuDWu4NYMA0GCSqGSIb3DQEBCwUAMEUxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQwHhcNMTYxMjMxMTQzNDQ3WhcNNDgwNjI1MTQzNDQ3WjBFMQswCQYDVQQGEwJBVTETMBEGA1UECAwKU29tZS1TdGF0ZTEhMB8GA1UECgwYSW50ZXJuZXQgV2lkZ2l0cyBQdHkgTHRkMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzUCFozgNb1h1M0jzNRSCjhOBnR+uVbVpaWfXYIR+AhWDdEe5ryY+CgavOg8bfLybyzFdehlYdDRgkedEB/GjG8aJw06l0qF4jDOAw0kEygWCu2mcH7XOxRt+YAH3TVHa/Hu1W3WjzkobqqqLQ8gkKWWM27fOgAZ6GieaJBN6VBSMMcPey3HWLBmc+TYJmv1dbaO2jHhKh8pfKw0W12VM8P1PIO8gv4Phu/uuJYieBWKixBEyy0lHjyixYFCR12xdh4CA47q958ZRGnnDUGFVE1QhgRacJCOZ9bd5t9mr8KLaVBYTCJo5ERE8jymab5dPqe5qKfJsCZiqWglbjUo9twIDAQABo1AwTjAdBgNVHQ4EFgQUxpuwcs/CYQOyui+r1G+3KxBNhxkwHwYDVR0jBBgwFoAUxpuwcs/CYQOyui+r1G+3KxBNhxkwDAYDVR0TBAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAAiWUKs/2x/viNCKi3Y6blEuCtAGhzOOZ9EjrvJ8+COH3Rag3tVBWrcBZ3/uhhPq5gy9lqw4OkvEws99/5jFsX1FJ6MKBgqfuy7yh5s1YfM0ANHYczMmYpZeAcQf2CGAaVfwTTfSlzNLsF2lW/ly7yapFzlYSJLGoVE+OHEu8g5SlNACUEfkXw+5Eghh+KzlIN7R6Q7r2ixWNFBC/jWf7NKUfJyX8qIG5md1YUeT6GBW9Bm2/1/RiO24JTaYlfLdKK9TYb8sG5B+OLab2DImG99CJ25RkAcSobWNF5zD0O6lgOo3cEdB/ksCq3hmtlC/DlLZ/D8CJ+7VuZnS1rR2naQ==";
        var saml = ProductionSaml();
        saml.IdpSigningCertificatesPem =
        [
            format switch
            {
                "pem" => $"-----BEGIN CERTIFICATE-----\\n{devCert}\\n-----END CERTIFICATE-----",
                "pem-with-comments" => $"Bag Attributes\\n    friendlyName: test\\n-----BEGIN CERTIFICATE-----\\n{devCert}\\n-----END CERTIFICATE-----\\n",
                _ => devCert
            }
        ];

        var findings = StartupConfigurationValidator.Validate(ProductionSecurity(), saml, ProductionKasm(), new SentinelOptions(), new DefenderOptions());

        Assert.Contains(findings.Errors, e => e.Contains("published development test IdP certificate", StringComparison.Ordinal));
    }

    [Fact]
    public async Task UnauthenticatedAndLowRoleInvalidJson_Returns401And403BeforeBodyBinding()
    {
        using var anonymous = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var viewer = await SignedInClientAsync([NineLivesRoles.SocViewer]);
        using var analyst = await SignedInClientAsync([NineLivesRoles.SocAnalyst]);

        static StringContent Json(string body) => new(body, Encoding.UTF8, "application/json");

        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.PostAsync("/api/v1/cases", Json("""{"unknownField":1}"""))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.PostAsync("/api/v1/cases", Json("{ not json"))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.PostAsync("/api/v1/chambers/launch", Json("""{"unknownField":1}"""))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.PostAsync("/api/v1/sessions/end", Json("""{"unknownField":1}"""))).StatusCode);

        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsync("/api/v1/cases", Json("""{"unknownField":1}"""))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PatchAsync("/api/v1/cases/CASE-1", Json("""{"unknownField":1}"""))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsync("/api/v1/chambers/launch", Json("""{"unknownField":1}"""))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PostAsync("/api/v1/sessions/end", Json("""{"unknownField":1}"""))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PostAsync("/api/v1/cases/CASE-1/defender/emails/remove", Json("""{"unknownField":1}"""))).StatusCode);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private async Task<HttpClient> SignedInClientAsync(IReadOnlyList<string> roles)
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var resp = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login",
            new DevLoginRequest($"{Guid.NewGuid():N}@corp.local", null, roles),
            NineLivesJsonContext.Default.DevLoginRequest);
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", body!["token"]);
        return client;
    }

    private static SentinelHmacValidator CreateHmacValidator(bool requireTimestamp = true) =>
        new(
            Options.Create(new SentinelOptions { WebhookHmacSecret = "hardening-hmac-secret-0123456789", RequireWebhookTimestamp = requireTimestamp }),
            NullLogger<SentinelHmacValidator>.Instance);

    private static NineLivesSecurityOptions ProductionSecurity() => new()
    {
        SessionEncryptionKeyBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        ApiKeys = [new ScopedApiKeyConfig { Name = "soar", Secret = new string('k', 64) }, new ScopedApiKeyConfig { Name = "unused" }]
    };

    private static Saml2Options ProductionSaml() => new()
    {
        IdpEntityId = "https://sts.windows.net/tenant/",
        IdpSsoUrl = "https://login.microsoftonline.com/tenant/saml2",
        IdpSigningCertificatesPem = [IdpCertificate.Value],
        EntityId = "https://soar.contoso.com/saml/metadata",
        AssertionConsumerServiceUrl = "https://soar.contoso.com/saml/acs",
        SingleLogoutUrl = "https://soar.contoso.com/saml/slo",
        GroupToRoleMap = new() { ["11111111-1111-1111-1111-111111111111"] = "socanalyst" }
    };

    private static readonly Lazy<string> IdpCertificate = new(() =>
    {
        using var rsa = RSA.Create(2048);
        using var certificate = new CertificateRequest("CN=idp", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(700));
        return certificate.ExportCertificatePem().ReplaceLineEndings("\\n");
    });

    private static KasmOptions ProductionKasm() => new() { ApiKey = "key", ApiKeySecret = "secret" };

    private static SqliteAuditAndCaseStore CreateStore(string connectionString) =>
        new(
            Options.Create(new StorageOptions { SqliteConnectionString = connectionString, AuditLogExportPath = string.Empty }),
            new AuditHashChain(),
            NullLogger<SqliteAuditAndCaseStore>.Instance);

    private static async Task<SqliteAuditAndCaseStore> CreateStoreAsync()
    {
        var store = CreateStore("Data Source=:memory:");
        await store.InitializeAsync();
        return store;
    }

    private static KasmChamberOrchestrator CreateKasm(IAuditAndCaseStore store, FakeKasm kasm) =>
        CreateKasm(store, new FakeHttpClientFactory(kasm.Handle));

    private static KasmChamberOrchestrator CreateKasm(IAuditAndCaseStore store, IHttpClientFactory http) =>
        new(
            http,
            Options.Create(new KasmOptions
            {
                BaseUrl = "https://kasm.internal",
                PublicBaseUrl = "https://kasm.corp.example",
                ApiKey = "key",
                ApiKeySecret = "secret",
                FirefoxImageId = "img-firefox",
                PollIntervalMs = 100
            }),
            store,
            new SsrfGuard(),
            NullLogger<KasmChamberOrchestrator>.Instance);

    private static Task<DetonationChamber> LaunchAsync(KasmChamberOrchestrator orchestrator, CancellationToken ct = default) =>
        orchestrator.LaunchChamberAsync("CASE-1", "https://1.1.1.1/", null, NekoBrowserProfile.Firefox, 15, TestActor.Named(Operator), ct);

    private static async Task<List<string>> BurnOutcomesAsync(SqliteAuditAndCaseStore store) =>
        (await store.GetAuditEntriesAsync(100, afterSequenceId: 0))
        .Where(e => e.Action == "chamber.burn")
        .Select(e => e.Outcome)
        .ToList();

    private static DetonationChamber NewChamber(string chamberId, string containerId) => new(
        chamberId, "CASE-1", containerId, "name", NekoBrowserProfile.Firefox, null, null, 0, 0, "http://internal", "https://portal/x/",
        "hash", ChamberStatus.Running, Operator, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(15));

    private static InvestigationCase NewCase(IReadOnlyList<DetonationChamber> chambers) => new(
        "CASE-1", "t", "Manual", null, null, null, null, null, "High", CaseStatus.Open, Operator, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
        10, ThreatVerdict.Benign, "raw", [], [], [], null, chambers);

    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    /// <summary>Models the documented Kasm contract: every status call issues a new session link.</summary>
    private sealed class FakeKasm
    {
        private int _statusCalls;
        private int _sessions;
        private int _destroyCalls;

        public int DestroyCalls => _destroyCalls;
        public List<string> Kept { get; } = [];
        public int StatusCalls => _statusCalls;
        public string Status { get; set; } = "running";
        public Action? OnStatus { get; init; }
        public Func<HttpResponseMessage> DestroyResponse { get; set; } = () => Json("{}");

        public HttpResponseMessage Handle(HttpRequestMessage request)
        {
            switch (request.RequestUri!.Segments[^1])
            {
                case "request_kasm":
                    var id = Interlocked.Increment(ref _sessions);
                    return Json($$"""{"kasm_id":"kasm-{{id}}","user_id":"u","session_token":"token-0","kasm_url":"/#/connect/kasm/kasm-{{id}}/u/token-0"}""");
                case "get_kasm_status":
                    OnStatus?.Invoke();
                    var call = Interlocked.Increment(ref _statusCalls);
                    return Json($$"""{"operational_status":"{{Status}}","kasm_url":"/#/connect/kasm/kasm-1/u/token-{{call}}"}""");
                case "keepalive":
                    Kept.Add(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
                    return Json("""{"usage_reached":false}""");
                case "destroy_kasm":
                    Interlocked.Increment(ref _destroyCalls);
                    return DestroyResponse();
                default:
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
            }
        }
    }

    private sealed class FakeHttpClientFactory(Func<HttpRequestMessage, HttpResponseMessage> handle) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new Handler(handle)) { BaseAddress = new Uri("http://upstream.test/") };

        private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> handle) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
                Task.FromResult(handle(request));
        }
    }

    public sealed class ApiFactory : WebApplicationFactory<Program>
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
                ["Saml2:IdpSsoUrl"] = "https://idp.example/sso",
                ["Security:EnableDevBootstrapAuth"] = "true",
                ["Security:RateLimitRequestsPerMinute"] = "1000",
                ["Security:ApiKeys:0:Name"] = "soar",
                ["Security:ApiKeys:0:Secret"] = SoarApiKey,
                ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.SoarAutomation
            }));
        }
    }
}
