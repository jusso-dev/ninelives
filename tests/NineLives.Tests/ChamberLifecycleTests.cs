using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Security.Authentication;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator;
using NineLives.Orchestrator.Kasm;
using NineLives.Orchestrator.Neko;
using NineLives.Orchestrator.Persistence;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Kasm and Docker can be slow, fail half-way or lose an answer, and NineLives can be stopped at any moment. None of that may
/// leave a session that nobody knows of, or one that is open to others when it should not be.
/// </summary>
public sealed class ChamberLifecycleTests
{
    private static readonly AuditActor Alice = new("alice@corp.local", NineLivesRoles.DetonationOperator, "SAML2", "203.0.113.7");
    private static readonly AuditActor Bob = new("bob@corp.local", NineLivesRoles.DetonationOperator, "SAML2", "203.0.113.8");
    private static readonly AuditActor Admin = new("root@corp.local", NineLivesRoles.PlatformAdmin, "SAML2", "203.0.113.9");

    // ---------------------------------------------------------------- Nothing runs without a record

    [Fact]
    public async Task ServiceThatStopsWhileKasmStarts_KnowsOfTheSessionAfterwards()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm { RequestDelay = Timeout.InfiniteTimeSpan };
        using var before = Kasm(store, kasm);
        _ = Launch(before, Alice);
        var chamber = await FirstChamberAsync(store);
        Assert.Equal((ChamberStatus.Provisioning, "alice@corp.local"), (chamber.Status, chamber.CreatedBy));

        // Whatever is stored now is all that a restarted service has
        await store.SaveChamberAsync(chamber with { CreatedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-6) });
        using var after = Kasm(store, kasm);
        await after.ReapExpiredChambersAsync();

        var lost = (await store.GetChamberAsync(chamber.ChamberId))!;
        Assert.Equal(ChamberStatus.Failed, lost.Status);
        var pending = Assert.Single((await store.UnconfirmedChambersAsync(default)).Items);
        Assert.Equal((chamber.ChamberId, "Kasm", Alice.Name, lost.BurnedAtUtc), (pending.ChamberId, pending.Provider, pending.Owner, pending.SinceUtc));
        Assert.Contains($"NINELIVES_CHAMBER_ID={chamber.ChamberId}", lost.BurnReason);
        var entry = Assert.Single(await LedgerAsync(store));
        Assert.Equal(("chamber.burn", "Failed"), (entry.Action, entry.Outcome));
        Assert.Contains("alice@corp.local", entry.DetailsJson);
    }

    [Theory]
    [InlineData(HttpStatusCode.InternalServerError, true)]
    [InlineData(HttpStatusCode.GatewayTimeout, true)]
    [InlineData(HttpStatusCode.Forbidden, false)]
    public async Task FailedLaunch_IsInTheLedgerAndSaysWhetherToLook(HttpStatusCode status, bool mayRun)
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm { RequestAnswer = () => Json("<html>gateway</html>", status) };
        using var service = Kasm(store, kasm);

        await Assert.ThrowsAsync<UpstreamServiceException>(() => Launch(service, Alice));

        var chamber = Assert.Single(await store.ListChambersAsync());
        Assert.Equal(mayRun, chamber.NeedsProviderCheck);
        Assert.Equal(mayRun, (await store.UnconfirmedChambersAsync(default)).Items.Any());
        Assert.Equal((ChamberStatus.Failed, mayRun), (chamber.Status, chamber.BurnReason!.Contains("NINELIVES_CHAMBER_ID", StringComparison.Ordinal)));
        var entry = Assert.Single(await LedgerAsync(store));
        Assert.Equal(("alice@corp.local", "chamber.launch", "Failed"), (entry.Actor, entry.Action, entry.Outcome));
    }

    /// <summary>The playbook asks again. Kasm runs the session of a request that it did not answer, so that one is not repeated.</summary>
    [Theory]
    [InlineData(HttpStatusCode.Forbidden, 1, false)]
    [InlineData(HttpStatusCode.GatewayTimeout, 0, false)]
    [InlineData(HttpStatusCode.GatewayTimeout, 0, true)]
    public async Task IncidentWhoseChamberFailed_GetsOneWithTheRetryUnlessItMayRun(HttpStatusCode failure, int running, bool reaped)
    {
        var fails = true;
        var kasm = new FakeKasm();
        await using var factory = new Factory((request, ct) => fails && request.RequestUri!.Segments[^1] == "request_kasm"
            ? Task.FromResult(Json("<html>gateway</html>", failure)) : kasm.HandleAsync(request, ct), TimeSpan.FromSeconds(5));
        using var admin = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        async Task<SentinelIngestResponse> IngestAsync()
        {
            using var answer = await admin.PostAsJsonAsync("/api/v1/sentinel/incidents/ingest",
                new SentinelIncidentWebhookPayload("inc-1", 1, "Links", null, "Low", null, null, null, [new SentinelEntityDto("Url", "https://1.1.1.1/")], AutoLaunchDetonation: true, WriteBackToSentinel: false),
                NineLivesJsonContext.Default.SentinelIncidentWebhookPayload);
            return (await answer.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.SentinelIngestResponse))!;
        }

        var first = await IngestAsync();
        fails = false;
        var second = await IngestAsync();

        Assert.NotNull(first.DetonationError);
        Assert.Equal((true, running), (second.Existing, second.Case.Chambers.Count(c => c.Status == ChamberStatus.Running)));
        Assert.Equal(running == 0, second.DetonationError?.Contains("NINELIVES_CHAMBER_ID", StringComparison.Ordinal) ?? false);
        if (running != 0) return;

        var lost = Assert.Single(second.Case.Chambers);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        if (reaped)
        {
            await store.AppendAuditAsync(new LedgerEntry(AuditActor.System("chamber-reaper"), "chamber.burn",
                "DetonationChamber", lost.ChamberId, "Success", new()));
        }
        else
        {
            using var check = await admin.PostAsJsonAsync($"/api/v1/chambers/{lost.ChamberId}/confirm-end",
                new ConfirmChamberEndRequest("INC-42"), NineLivesJsonContext.Default.ConfirmChamberEndRequest);
            Assert.Equal(HttpStatusCode.NoContent, check.StatusCode);
        }

        // The failed launch saved the chamber first. Its case sync can arrive after confirmation.
        await ChamberCaseLink.SyncAsync(store, lost, NullLogger.Instance);
        var third = await IngestAsync();
        Assert.Null(third.DetonationError);
        var replacement = Assert.Single(third.Case.Chambers, c => c.Status == ChamberStatus.Running);
        Assert.Equal(replacement.ChamberId, Assert.Single((await IngestAsync()).Case.Chambers, c => c.Status == ChamberStatus.Running).ChamberId);
        var history = (await store.GetCaseAsync(lost.CaseId))!;
        var original = Assert.Single(history.Chambers, c => c.ChamberId == lost.ChamberId);
        Assert.Equal(lost.BurnReason, original.BurnReason);
        Assert.NotNull(original.EndConfirmation);
        Assert.Equal(original.EndConfirmation, (await store.GetChamberAsync(lost.ChamberId))!.EndConfirmation);
        Assert.Equal(reaped ? null : "INC-42", original.EndConfirmation.Reference);
        if (!reaped)
        {
            var check = Assert.Single(history.Activity!, a => a.Comment?.Contains("INC-42", StringComparison.Ordinal) == true);
            Assert.True(check.IsAboutChamber);
            Assert.Equal((check.Actor, check.AtUtc), (original.EndConfirmation.Actor, original.EndConfirmation.AtUtc));
            Assert.Contains(lost.ChamberId, check.Summary);
        }
    }

    /// <summary>A new Kasm has signed its own certificate, so this is the first thing that everybody meets.</summary>
    [Fact]
    public async Task LaunchWithACertificateThatIsNotTrusted_SaysSo()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm
        {
            RequestAnswer = () => throw new HttpRequestException(HttpRequestError.SecureConnectionError, "The SSL connection could not be established, see inner exception.",
                new AuthenticationException("Authentication failed, see inner exception.", new AuthenticationException("The remote certificate is invalid: UntrustedRoot")))
        };
        using var service = Kasm(store, kasm);

        var error = await Assert.ThrowsAsync<UpstreamServiceException>(() => Launch(service, Alice));

        Assert.Equal("Kasm Workspaces API gave no secure connection. The remote certificate is invalid: UntrustedRoot (request_kasm).", error.Message);
    }

    [Fact]
    public async Task ChamberThatIsBurnedWhileItStarts_IsInTheLedgerWithBothPeople()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm { Status = "starting" };
        using var service = Kasm(store, kasm, readyAfterSeconds: 20);
        var launch = Launch(service, Alice);
        var chamber = await FirstChamberAsync(store);

        await service.BurnChamberAsync(chamber.ChamberId, "not needed", Bob);

        // And nobody waits any longer for it
        Assert.Equal("The chamber was burned while it was starting.", (await Assert.ThrowsAsync<InvalidOperationException>(() => launch.WaitAsync(TimeSpan.FromSeconds(10)))).Message);

        Assert.Empty(kasm.Live);
        Assert.Equal(["bob@corp.local chamber.burn Success", "alice@corp.local chamber.launch Failed"], (await LedgerAsync(store)).Select(e => $"{e.Actor} {e.Action} {e.Outcome}"));
    }

    [Theory]
    [InlineData("starting", HttpStatusCode.OK)]
    [InlineData("running", HttpStatusCode.BadGateway)]
    public async Task SessionThatIsNeverReady_IsEndedAndNotCalledRunning(string status, HttpStatusCode answer)
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm { Status = status, StatusCode = answer };
        using var service = Kasm(store, kasm, readyAfterSeconds: 1);

        var error = await Assert.ThrowsAsync<UpstreamServiceException>(() => Launch(service, Alice));

        Assert.Contains("PollReadyTimeoutSeconds", error.Message);
        Assert.Empty(kasm.Live);
        Assert.Equal(ChamberStatus.Failed, Assert.Single(await store.ListChambersAsync()).Status);
    }

    [Fact]
    public async Task FailedLaunch_TracksCleanupFromFirstRequestEvenWhenDeletionFails()
    {
        await using var store = await StoreAsync();
        DateTimeOffset? firstRequest = null;
        var kasm = new FakeKasm
        {
            Status = "starting",
            DestroyAnswer = () =>
            {
                firstRequest ??= DateTimeOffset.UtcNow;
                return Json("{}", HttpStatusCode.BadGateway);
            }
        };
        using var service = Kasm(store, kasm, readyAfterSeconds: 1);

        await Assert.ThrowsAsync<UpstreamServiceException>(() => Launch(service, Alice));
        var pending = Assert.Single((await store.UnconfirmedChambersAsync(default)).Items);
        Assert.NotNull(firstRequest);
        Assert.NotNull(pending.SinceUtc);
        Assert.True(pending.SinceUtc <= firstRequest);
        await service.ReapExpiredChambersAsync();
        var retried = Assert.Single((await store.UnconfirmedChambersAsync(default)).Items);
        Assert.Equal(pending.SinceUtc, retried.SinceUtc);
        Assert.Equal(2, retried.EndFailures);
    }

    [Theory]
    [InlineData("create", false)]
    [InlineData("start", false)]
    [InlineData("start", true)]
    public async Task SlowDocker_LeavesNoContainerAndNoPortsBehind(string slowStep, bool isRemovalSlow)
    {
        await using var store = await StoreAsync();
        var docker = new FakeDocker { HangOn = isRemovalSlow ? [slowStep, "DELETE"] : [slowStep] };
        using var neko = Neko(store, docker);

        await Assert.ThrowsAsync<UpstreamServiceException>(() => neko.LaunchChamberAsync("CASE-1", "https://1.1.1.1/", null, NekoBrowserProfile.Firefox, 15, Alice));
        docker.HangOn = [];
        await neko.ReapExpiredChambersAsync();

        Assert.Empty(docker.Containers);
        Assert.Contains(await LedgerAsync(store), e => (e.Actor, e.Action, e.Outcome) == ("alice@corp.local", "chamber.launch", "Failed"));
        Assert.Equal(ChamberStatus.Running, (await neko.LaunchChamberAsync("CASE-2", null, null, NekoBrowserProfile.Firefox, 15, Bob)).Status);
    }

    /// <summary>The address of a container is only looked up, so a chamber works without it.</summary>
    [Fact]
    public async Task DockerThatDoesNotDescribeAContainer_StillRunsIt()
    {
        await using var store = await StoreAsync();
        var docker = new FakeDocker { HangOn = ["json"] };
        using var neko = Neko(store, docker);

        var chamber = await neko.LaunchChamberAsync("CASE-1", null, null, NekoBrowserProfile.Firefox, 15, Alice);

        Assert.Equal((ChamberStatus.Running, $"http://ninelives-{chamber.ChamberId}:8080"), (chamber.Status, chamber.InternalEndpoint));
    }

    /// <summary>After a crash, only the name of the container is known, and Docker lists IDs.</summary>
    [Fact]
    public async Task ContainerThatIsOnlyKnownByName_IsNotMissing()
    {
        await using var store = await StoreAsync();
        var docker = new FakeDocker();
        using var neko = Neko(store, docker);
        var chamber = await neko.LaunchChamberAsync("CASE-1", null, null, NekoBrowserProfile.Firefox, 15, Alice);
        await store.SaveChamberAsync(chamber with { ContainerId = chamber.ContainerName, Status = ChamberStatus.Quarantined, CreatedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-3) });

        Assert.Equal((0, 0), (await neko.ReapExpiredChambersAsync(), await neko.ReapExpiredChambersAsync()));

        Assert.Single(docker.Containers);
    }

    /// <summary>One that this database does not know can be the evidence that another NineLives on the same host has quarantined for a day.</summary>
    [Fact]
    public async Task ContainerWithoutAChamber_IsRemovedAfterItsTime()
    {
        await using var store = await StoreAsync();
        var docker = new FakeDocker();
        docker.Add("c-old", "chm-old", DateTimeOffset.UtcNow.AddHours(-26));
        docker.Add("c-held", "chm-held", DateTimeOffset.UtcNow.AddHours(-24));
        docker.Add("c-new", "chm-new", DateTimeOffset.UtcNow.AddMinutes(10));
        using var neko = Neko(store, docker);

        await neko.ReapExpiredChambersAsync();

        Assert.Equal(["c-held", "c-new"], docker.Containers.Order());
        Assert.Equal(("chm-old", "chamber.burn", "Success"), (await LedgerAsync(store)).Select(e => (e.ResourceId, e.Action, e.Outcome)).Single());
    }

    // ---------------------------------------------------------------- Nobody gets in while the product is asked

    [Theory]
    [InlineData("quarantine", false)]
    [InlineData("quarantine", true)]
    [InlineData("burn", false)]
    public async Task ChamberThatIsHeldOrBurned_IsLockedBeforeKasmAnswers(string action, bool terminate)
    {
        var kasm = new FakeKasm();
        await using var factory = new Factory(kasm.HandleAsync, TimeSpan.FromSeconds(2));
        using var alice = await SignInAsync(factory, NineLivesRoles.DetonationOperator);
        using var root = await SignInAsync(factory, NineLivesRoles.PlatformAdmin);
        using var launched = await alice.PostAsJsonAsync("/api/v1/chambers/launch", new LaunchChamberRequest("CASE-ADHOC", "https://1.1.1.1/", null), NineLivesJsonContext.Default.LaunchChamberRequest);
        var chamber = (await launched.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber))!.ChamberId;
        using var open = await alice.PostAsync($"/api/v1/chambers/{chamber}/token", null);
        Assert.Equal(HttpStatusCode.OK, open.StatusCode);

        kasm.Hang = true;
        var acting = action == "burn"
            ? root.PostAsJsonAsync($"/api/v1/chambers/{chamber}/burn", new BurnChamberRequest("compromised"), NineLivesJsonContext.Default.BurnChamberRequest)
            : root.PostAsJsonAsync($"/api/v1/chambers/{chamber}/quarantine", new QuarantineChamberRequest("compromised", terminate), NineLivesJsonContext.Default.QuarantineChamberRequest);
        await kasm.WasAskedToHang.Task.WaitAsync(TimeSpan.FromSeconds(20));

        using var token = await alice.PostAsync($"/api/v1/chambers/{chamber}/token", null);
        using var authorize = await alice.GetAsync($"/api/v1/chambers/{chamber}/authorize");
        Assert.False(acting.IsCompleted);
        Assert.Equal((false, HttpStatusCode.Forbidden), (token.IsSuccessStatusCode, authorize.StatusCode));
        using var answer = await acting;
    }

    [Fact]
    public async Task ChamberThatHasExpired_GivesNoLink()
    {
        await using var factory = new Factory(new FakeKasm().HandleAsync, TimeSpan.FromSeconds(2));
        var now = DateTimeOffset.UtcNow;
        await factory.Services.GetRequiredService<IAuditAndCaseStore>().SaveChamberAsync(new DetonationChamber(
            "chm-expired", "CASE-1", "kasm-77", "u", NekoBrowserProfile.Firefox, null, null, 0, 0, "http://internal", "https://kasm.corp.example/#/connect/kasm/kasm-77/u/live-token",
            "hash", ChamberStatus.Running, "alice@corp.local", now.AddHours(-2), now.AddMinutes(-1)));
        using var alice = await SignInAsync(factory, NineLivesRoles.DetonationOperator);

        using var token = await alice.PostAsync("/api/v1/chambers/chm-expired/token", null);

        Assert.Equal(HttpStatusCode.NotFound, token.StatusCode);
    }

    // ---------------------------------------------------------------- What is shown is true

    [Fact]
    public async Task SessionThatEndedInKasm_GivesItsPlaceBack()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm();
        using var service = Kasm(store, kasm);
        var ended = await Launch(service, Alice);
        var alive = await Launch(service, Alice);
        foreach (var chamber in new[] { ended, alive })
        {
            await store.SaveChamberAsync(chamber with { CreatedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-3) });
        }

        kasm.Live.Remove(ended.ContainerId);

        // One list says little
        Assert.Equal(0, await service.ReapExpiredChambersAsync());
        Assert.Equal(1, await service.ReapExpiredChambersAsync());
        Assert.Equal((ChamberStatus.Burned, "The session had already ended in Kasm"), (await store.GetChamberAsync(ended.ChamberId)) is { } gone ? (gone.Status, gone.BurnReason) : default);
        Assert.Equal(ChamberStatus.Running, (await store.GetChamberAsync(alive.ChamberId))!.Status);
    }

    /// <summary>Nobody may lose the browser that they are working in, because one answer of Kasm was wrong.</summary>
    [Fact]
    public async Task KasmThatListsNothing_EndsNothing()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm { ListAnswer = () => Json("""{"kasms":[]}""") };
        using var service = Kasm(store, kasm);
        for (var i = 0; i < 3; i++)
        {
            await store.SaveChamberAsync((await Launch(service, Alice)) with { CreatedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-3) });
        }

        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(0, await service.ReapExpiredChambersAsync());
        }

        Assert.Equal((3, 2), (kasm.Live.Count, kasm.ListCalls));
    }

    /// <summary>A chamber that is launched long after the last one is watched, too.</summary>
    [Fact]
    public async Task SessionThatEndsAfterAQuietTime_IsNoticed()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm();
        using var service = Kasm(store, kasm);
        await service.ReapExpiredChambersAsync();
        await store.SaveChamberAsync((await Launch(service, Alice)) with { CreatedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-3) });
        kasm.Live.Clear();

        Assert.Equal((0, 1), (await service.ReapExpiredChambersAsync(), await service.ReapExpiredChambersAsync()));
    }

    /// <summary>An administrator holds a chamber to look at it. It must not end because the person who launched it closes the page.</summary>
    [Fact]
    public async Task ChamberThatIsHeldWhileItStarts_OutlivesItsLauncher()
    {
        await using var store = await StoreAsync();
        using var page = new CancellationTokenSource();
        var kasm = new FakeKasm { Status = "starting" };
        using var service = Kasm(store, kasm, readyAfterSeconds: 20);
        var launch = service.LaunchChamberAsync("CASE-1", null, null, NekoBrowserProfile.Firefox, 15, Alice, page.Token);
        var chamber = await FirstChamberAsync(store);
        await service.QuarantineChamberAsync(chamber.ChamberId, "hold", Admin);

        await page.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => launch);

        var held = (await store.GetChamberAsync(chamber.ChamberId))!;
        Assert.Equal((ChamberStatus.Quarantined, null, 1), (held.Status, held.QuarantineWarning, kasm.Live.Count));
        Assert.EndsWith($"/token-{kasm.StatusCalls}", held.AccessUrl);
        Assert.Equal(["chamber.launch Success", "chamber.quarantine Success"], (await LedgerAsync(store)).Select(e => $"{e.Action} {e.Outcome}").Order());
    }

    /// <summary>NineLives can be stopped while Kasm is asked. The ledger must have who wanted it, and the hold must still come.</summary>
    [Fact]
    public async Task HoldAndBurnThatAStopInterrupts_AreFinishedAndNameWhoWantedThem()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm();
        using var before = Kasm(store, kasm);
        var (held, burned) = (await Launch(before, Alice), await Launch(before, Alice));
        kasm.Hang = true;
        _ = before.QuarantineChamberAsync(held.ChamberId, "hold", Admin);
        _ = before.BurnChamberAsync(burned.ChamberId, "done", Bob);
        while ((await store.GetChamberAsync(held.ChamberId))!.Status != ChamberStatus.Quarantined || (await store.GetChamberAsync(burned.ChamberId))!.Status != ChamberStatus.Terminating)
        {
            await Task.Delay(5);
        }

        kasm.Hang = false;
        using var after = Kasm(store, kasm);
        await after.ReapExpiredChambersAsync();

        Assert.Equal((ChamberStatus.Quarantined, null), ((await store.GetChamberAsync(held.ChamberId))!.Status, (await store.GetChamberAsync(held.ChamberId))!.QuarantineWarning));
        Assert.Equal(ChamberStatus.Burned, (await store.GetChamberAsync(burned.ChamberId))!.Status);
        var ledger = await LedgerAsync(store);
        Assert.Contains(ledger, e => (e.Action, e.Actor, e.ResourceId) == ("chamber.quarantine", "root@corp.local", held.ChamberId));
        Assert.Contains(ledger, e => e.Action == "chamber.burn" && e.ResourceId == burned.ChamberId && e.DetailsJson.Contains("\"requestedBy\":\"bob@corp.local\"", StringComparison.Ordinal));
    }

    /// <summary>The key for the API of Kasm can lack the permission, and that must not end anything.</summary>
    [Theory]
    [InlineData("""{"error_message":"Unauthorized"}""", HttpStatusCode.OK)]
    [InlineData("{}", HttpStatusCode.OK)]
    [InlineData("", HttpStatusCode.Forbidden)]
    public async Task KasmThatDoesNotListItsSessions_EndsNothing(string answer, HttpStatusCode status)
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm { ListAnswer = () => Json(answer, status) };
        using var service = Kasm(store, kasm);
        await store.SaveChamberAsync((await Launch(service, Alice)) with { CreatedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-3) });

        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(0, await service.ReapExpiredChambersAsync());
        }

        // Not every 30 seconds, because each one would be a line in the log
        Assert.Equal(1, kasm.ListCalls);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ChamberFromBeforeTheSettingWasChanged_IsEndedWhereItRuns(bool toDryRun)
    {
        await using var store = await StoreAsync();
        var (kasm, docker) = (new FakeKasm(), new FakeDocker());
        using var before = Kasm(store, kasm);
        var chamber = await Launch(before, Alice);
        using var after = Kasm(store, kasm, isDryRun: toDryRun);
        using var neko = Neko(store, docker);
        var service = new ChamberOrchestrators(toDryRun ? after : neko, toDryRun ? neko : after, store);

        Assert.Equal(ChamberStatus.Burned, (await service.BurnChamberAsync(chamber.ChamberId, "done", Alice))!.Status);

        Assert.Empty(kasm.Live);
        Assert.Empty(docker.Containers);
    }

    [Fact]
    public async Task ExpiredChamberOfTheOtherProduct_IsStillEnded()
    {
        await using var store = await StoreAsync();
        var (kasm, docker) = (new FakeKasm(), new FakeDocker());
        using var before = Kasm(store, kasm);
        using var neko = Neko(store, docker);
        await store.SaveChamberAsync((await Launch(before, Alice)) with { ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(-1) });

        Assert.Equal(1, await new ChamberOrchestrators(neko, before, store).ReapExpiredChambersAsync());

        Assert.Empty(kasm.Live);
    }

    [Fact]
    public async Task PasswordOfAContainer_IsKnownAfterARestartAndARelease()
    {
        await using var store = await StoreAsync();
        var docker = new FakeDocker();
        using var before = Neko(store, docker);
        var chamber = await before.LaunchChamberAsync("CASE-1", null, null, NekoBrowserProfile.Firefox, 15, Alice);
        var password = await before.GetRoomPasswordAsync(chamber);
        await before.QuarantineChamberAsync(chamber.ChamberId, "hold", Admin);
        await before.ReleaseChamberAsync(chamber.ChamberId, "clear", Admin);
        using var after = Neko(store, docker);

        Assert.InRange(password!.Length, 20, 64);
        Assert.Equal(password, await after.GetRoomPasswordAsync(chamber));
        Assert.DoesNotContain(password, JsonSerializer.Serialize(await store.GetChamberAsync(chamber.ChamberId), NineLivesJsonContext.Default.DetonationChamber));
    }

    /// <summary>Neko asks for a name and a password, which nobody was told.</summary>
    [Fact]
    public async Task LinkToAContainer_SignsTheAnalystIn()
    {
        var docker = new FakeDocker();
        await using var factory = new Factory(docker.HandleAsync, TimeSpan.FromSeconds(5), isKasm: false);
        using var alice = await SignInAsync(factory, NineLivesRoles.DetonationOperator);
        using var launched = await alice.PostAsJsonAsync("/api/v1/chambers/launch", new LaunchChamberRequest("CASE-ADHOC", null, null), NineLivesJsonContext.Default.LaunchChamberRequest);
        var chamber = (await launched.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber))!;

        using var response = await alice.PostAsync($"/api/v1/chambers/{chamber.ChamberId}/token", null);
        var access = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ChamberAccessTokenResponse))!;

        Assert.EndsWith($"&usr=DetonationOperator&pwd={access.RoomPassword}", access.AccessUrl);
        Assert.InRange(access.RoomPassword!.Length, 20, 64);
        Assert.DoesNotContain("pwd=", access.CleanAccessUrl);
    }

    [Fact]
    public async Task HoldWhoseAnswerWasLost_GetsANewLinkWhenItIsReleased()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm();
        using var service = Kasm(store, kasm, TimeSpan.FromSeconds(1));
        var chamber = await Launch(service, Alice);
        kasm.Hang = true;
        Assert.NotNull((await service.QuarantineChamberAsync(chamber.ChamberId, "hold", Admin))!.QuarantineWarning);
        await Assert.ThrowsAsync<UpstreamServiceException>(() => service.ReleaseChamberAsync(chamber.ChamberId, "clear", Admin));
        Assert.Equal(ChamberStatus.Quarantined, (await store.GetChamberAsync(chamber.ChamberId))!.Status);

        kasm.Hang = false;
        var released = await service.ReleaseChamberAsync(chamber.ChamberId, "clear", Admin);

        Assert.EndsWith($"/token-{kasm.StatusCalls}", released!.AccessUrl);
    }

    // ---------------------------------------------------------------- Many analysts

    [Fact]
    public async Task SlowKasm_DoesNotLetLaunchesWaitForEachOther()
    {
        await using var store = await StoreAsync();
        using var service = Kasm(store, new FakeKasm { RequestDelay = Timeout.InfiniteTimeSpan }, TimeSpan.FromSeconds(2));
        var clock = Stopwatch.StartNew();

        await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => Record.ExceptionAsync(() => Launch(service, Alice))));

        // One after another, they would take 10 seconds
        Assert.InRange(clock.Elapsed.TotalSeconds, 1.5, 8);
    }

    [Fact]
    public async Task ManyLaunchesAtOnce_KeepTheLimit()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm { RequestDelay = TimeSpan.FromMilliseconds(20) };
        using var service = Kasm(store, kasm);

        var errors = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(() => Record.ExceptionAsync(() => Launch(service, Alice)))));

        Assert.Equal((5, 15), (kasm.Live.Count, errors.Count(e => e?.Message.StartsWith("All 5 places are taken: ", StringComparison.Ordinal) == true)));
    }

    [Fact]
    public async Task ImageThatIsEnabledAfterwards_IsFoundAtOnce()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm { Images = """{"images":[]}""" };
        using var service = Kasm(store, kasm, imageId: string.Empty);
        await Assert.ThrowsAsync<InvalidOperationException>(() => Launch(service, Alice));
        Assert.Empty(await store.ListChambersAsync());

        kasm.Images = """{"images":[{"image_id":"img-1","friendly_name":"Firefox","name":"kasmweb/firefox","enabled":true}]}""";

        Assert.Equal(ChamberStatus.Running, (await Launch(service, Alice)).Status);
    }

    // ---------------------------------------------------------------- Helpers

    private static async Task<IReadOnlyList<AuditEntry>> LedgerAsync(SqliteAuditAndCaseStore store) => await store.GetAuditEntriesAsync(200, 0);

    private static async Task<DetonationChamber> FirstChamberAsync(SqliteAuditAndCaseStore store)
    {
        for (var clock = Stopwatch.StartNew(); clock.Elapsed < TimeSpan.FromSeconds(20); await Task.Delay(5))
        {
            if ((await store.ListChambersAsync()).FirstOrDefault() is { } chamber)
            {
                return chamber;
            }
        }

        throw new TimeoutException("No chamber was stored.");
    }

    private static Task<DetonationChamber> Launch(ChamberOrchestrator service, AuditActor actor) =>
        service.LaunchChamberAsync("CASE-1", "https://1.1.1.1/", null, NekoBrowserProfile.Firefox, 15, actor);

    /// <summary>The reaper has made its list, and waits for others to end. An administrator quarantines one of the list meanwhile.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task QuarantineWhileTheReaperIsBusy_KeepsTheEvidence(bool releaseAfterRoleChange)
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm();
        using var service = Kasm(store, kasm);
        for (var i = 0; i < 5; i++)
        {
            var chamber = await Launch(service, Alice);
            if (!releaseAfterRoleChange)
            {
                await store.SaveChamberAsync(chamber with { ExpiresAtUtc = DateTimeOffset.UtcNow.AddSeconds(-1) });
            }
        }

        if (releaseAfterRoleChange)
        {
            await store.RecordSessionsEndedAsync(Alice.Name, DateTimeOffset.UtcNow, endOwned: true);
            Assert.Equal(5, (await store.WorkspacesToEndAsync(default)).Count);
        }
        kasm.Hang = true;
        using var stop = new CancellationTokenSource();
        var reaping = service.ReapExpiredChambersAsync(stop.Token);
        DetonationChamber? waiting = null;
        while (waiting is null)
        {
            await Task.Delay(5);
            var chambers = await store.ListChambersAsync(activeOnly: true);
            waiting = chambers.Count(c => c.Status == ChamberStatus.Terminating) == 4 ? chambers.Single(c => c.Status == ChamberStatus.Running) : null;
        }

        kasm.Hang = false;
        var held = (await service.QuarantineChamberAsync(waiting.ChamberId, "evidence", Admin))!;
        if (releaseAfterRoleChange)
        {
            await service.ReleaseChamberAsync(waiting.ChamberId, "review completed", Admin);
            Assert.DoesNotContain(waiting.ChamberId, await store.WorkspacesToEndAsync(default));
        }
        kasm.Release();
        await reaping;

        Assert.True(held.ExpiresAtUtc > DateTimeOffset.UtcNow.AddHours(23));
        Assert.Equal(releaseAfterRoleChange ? ChamberStatus.Running : ChamberStatus.Quarantined,
            (await store.GetChamberAsync(waiting.ChamberId))!.Status);
        Assert.Equal([waiting.ContainerId], kasm.Live);
    }

    [Fact]
    public async Task BurnedAndTerminatedChambers_DoNotKeepAccessUrlsInStore()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm();
        using var service = Kasm(store, kasm);

        var burned = await Launch(service, Alice);
        Assert.Contains("/#/connect/kasm/", burned.AccessUrl);
        var linkedCase = new InvestigationCase(
            burned.CaseId, "Case", "Manual", null, null, null, null, null,
            "Medium", CaseStatus.Open, "alice@corp.local",
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 0, ThreatVerdict.Unknown,
            string.Empty, [], [], [], null, []).WithChamber(burned);
        Assert.Equal(string.Empty, Assert.Single(linkedCase.Chambers).AccessUrl);

        await service.BurnChamberAsync(burned.ChamberId, "done", Alice);
        Assert.Equal(string.Empty, (await store.GetChamberAsync(burned.ChamberId))!.AccessUrl);

        var terminating = await Launch(service, Alice);
        Assert.Contains("/#/connect/kasm/", terminating.AccessUrl);
        kasm.DestroyAnswer = () => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        await Assert.ThrowsAsync<UpstreamServiceException>(() => service.BurnChamberAsync(terminating.ChamberId, "outage", Alice));
        var storedTerminating = (await store.GetChamberAsync(terminating.ChamberId))!;
        Assert.Equal(ChamberStatus.Terminating, storedTerminating.Status);
        Assert.Equal(string.Empty, storedTerminating.AccessUrl);
        kasm.DestroyAnswer = null;

        var terminated = await Launch(service, Alice);
        Assert.Contains("/#/connect/kasm/", terminated.AccessUrl);
        await service.QuarantineChamberAsync(terminated.ChamberId, "cut off", Admin, terminateUpstreamSession: true);
        Assert.Equal(string.Empty, (await store.GetChamberAsync(terminated.ChamberId))!.AccessUrl);
    }

    [Fact]
    public async Task ChamberReaperService_SweepsImmediatelyOnStartup()
    {
        await using var store = await StoreAsync();
        var kasm = new FakeKasm();
        using var orchestrator = Kasm(store, kasm);
        var chamber = await Launch(orchestrator, Alice);
        await store.SaveChamberAsync(chamber with { Status = ChamberStatus.Terminating, BurnReason = "crash recovery" });

        using var reaper = new ChamberReaperService(orchestrator, NullLogger<ChamberReaperService>.Instance);
        await reaper.StartAsync(CancellationToken.None);

        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        DetonationChamber? updated = null;
        while (DateTimeOffset.UtcNow < deadline)
        {
            updated = await store.GetChamberAsync(chamber.ChamberId);
            if (updated?.Status == ChamberStatus.Burned)
            {
                break;
            }

            await Task.Delay(25);
        }

        await reaper.StopAsync(CancellationToken.None);

        Assert.Equal(ChamberStatus.Burned, updated?.Status);
        Assert.Equal(string.Empty, updated?.AccessUrl);
        Assert.Empty(kasm.Live);
    }

    private static async Task<HttpClient> SignInAsync(Factory factory, string role)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var response = await client.PostAsJsonAsync("/api/v1/auth/dev-login", new DevLoginRequest($"{role}@corp.local", null, [role]), NineLivesJsonContext.Default.DevLoginRequest);
        response.EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString))!["token"]);
        return client;
    }

    private static async Task<SqliteAuditAndCaseStore> StoreAsync()
    {
        var store = new SqliteAuditAndCaseStore(
            Options.Create(new StorageOptions { SqliteConnectionString = "Data Source=:memory:", AuditLogExportPath = string.Empty }), new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance);
        await store.InitializeAsync();
        return store;
    }

    private static KasmChamberOrchestrator Kasm(IAuditAndCaseStore store, FakeKasm kasm, TimeSpan? timeout = null, int readyAfterSeconds = 5, bool isDryRun = false, string imageId = "img-firefox") => new(
        new Http(kasm.HandleAsync, timeout),
        Options.Create(new KasmOptions
        {
            BaseUrl = "https://kasm.internal",
            PublicBaseUrl = "https://kasm.corp.example",
            ApiKey = "key",
            ApiKeySecret = "secret",
            FirefoxImageId = imageId,
            PollIntervalMs = 100,
            PollReadyTimeoutSeconds = readyAfterSeconds,
            DryRunMode = isDryRun
        }),
        store, new SsrfGuard(), NullLogger<KasmChamberOrchestrator>.Instance);

    private static NekoChamberOrchestrator Neko(IAuditAndCaseStore store, FakeDocker docker) =>
        new(new Http(docker.HandleAsync, TimeSpan.FromSeconds(1)), Options.Create(new NekoOptions()), store, new SsrfGuard(), NullLogger<NekoChamberOrchestrator>.Instance);

    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    /// <summary>With the time limit of HttpClient itself, as in production.</summary>
    private sealed class Http(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handle, TimeSpan? timeout = null) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new Handler(handle)) { BaseAddress = new Uri("http://upstream.test/"), Timeout = timeout ?? TimeSpan.FromSeconds(45) };

        private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handle) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => handle(request, ct);
        }
    }

    /// <summary>Remembers which sessions run.</summary>
    private sealed class FakeKasm
    {
        private int _sessions;
        private int _statusCalls;
        private int _listCalls;

        public List<string> Live { get; } = [];
        public int StatusCalls => _statusCalls;
        public int ListCalls => _listCalls;
        public string Status { get; set; } = "running";
        public Action? OnStatus { get; set; }
        public HttpStatusCode StatusCode { get; init; } = HttpStatusCode.OK;
        public string Images { get; set; } = "{}";
        public bool Hang { get; set; }
        public TaskCompletionSource WasAskedToHang { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void Release() => _released.SetResult();
        public TimeSpan RequestDelay { get; init; }
        public Func<HttpResponseMessage>? RequestAnswer { get; init; }
        public Func<HttpResponseMessage>? ListAnswer { get; init; }
        public Func<HttpResponseMessage>? DestroyAnswer { get; set; }

        public async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage request, CancellationToken ct)
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
            string Session() => body.RootElement.GetProperty("kasm_id").GetString()!;
            switch (request.RequestUri!.Segments[^1])
            {
                case "get_images":
                    return Json(Images);
                case "get_kasms":
                    Interlocked.Increment(ref _listCalls);
                    lock (Live)
                    {
                        // Kasm writes the same ID with and without dashes
                        return ListAnswer?.Invoke() ?? Json($$"""{"kasms":[{{string.Join(',', Live.Select(id => $$"""{"kasm_id":"{{id.Replace("-", "")}}","operational_status":"running"}"""))}}]}""");
                    }

                case "request_kasm":
                    var id = $"kasm-{Interlocked.Increment(ref _sessions)}";
                    lock (Live)
                    {
                        Live.Add(id);
                    }

                    if (RequestDelay != TimeSpan.Zero)
                    {
                        await Task.Delay(RequestDelay, ct);
                    }

                    return RequestAnswer?.Invoke() ?? Json($$"""{"kasm_id":"{{id}}","user_id":"u","session_token":"token-0","kasm_url":"/#/connect/kasm/{{id}}/u/token-0"}""");
                case "get_kasm_status":
                    var call = Interlocked.Increment(ref _statusCalls);
                    await HangAsync(ct);
                    lock (Live)
                    {
                        if (!Live.Contains(Session()))
                        {
                            return Json("""{"error_message":"Invalid kasm_id"}""");
                        }
                    }

                    OnStatus?.Invoke();
                    return Json($$"""{"operational_status":"{{Status}}","kasm_url":"/#/connect/kasm/{{Session()}}/u/token-{{call}}"}""", StatusCode);
                case "destroy_kasm":
                    await HangAsync(ct);
                    if (DestroyAnswer is { } destroyAnswer)
                    {
                        return destroyAnswer();
                    }

                    lock (Live)
                    {
                        Live.Remove(Session());
                    }

                    return Json("{}");
                default:
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
            }
        }

        private async Task HangAsync(CancellationToken ct)
        {
            if (Hang)
            {
                WasAskedToHang.TrySetResult();
                await _released.Task.WaitAsync(ct);
            }
        }
    }

    /// <summary>Docker as far as it is used here. Like the real one, it knows a container by its ID and its name, and refuses to start one whose port is taken.</summary>
    private sealed class FakeDocker
    {
        private readonly Dictionary<string, (string Name, string Spec, string State)> _containers = [];
        private int _created;

        public string[] HangOn { get; set; } = [];

        public IEnumerable<string> Containers => _containers.Keys;

        public void Add(string id, string chamberId, DateTimeOffset expires) =>
            _containers[id] = ($"ninelives-{chamberId}", $$$$"""{"Labels":{"ninelives.managed":"true","ninelives.chamber_id":"{{{{chamberId}}}}","ninelives.expires_at":"{{{{expires:O}}}}"},"Env":[],"HostConfig":{"PortBindings":{}}}""", "running");

        public async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var segments = request.RequestUri!.AbsolutePath.Trim('/').Split('/');
            var action = request.Method == HttpMethod.Delete ? "DELETE" : segments[^1];
            var answer = Act(action, segments, request.RequestUri.Query, request.Content is null ? null : await request.Content.ReadAsStringAsync(ct));
            if (HangOn.Contains(action))
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            }

            return answer;
        }

        private HttpResponseMessage Act(string action, string[] segments, string query, string? body)
        {
            if (action == "create")
            {
                var id = $"container-{++_created}";
                _containers[id] = (query.Split("name=")[1], body!, "created");
                return Json($$"""{"Id":"{{id}}"}""", HttpStatusCode.Created);
            }

            if (segments is [_, "containers", "json"])
            {
                return Json($"[{string.Join(',', _containers.Select(c => $$"""{"Id":"{{c.Key}}","Labels":{{Read(c.Value.Spec, "Labels")}}}"""))}]");
            }

            var container = _containers.Where(c => c.Key == segments[2] || c.Value.Name == segments[2]).Select(c => c.Key).SingleOrDefault();
            if (container is null)
            {
                return Json("""{"message":"No such container"}""", HttpStatusCode.NotFound);
            }

            var known = _containers[container];
            switch (action)
            {
                case "DELETE":
                    if (!HangOn.Contains("DELETE"))
                    {
                        _containers.Remove(container);
                    }

                    return new HttpResponseMessage(HttpStatusCode.NoContent);
                case "start":
                    if (_containers.Any(c => c.Key != container && c.Value.State != "created" && Ports(c.Value.Spec).Intersect(Ports(known.Spec)).Any()))
                    {
                        return Json("""{"message":"port is already allocated"}""", HttpStatusCode.InternalServerError);
                    }

                    _containers[container] = known with { State = "running" };
                    return new HttpResponseMessage(HttpStatusCode.NoContent);
                case "pause" or "unpause":
                    _containers[container] = known with { State = action == "pause" ? "paused" : "running" };
                    return new HttpResponseMessage(HttpStatusCode.NoContent);
                default:
                    return Json($$$"""{"Config":{"Env":{{{Read(known.Spec, "Env")}}}},"NetworkSettings":{"IPAddress":"10.219.3.5"}}""");
            }
        }

        private static string Read(string spec, string name)
        {
            using var document = JsonDocument.Parse(spec);
            return document.RootElement.GetProperty(name).GetRawText();
        }

        private static List<string> Ports(string spec)
        {
            using var document = JsonDocument.Parse(spec);
            return [.. document.RootElement.GetProperty("HostConfig").GetProperty("PortBindings").EnumerateObject().Select(p => p.Name)];
        }
    }

    private sealed class Factory(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> product, TimeSpan timeout, bool isKasm = true) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = "Data Source=:memory:",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Kasm:Enabled"] = isKasm ? "true" : "false",
                ["Neko:AllowUnverifiedFirewall"] = isKasm ? "false" : "true",
                ["Kasm:ApiKey"] = "key",
                ["Kasm:ApiKeySecret"] = "secret",
                ["Kasm:FirefoxImageId"] = "img-firefox",
                ["Kasm:PublicBaseUrl"] = "https://kasm.corp.example",
                ["Kasm:PollIntervalMs"] = "100",
                ["Cyberbro:Enabled"] = "false",
                ["Security:EnableDevBootstrapAuth"] = "true",
                ["Security:RateLimitRequestsPerMinute"] = "1000"
            }));
            builder.ConfigureTestServices(services => services.AddSingleton<IHttpClientFactory>(new Http(product, timeout)));
        }
    }
}
