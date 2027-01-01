using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Api;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Neko;
using NineLives.Orchestrator.Persistence;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// Verifies sandbox containment controls: End Sessions cutting off open chamber tabs &amp; tokens,
/// and start-up / on-demand verification of Neko chamber host firewall rules.
/// </summary>
public sealed class SandboxIsolationTests
{
    [Fact]
    public async Task EndSessions_BurnsActiveChambersLaunchedOrOpenedByPerson_AndRevokesChamberTokens()
    {
        await using var factory = new SandboxApiFactory();
        using var lee = await SignInAsync(factory, "lee@corp.local", NineLivesRoles.DetonationOperator);
        using var ana = await SignInAsync(factory, "ana@corp.local", NineLivesRoles.DetonationOperator);
        using var admin = await SignInAsync(factory, "admin@corp.local", NineLivesRoles.PlatformAdmin);

        // Chamber 1: launched by lee
        var ch1 = await LaunchChamberAsync(lee);
        // Chamber 2: launched by ana, opened by lee via /token
        var ch2 = await LaunchChamberAsync(ana);
        var ch2Token = await IssueChamberTokenAsync(lee, ch2.ChamberId);
        // Chamber 3: launched by ana, NOT opened by lee
        var ch3 = await LaunchChamberAsync(ana);
        // Chamber 4: launched by lee, already quarantined by admin (forensic hold must not be destroyed)
        var ch4 = await LaunchChamberAsync(lee);
        (await admin.PostAsJsonAsync(
            $"/api/v1/chambers/{ch4.ChamberId}/quarantine",
            new QuarantineChamberRequest("Hold for forensic review"),
            NineLivesJsonContext.Default.QuarantineChamberRequest)).EnsureSuccessStatusCode();

        var ch1Token = await IssueChamberTokenAsync(lee, ch1.ChamberId);

        // Also forge a valid chamber token for lee against ch3 (simulating a previously issued token)
        var tokenService = factory.Services.GetRequiredService<ISessionTokenService>();
        var leeCh3Token = tokenService.IssueChamberAccessToken(ch3.ChamberId, "lee@corp.local", DateTimeOffset.UtcNow.AddMinutes(5));

        using var anon = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        Assert.Equal(HttpStatusCode.OK, (await anon.GetAsync($"/api/v1/chambers/{ch1.ChamberId}/authorize?token={Uri.EscapeDataString(ch1Token)}")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await anon.GetAsync($"/api/v1/chambers/{ch2.ChamberId}/authorize?token={Uri.EscapeDataString(ch2Token)}")).StatusCode);

        // Admin ends lee's sessions
        using var endResponse = await admin.PostAsJsonAsync(
            "/api/v1/sessions/end",
            new EndSessionsRequest("LEE@corp.local"),
            NineLivesJsonContext.Default.EndSessionsRequest);
        Assert.Equal(HttpStatusCode.OK, endResponse.StatusCode);
        var endResult = (await endResponse.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.EndSessionsResult))!;
        Assert.Equal(1, endResult.Ended);
        Assert.Equal(2, endResult.ChambersEnded);
        Assert.Equal(0, endResult.ChambersFailed);

        // Chambers 1 and 2 are burned; chamber 3 stays running; chamber 4 stays quarantined
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        Assert.Equal(ChamberStatus.Burned, (await store.GetChamberAsync(ch1.ChamberId))!.Status);
        Assert.Equal(ChamberStatus.Burned, (await store.GetChamberAsync(ch2.ChamberId))!.Status);
        Assert.Equal(ChamberStatus.Running, (await store.GetChamberAsync(ch3.ChamberId))!.Status);
        Assert.Equal(ChamberStatus.Quarantined, (await store.GetChamberAsync(ch4.ChamberId))!.Status);

        // Chamber authorize now rejects lee's old tokens before checking chamber status (uniform 401 SessionEnded, no status oracle)
        Assert.Equal(HttpStatusCode.Unauthorized, (await anon.GetAsync($"/api/v1/chambers/{ch1.ChamberId}/authorize?token={Uri.EscapeDataString(ch1Token)}")).StatusCode);
        using var ch3Auth = await anon.GetAsync($"/api/v1/chambers/{ch3.ChamberId}/authorize?token={Uri.EscapeDataString(leeCh3Token)}");
        Assert.Equal(HttpStatusCode.Unauthorized, ch3Auth.StatusCode);
        Assert.Contains("SessionEnded", await ch3Auth.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // Ana's session and chamber 3 are completely unaffected
        var anaToken = await IssueChamberTokenAsync(ana, ch3.ChamberId);
        Assert.Equal(HttpStatusCode.OK, (await anon.GetAsync($"/api/v1/chambers/{ch3.ChamberId}/authorize?token={Uri.EscapeDataString(anaToken)}")).StatusCode);

        // Audit entry records both sessions and chambers ended
        var audit = await store.GetAuditEntriesAsync(10);
        var sessionEnd = Assert.Single(audit, e => e.Action == "session.end");
        Assert.Contains("\"chambersEnded\":\"2\"", sessionEnd.DetailsJson, StringComparison.Ordinal);
        Assert.Contains(ch1.ChamberId, sessionEnd.DetailsJson, StringComparison.Ordinal);
        Assert.Contains(ch2.ChamberId, sessionEnd.DetailsJson, StringComparison.Ordinal);

        // If lee signs in again afterwards, a freshly issued chamber token works cleanly
        using var leeAgain = await SignInAsync(factory, "lee@corp.local", NineLivesRoles.DetonationOperator);
        var ch5 = await LaunchChamberAsync(leeAgain);
        var ch5Token = await IssueChamberTokenAsync(leeAgain, ch5.ChamberId);
        Assert.Equal(HttpStatusCode.OK, (await anon.GetAsync($"/api/v1/chambers/{ch5.ChamberId}/authorize?token={Uri.EscapeDataString(ch5Token)}")).StatusCode);
    }

    [Fact]
    public async Task EndSessions_CutsOffChamberOpenedDirectlyViaAuthorizeWithoutTokenEndpoint()
    {
        await using var factory = new SandboxApiFactory();
        using var ana = await SignInAsync(factory, "ana@corp.local", NineLivesRoles.DetonationOperator);
        using var lee = await SignInAsync(factory, "lee@corp.local", NineLivesRoles.DetonationOperator);
        using var admin = await SignInAsync(factory, "admin@corp.local", NineLivesRoles.PlatformAdmin);

        var chamber = await LaunchChamberAsync(ana);

        // Lee enters the chamber directly via forward_auth using their session bearer token (without calling /token)
        Assert.Equal(HttpStatusCode.OK, (await lee.GetAsync($"/api/v1/chambers/{chamber.ChamberId}/authorize")).StatusCode);

        // Ending lee's sessions discovers lee in OpenedBy and destroys the chamber
        using var endResponse = await admin.PostAsJsonAsync(
            "/api/v1/sessions/end",
            new EndSessionsRequest("lee@corp.local"),
            NineLivesJsonContext.Default.EndSessionsRequest);
        Assert.Equal(HttpStatusCode.OK, endResponse.StatusCode);
        var result = (await endResponse.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.EndSessionsResult))!;
        Assert.Equal(1, result.ChambersEnded);

        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        Assert.Equal(ChamberStatus.Burned, (await store.GetChamberAsync(chamber.ChamberId))!.Status);
    }

    [Fact]
    public async Task EndSessionsByAddressDestroysTheWorkspaceAfterTheSessionDisappears()
    {
        var docker = new FakeDockerFirewallHost { ProbeExitCode = NekoFirewallChecker.ExitCodeOk };
        await using var factory = new NekoFirewallApiFactory(docker);
        using var lee = await SignInAsync(factory, "lee@corp.local", NineLivesRoles.DetonationOperator);
        using var admin = await SignInAsync(factory, "admin@corp.local", NineLivesRoles.PlatformAdmin);
        var chamber = await LaunchChamberAsync(lee);
        var token = await IssueChamberTokenAsync(lee, chamber.ChamberId);
        (await lee.PostAsync("/api/v1/auth/logout", null)).EnsureSuccessStatusCode();
        Assert.DoesNotContain("ctr-1", docker.RemovedContainers);

        using var end = await admin.PostAsJsonAsync("/api/v1/sessions/end",
            new EndSessionsRequest("LEE@corp.local"), NineLivesJsonContext.Default.EndSessionsRequest);
        var result = (await end.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.EndSessionsResult))!;
        Assert.Equal((0, 1), (result.Ended, result.ChambersEnded));
        Assert.Contains("ctr-1", docker.RemovedContainers);
        using var link = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        link.DefaultRequestHeaders.Add("X-NineLives-Chamber-Token", token);
        Assert.Equal(HttpStatusCode.Unauthorized, (await link.GetAsync($"/api/v1/chambers/{chamber.ChamberId}/authorize")).StatusCode);
    }

    [Fact]
    public async Task CutoffBeforeWorkspaceIsStoredNeverStartsTheProvider()
    {
        var docker = new FakeDockerFirewallHost { ProbeExitCode = NekoFirewallChecker.ExitCodeOk };
        await using var factory = new NekoFirewallApiFactory(docker);
        var sessions = factory.Services.GetRequiredService<ISessionRevocationStore>();
        var user = new AuthenticatedPrincipal("lee", "Lee", "lee@corp.local", [NineLivesRoles.DetonationOperator],
            "SAML2", "during-launch", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(1));
        await sessions.RememberSessionAsync(user, "127.0.0.1");
        await sessions.RecordSessionsEndedAsync(user.Email, DateTimeOffset.UtcNow);
        var chambers = factory.Services.GetRequiredService<INekoChamberOrchestrator>();
        await Assert.ThrowsAsync<InvalidOperationException>(() => chambers.LaunchChamberAsync(DetonationChamber.WithoutCase,
            null, null, NekoBrowserProfile.Firefox, 15, AuditActor.ForLaunch(user, "127.0.0.1")));
        Assert.Equal(0, docker.ChamberContainersCreated);
        Assert.Empty(await factory.Services.GetRequiredService<IAuditAndCaseStore>().ListChambersAsync(true));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CutoffWhileTheProviderStartsAWorkspaceRecordsFailureEvenWhenCleanupFails(bool failDestroy)
    {
        var docker = new FakeDockerFirewallHost { ProbeExitCode = NekoFirewallChecker.ExitCodeOk, FailDestroy = failDestroy };
        await using var factory = new NekoFirewallApiFactory(docker);
        using var lee = await SignInAsync(factory, "lee@corp.local", NineLivesRoles.DetonationOperator);
        var sessions = factory.Services.GetRequiredService<ISessionRevocationStore>();
        docker.DuringStart = () => sessions.RecordSessionsEndedAsync("lee@corp.local", DateTimeOffset.UtcNow).GetAwaiter().GetResult();
        using var launch = await lee.PostAsJsonAsync("/api/v1/chambers/launch",
            new LaunchChamberRequest(DetonationChamber.WithoutCase, null, null), NineLivesJsonContext.Default.LaunchChamberRequest);
        Assert.Equal(failDestroy ? HttpStatusCode.BadGateway : HttpStatusCode.BadRequest, launch.StatusCode);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var entry = Assert.Single(await store.GetAuditEntriesAsync(20), e => e.Action == "chamber.launch");
        Assert.Equal("Failed", entry.Outcome);
        Assert.Equal(failDestroy ? ChamberStatus.Terminating : ChamberStatus.Burned,
            (await store.GetChamberAsync(entry.ResourceId))!.Status);
        if (!failDestroy) Assert.Contains("ctr-1", docker.RemovedContainers);
    }

    [Fact]
    public async Task EndSessions_WhenUpstreamDestroyFails_StillRevokesSessionsAndReportsChambersFailed()
    {
        var docker = new FakeDockerFirewallHost { ProbeExitCode = NekoFirewallChecker.ExitCodeOk, FailDestroy = true };
        await using var factory = new NekoFirewallApiFactory(docker);
        using var lee = await SignInAsync(factory, "lee@corp.local", NineLivesRoles.DetonationOperator);
        using var admin = await SignInAsync(factory, "admin@corp.local", NineLivesRoles.PlatformAdmin);

        var chamber = await LaunchChamberAsync(lee);

        using var endResponse = await admin.PostAsJsonAsync(
            "/api/v1/sessions/end",
            new EndSessionsRequest("lee@corp.local"),
            NineLivesJsonContext.Default.EndSessionsRequest);
        Assert.Equal(HttpStatusCode.OK, endResponse.StatusCode);
        var result = (await endResponse.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.EndSessionsResult))!;
        Assert.Equal((1, 0, 1), (result.Ended, result.ChambersEnded, result.ChambersFailed));

        // Lee's session is still revoked and the chamber is locked as Terminating while the reaper retries
        Assert.Equal(HttpStatusCode.Unauthorized, (await lee.GetAsync("/api/v1/cases/queue")).StatusCode);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        Assert.Equal(ChamberStatus.Terminating, (await store.GetChamberAsync(chamber.ChamberId))!.Status);
        var sessionEnd = Assert.Single(await store.GetAuditEntriesAsync(10), e => e.Action == "session.end");
        Assert.Equal("Degraded", sessionEnd.Outcome);
        Assert.Contains("\"chambersFailed\":\"1\"", sessionEnd.DetailsJson, StringComparison.Ordinal);

        await store.SaveChamberAsync(chamber with
        {
            ChamberId = "held",
            Status = ChamberStatus.Quarantined,
            QuarantineWarning = "Provider did not confirm hold",
            UpstreamTerminated = false
        });
        var pending = (await store.UnconfirmedChambersAsync(default)).Items;
        Assert.Equal(2, pending.Count);
        Assert.Contains(pending, x => x.ChamberId == "held" && x.Status == "Quarantined");
        var first = Assert.Single(pending, x => x.ChamberId == chamber.ChamberId);
        Assert.Equal(("Docker", "Terminating", 1), (first.Provider, first.Status, first.EndFailures));
        Assert.NotNull(first.SinceUtc);
        Assert.False(await store.ConfirmChamberEndAsync(chamber.ChamberId, "INC-9", AuditActor.System("test")));
        var reaper = factory.Services.GetRequiredService<INekoChamberOrchestrator>();
        await reaper.ReapExpiredChambersAsync();
        var again = Assert.Single((await store.UnconfirmedChambersAsync(default)).Items, x => x.ChamberId == first.ChamberId);
        Assert.Equal((first.SinceUtc, 2), (again.SinceUtc, again.EndFailures));

        using var retry = await admin.PostAsJsonAsync("/api/v1/sessions/end",
            new EndSessionsRequest("lee@corp.local"), NineLivesJsonContext.Default.EndSessionsRequest);
        var repeated = (await retry.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.EndSessionsResult))!;
        Assert.Equal((0, 2), (repeated.Ended, repeated.ChambersFailed));
        Assert.Contains("held", repeated.Unconfirmed);
        Assert.Contains(chamber.ChamberId, repeated.Unconfirmed);
        Assert.Equal("Degraded", (await store.GetAuditEntriesAsync(10)).First(e => e.Action == "session.end").Outcome);
        docker.FailDestroy = false;
        await reaper.ReapExpiredChambersAsync();
        Assert.DoesNotContain((await store.UnconfirmedChambersAsync(default)).Items, x => x.ChamberId == first.ChamberId);
    }

    [Theory]
    [InlineData(NekoFirewallChecker.ExitCodeOk, null)]
    [InlineData(NekoFirewallChecker.ExitCodeMissingEgressRule, "DOCKER-USER")]
    [InlineData(NekoFirewallChecker.ExitCodeMissingHostRule, "INPUT")]
    [InlineData(NekoFirewallChecker.ExitCodeMissingBothRules, "INPUT and DOCKER-USER")]
    [InlineData(2, "probe exited with code 2")]
    public void NekoFirewallChecker_DescribesEachExitCodeClearly(int exitCode, string? expectedFragment)
    {
        var warning = NekoFirewallChecker.DescribeExitCode(exitCode, "br-abcdef123456");

        if (expectedFragment is null)
        {
            Assert.Null(warning);
        }
        else
        {
            Assert.NotNull(warning);
            Assert.Contains("br-abcdef123456", warning, StringComparison.Ordinal);
            Assert.Contains(expectedFragment, warning, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void NekoFirewallChecker_BuildProbeSpec_IsHardenedAndHasNoProxy()
    {
        var spec = NekoFirewallChecker.BuildProbeSpec(
            "ghcr.io/m1k1o/neko/firefox:latest",
            "ninelives_detonation_net",
            "10.219.3.1",
            checkEgress: true,
            DateTimeOffset.UtcNow.AddMinutes(2));

        Assert.Equal("ghcr.io/m1k1o/neko/firefox:latest", spec.Image);
        Assert.Equal(["ALL"], spec.HostConfig.CapDrop);
        Assert.Contains("no-new-privileges:true", spec.HostConfig.SecurityOpt);
        Assert.True(spec.HostConfig.ReadonlyRootfs);
        Assert.Equal(64L * 1024 * 1024, spec.HostConfig.Memory);
        Assert.Equal(64, spec.HostConfig.PidsLimit);
        Assert.Equal("ninelives_detonation_net", spec.HostConfig.NetworkMode);
        Assert.Equal(["127.0.0.1"], spec.HostConfig.Dns);
        Assert.Contains("NL_CHECK_EGRESS=1", spec.Env);
        Assert.Contains("NL_GATEWAY=10.219.3.1", spec.Env);
        Assert.DoesNotContain(spec.Env, e => e.Contains("PROXY", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("true", spec.Labels["ninelives.firewall_probe"]);
        Assert.DoesNotContain("ninelives.chamber_id", spec.Labels.Keys);
    }

    [Fact]
    public async Task NekoFirewallChecker_WarnsWhenDockerReportsNoGateway()
    {
        var docker = new FakeDockerFirewallHost { OmitGateway = true };
        var checker = new NekoFirewallChecker(
            new SingleClientFactory(docker.Handle),
            Options.Create(new KasmOptions { Enabled = false }),
            Options.Create(new NekoOptions { DryRunMode = false, DockerApiBaseUrl = "http://docker-proxy:2375", NetworkName = "ninelives_detonation_net" }),
            NullLogger<NekoFirewallChecker>.Instance);

        var warning = await checker.CheckAsync();

        Assert.NotNull(warning);
        Assert.Contains("gateway", warning, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task StaleChamberCookie_AfterEndSessionsAndReSignIn_ClearsCookieAndAuthorizesFreshSession()
    {
        await using var factory = new SandboxApiFactory();
        using var lee = await SignInAsync(factory, "lee@corp.local", NineLivesRoles.DetonationOperator);
        using var admin = await SignInAsync(factory, "admin@corp.local", NineLivesRoles.PlatformAdmin);

        var chamber = await LaunchChamberAsync(lee);
        var staleToken = await IssueChamberTokenAsync(lee, chamber.ChamberId);

        // Admin quarantines chamber (so End Sessions preserves it), ends lee's sessions, then releases it
        (await admin.PostAsJsonAsync(
            $"/api/v1/chambers/{chamber.ChamberId}/quarantine",
            new QuarantineChamberRequest("Hold"),
            NineLivesJsonContext.Default.QuarantineChamberRequest)).EnsureSuccessStatusCode();
        (await admin.PostAsJsonAsync(
            "/api/v1/sessions/end",
            new EndSessionsRequest("lee@corp.local"),
            NineLivesJsonContext.Default.EndSessionsRequest)).EnsureSuccessStatusCode();
        (await admin.PostAsJsonAsync(
            $"/api/v1/chambers/{chamber.ChamberId}/release",
            new ReleaseChamberRequest("Cleared"),
            NineLivesJsonContext.Default.ReleaseChamberRequest)).EnsureSuccessStatusCode();

        // Lee signs in again cleanly, but the browser still sends the old chamber cookie
        using var leeFresh = await SignInAsync(factory, "lee@corp.local", NineLivesRoles.DetonationOperator);
        using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/chambers/{chamber.ChamberId}/authorize");
        request.Headers.Add("Cookie", $"__Host-ninelives_chamber={staleToken}");
        using var response = await leeFresh.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task NekoFirewallChecker_SkipsWhenKasmEnabledOrNekoDryRun()
    {
        var calls = 0;
        var factory = new SingleClientFactory(_ =>
        {
            calls++;
            return new HttpResponseMessage(HttpStatusCode.InternalServerError);
        });

        var kasmEnabled = new NekoFirewallChecker(
            factory,
            Options.Create(new KasmOptions { Enabled = true }),
            Options.Create(new NekoOptions { DryRunMode = false }),
            NullLogger<NekoFirewallChecker>.Instance);
        var nekoDryRun = new NekoFirewallChecker(
            factory,
            Options.Create(new KasmOptions { Enabled = false }),
            Options.Create(new NekoOptions { DryRunMode = true }),
            NullLogger<NekoFirewallChecker>.Instance);

        Assert.False(kasmEnabled.IsApplicable);
        Assert.False(nekoDryRun.IsApplicable);
        Assert.Null(await kasmEnabled.CheckAsync());
        Assert.Null(await nekoDryRun.CheckAsync());
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task NekoFirewallChecker_FallsBackToSecondImageAndAlwaysRemovesProbeContainer()
    {
        var docker = new FakeDockerFirewallHost
        {
            MissingImages = { "ghcr.io/m1k1o/neko/firefox:latest" },
            ProbeExitCode = NekoFirewallChecker.ExitCodeMissingEgressRule
        };
        var checker = new NekoFirewallChecker(
            new SingleClientFactory(docker.Handle),
            Options.Create(new KasmOptions { Enabled = false }),
            Options.Create(new NekoOptions
            {
                DryRunMode = false,
                DockerApiBaseUrl = "http://docker-proxy:2375",
                NetworkName = "ninelives_detonation_net",
                FirefoxImage = "ghcr.io/m1k1o/neko/firefox:latest",
                ChromiumImage = "ghcr.io/m1k1o/neko/chromium:latest"
            }),
            NullLogger<NekoFirewallChecker>.Instance)
        {
            HostReachabilityProbe = (_, _, _) => Task.FromResult(true)
        };

        var warning = await checker.CheckAsync();

        Assert.NotNull(warning);
        Assert.Contains("DOCKER-USER", warning, StringComparison.Ordinal);
        Assert.Contains("br-1234567890ab", warning, StringComparison.Ordinal);
        Assert.Equal("ghcr.io/m1k1o/neko/chromium:latest", docker.LastCreatedImage);
        Assert.Contains("probe-1", docker.RemovedContainers);
    }

    [Fact]
    public async Task NekoFirewallChecker_UsesCustomBridgeName_ProbesOtherHostGatewaysAndUdp_AndFailsClosedOnAirGap()
    {
        // 1. Custom bridge name (com.docker.network.bridge.name=nl-det0) + other host bridge gateways + UDP egress targets
        var docker = new FakeDockerFirewallHost
        {
            CustomBridgeName = "nl-det0",
            ExtraNetworksJson = """[{"Id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Name":"bridge","Internal":false,"IPAM":{"Config":[{"Subnet":"172.17.0.0/16","Gateway":"172.17.0.1"}]}},{"Id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","Name":"ninelives_frontend_net","Internal":false,"IPAM":{"Config":[{"Subnet":"10.219.1.0/28","Gateway":"10.219.1.1"}]}}]""",
            ProbeExitCode = NekoFirewallChecker.ExitCodeMissingHostRule
        };
        var checker = new NekoFirewallChecker(
            new SingleClientFactory(docker.Handle),
            Options.Create(new KasmOptions { Enabled = false }),
            Options.Create(new NekoOptions { DryRunMode = false, DockerApiBaseUrl = "http://docker-proxy:2375", NetworkName = "ninelives_detonation_net" }),
            NullLogger<NekoFirewallChecker>.Instance)
        {
            HostReachabilityProbe = (ip, port, _) => Task.FromResult(ip == "1.1.1.1" && port == 443),
            GetEnvironmentVariable = _ => null
        };

        var hostWarning = await checker.CheckAsync();
        Assert.NotNull(hostWarning);
        Assert.Contains("nl-det0", hostWarning, StringComparison.Ordinal);
        Assert.DoesNotContain("br-1234567890ab", hostWarning, StringComparison.Ordinal);
        Assert.Contains("NL_HOST_TARGETS=10.219.3.1,172.17.0.1,10.219.1.1", docker.LastCreatedEnv);
        Assert.Contains("NL_EGRESS_TARGETS=1.1.1.1:443,8.8.8.8:443,169.254.169.254:80", docker.LastCreatedEnv);
        Assert.Contains("NL_UDP_TARGETS=1.1.1.1:53,8.8.8.8:53", docker.LastCreatedEnv);

        // 2. Air-gapped host where host itself cannot reach 1.1.1.1/8.8.8.8 (and no proxy/FirewallProbeTarget) MUST fail closed
        docker.ProbeExitCode = NekoFirewallChecker.ExitCodeOk;
        var airGapChecker = new NekoFirewallChecker(
            new SingleClientFactory(docker.Handle),
            Options.Create(new KasmOptions { Enabled = false }),
            Options.Create(new NekoOptions { DryRunMode = false, DockerApiBaseUrl = "http://docker-proxy:2375", NetworkName = "ninelives_detonation_net" }),
            NullLogger<NekoFirewallChecker>.Instance)
        {
            HostReachabilityProbe = (_, _, _) => Task.FromResult(false),
            GetEnvironmentVariable = _ => null
        };

        var airGapWarning = await airGapChecker.CheckAsync();
        Assert.NotNull(airGapWarning);
        Assert.Contains("Neko:FirewallProbeTarget", airGapWarning, StringComparison.Ordinal);
        Assert.Contains("nl-det0", airGapWarning, StringComparison.Ordinal);

        // 3. Air-gapped host WITH Neko:FirewallProbeTarget pointing to an internal reachable host passes when probe exits 0,
        //    and STILL retains public TCP probes (1.1.1.1:443, 8.8.8.8:443) and raw UDP DNS probes (1.1.1.1:53, 8.8.8.8:53)
        var withTarget = new NekoFirewallChecker(
            new SingleClientFactory(docker.Handle),
            Options.Create(new KasmOptions { Enabled = false }),
            Options.Create(new NekoOptions
            {
                DryRunMode = false,
                DockerApiBaseUrl = "http://docker-proxy:2375",
                NetworkName = "ninelives_detonation_net",
                FirewallProbeTarget = "192.168.5.2:53"
            }),
            NullLogger<NekoFirewallChecker>.Instance)
        {
            HostReachabilityProbe = (ip, port, _) => Task.FromResult(ip == "192.168.5.2" && port == 53),
            HostTtl1ReachabilityProbe = (_, _, _) => Task.FromResult(false),
            IsRunningInContainer = () => true,
            GetEnvironmentVariable = _ => null
        };

        Assert.Null(await withTarget.CheckAsync());
        Assert.Contains("NL_EGRESS_TARGETS=192.168.5.2:53,169.254.169.254:80,1.1.1.1:443,8.8.8.8:443", docker.LastCreatedEnv);
        Assert.Contains("NL_UDP_TARGETS=1.1.1.1:53,8.8.8.8:53", docker.LastCreatedEnv);

        // 3b. Docker-host-owned LAN IP (answers TTL=1 from inside a container) MUST be rejected as FirewallProbeTarget
        var hostOwnedTarget = new NekoFirewallChecker(
            new SingleClientFactory(docker.Handle),
            Options.Create(new KasmOptions { Enabled = false }),
            Options.Create(new NekoOptions
            {
                DryRunMode = false,
                DockerApiBaseUrl = "http://docker-proxy:2375",
                NetworkName = "ninelives_detonation_net",
                FirewallProbeTarget = "192.168.5.20:22"
            }),
            NullLogger<NekoFirewallChecker>.Instance)
        {
            HostReachabilityProbe = (ip, port, _) => Task.FromResult(ip == "192.168.5.20" && port == 22),
            HostTtl1ReachabilityProbe = (ip, port, _) => Task.FromResult(ip == "192.168.5.20" && port == 22),
            IsRunningInContainer = () => true,
            GetEnvironmentVariable = _ => null
        };
        var hostOwnedWarning = await hostOwnedTarget.CheckAsync();
        Assert.NotNull(hostOwnedWarning);
        Assert.Contains("TTL=1", hostOwnedWarning, StringComparison.Ordinal);

        // 4. Unreachable or malformed Neko:FirewallProbeTarget fails closed clearly
        var unreachableTarget = new NekoFirewallChecker(
            new SingleClientFactory(docker.Handle),
            Options.Create(new KasmOptions { Enabled = false }),
            Options.Create(new NekoOptions
            {
                DryRunMode = false,
                DockerApiBaseUrl = "http://docker-proxy:2375",
                NetworkName = "ninelives_detonation_net",
                FirewallProbeTarget = "192.168.5.99:3128"
            }),
            NullLogger<NekoFirewallChecker>.Instance)
        {
            HostReachabilityProbe = (_, _, _) => Task.FromResult(false),
            GetEnvironmentVariable = _ => null
        };
        var unreachableWarning = await unreachableTarget.CheckAsync();
        Assert.NotNull(unreachableWarning);
        Assert.Contains("192.168.5.99:3128", unreachableWarning, StringComparison.Ordinal);

        // 5. Corporate host with empty HTTPS_PROXY="" falls through to HTTP_PROXY, uses proxy automatically, AND keeps public TCP + UDP probes
        var proxyChecker = new NekoFirewallChecker(
            new SingleClientFactory(docker.Handle),
            Options.Create(new KasmOptions { Enabled = false }),
            Options.Create(new NekoOptions { DryRunMode = false, DockerApiBaseUrl = "http://docker-proxy:2375", NetworkName = "ninelives_detonation_net" }),
            NullLogger<NekoFirewallChecker>.Instance)
        {
            HostReachabilityProbe = (ip, port, _) => Task.FromResult(ip == "10.0.0.5" && port == 3128),
            HostTtl1ReachabilityProbe = (_, _, _) => Task.FromResult(false),
            IsRunningInContainer = () => true,
            GetEnvironmentVariable = name => name switch { "HTTPS_PROXY" => "", "HTTP_PROXY" => "http://10.0.0.5:3128", _ => null }
        };
        Assert.Null(await proxyChecker.CheckAsync());
        Assert.Contains("NL_EGRESS_TARGETS=10.0.0.5:3128,1.1.1.1:443,8.8.8.8:443,169.254.169.254:80", docker.LastCreatedEnv);
        Assert.Contains("NL_UDP_TARGETS=1.1.1.1:53,8.8.8.8:53", docker.LastCreatedEnv);

        // 6. Loopback, unspecified (0.0.0.0), link-local, and local Docker bridge subnet targets MUST be rejected as FirewallProbeTarget
        foreach (var badTarget in new[] { "127.0.0.1:8080", "0.0.0.0:8080", "169.254.169.254:80", "172.17.0.2:3128", "10.219.1.5:5000", "10.219.3.2:3128" })
        {
            var badTargetChecker = new NekoFirewallChecker(
                new SingleClientFactory(docker.Handle),
                Options.Create(new KasmOptions { Enabled = false }),
                Options.Create(new NekoOptions
                {
                    DryRunMode = false,
                    DockerApiBaseUrl = "http://docker-proxy:2375",
                    NetworkName = "ninelives_detonation_net",
                    FirewallProbeTarget = badTarget
                }),
                NullLogger<NekoFirewallChecker>.Instance)
            {
                HostReachabilityProbe = (_, _, _) => Task.FromResult(true),
                GetEnvironmentVariable = _ => null
            };
            var badWarning = await badTargetChecker.CheckAsync();
            Assert.NotNull(badWarning);
            Assert.Contains("off-host IPv4", badWarning, StringComparison.Ordinal);
        }

        // 7. Dual-stack IPv6-first IPAM config still selects the IPv4 gateway
        docker.DualStackIpv6First = true;
        Assert.Null(await withTarget.CheckAsync());
        Assert.Contains("NL_GATEWAY=10.219.3.1", docker.LastCreatedEnv);
        docker.DualStackIpv6First = false;
    }

    [Fact]
    public async Task StartupNekoFirewallCheck_WarnsAdminInSystemEndpoint_AndClearsAfterRulesApplied()
    {
        var docker = new FakeDockerFirewallHost { ProbeExitCode = NekoFirewallChecker.ExitCodeMissingBothRules };
        await using var factory = new NekoFirewallApiFactory(docker);
        using var admin = await SignInAsync(factory, "admin@corp.local", NineLivesRoles.PlatformAdmin);

        // Immediately after startup, /api/v1/system warns about the missing firewall rules
        var before = (await admin.GetFromJsonAsync("/api/v1/system", NineLivesJsonContext.Default.SystemStatusResponse))!;
        Assert.Contains(before.Warnings, w => w.Contains("INPUT and DOCKER-USER", StringComparison.Ordinal));
        var firewallState = Assert.Single(before.Connections, c => c.Name == "Neko chamber firewall");
        Assert.True(firewallState.IsEnabled);
        Assert.Contains("INPUT and DOCKER-USER", firewallState.Problem, StringComparison.Ordinal);

        // Admin applies iptables rules on the host and re-runs Check Connections
        docker.ProbeExitCode = NekoFirewallChecker.ExitCodeOk;
        using var checkResponse = await admin.PostAsync("/api/v1/system/check", content: null);
        Assert.Equal(HttpStatusCode.OK, checkResponse.StatusCode);
        var checks = (await checkResponse.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.IReadOnlyListConnectionCheck))!;
        var firewallCheck = Assert.Single(checks, c => c.Name == "Neko chamber firewall");
        Assert.Null(firewallCheck.Problem);

        // The warning and failing connection state are now cleared
        var after = (await admin.GetFromJsonAsync("/api/v1/system", NineLivesJsonContext.Default.SystemStatusResponse))!;
        Assert.DoesNotContain(after.Warnings, w => w.Contains("DOCKER-USER", StringComparison.Ordinal));
        var afterState = Assert.Single(after.Connections, c => c.Name == "Neko chamber firewall");
        Assert.Null(afterState.Problem);
        Assert.NotNull(afterState.LastSuccessUtc);
    }

    [Fact]
    public async Task UnfirewalledNekoHost_BlocksChamberLaunch_WarnsOperatorInRbacMe_AndUnblocksWhenRulesApplied()
    {
        var docker = new FakeDockerFirewallHost { ProbeExitCode = NekoFirewallChecker.ExitCodeMissingBothRules };
        await using var factory = new NekoFirewallApiFactory(docker);
        using var op = await SignInAsync(factory, "op@corp.local", NineLivesRoles.DetonationOperator);
        using var analyst = await SignInAsync(factory, "ana@corp.local", NineLivesRoles.SocAnalyst);

        // DetonationOperator sees the firewall warning in both /api/v1/auth/status and /api/v1/rbac/me before clicking Launch; SocAnalyst and anonymous callers do not.
        using var anon = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        var anonStatus = (await anon.GetFromJsonAsync("/api/v1/auth/status", NineLivesJsonContext.Default.SamlStatusResponse))!;
        Assert.Null(anonStatus.NekoFirewallWarning);

        var opStatus = (await op.GetFromJsonAsync("/api/v1/auth/status", NineLivesJsonContext.Default.SamlStatusResponse))!;
        Assert.NotNull(opStatus.NekoFirewallWarning);
        Assert.Contains("INPUT and DOCKER-USER", opStatus.NekoFirewallWarning, StringComparison.Ordinal);

        var anaStatus = (await analyst.GetFromJsonAsync("/api/v1/auth/status", NineLivesJsonContext.Default.SamlStatusResponse))!;
        Assert.Null(anaStatus.NekoFirewallWarning);

        var opMe = (await op.GetFromJsonAsync("/api/v1/rbac/me", NineLivesJsonContext.Default.RbacMeResponse))!;
        Assert.NotNull(opMe.NekoFirewallWarning);
        Assert.Contains("INPUT and DOCKER-USER", opMe.NekoFirewallWarning, StringComparison.Ordinal);

        var anaMe = (await analyst.GetFromJsonAsync("/api/v1/rbac/me", NineLivesJsonContext.Default.RbacMeResponse))!;
        Assert.Null(anaMe.NekoFirewallWarning);

        // Launching a Neko chamber while firewall rules are missing is refused with 503 SandboxNotIsolated and creates no chamber container.
        using var blocked = await op.PostAsJsonAsync(
            "/api/v1/chambers/launch",
            new LaunchChamberRequest(DetonationChamber.WithoutCase, null, null, NekoBrowserProfile.Firefox, 15),
            NineLivesJsonContext.Default.LaunchChamberRequest);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, blocked.StatusCode);
        var err = (await blocked.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse))!;
        Assert.Equal("SandboxNotIsolated", err.Error);
        Assert.Contains("INPUT and DOCKER-USER", err.Message, StringComparison.Ordinal);
        Assert.Equal(0, docker.ChamberContainersCreated);

        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var audit = await store.GetAuditEntriesAsync(limit: 20);
        Assert.Contains(audit, e => e.Action == "chamber.launch.blocked" && e.Outcome == "Denied");

        // Once the administrator applies the iptables rules, launch re-probes automatically and succeeds without restart.
        docker.ProbeExitCode = NekoFirewallChecker.ExitCodeOk;
        using var allowed = await op.PostAsJsonAsync(
            "/api/v1/chambers/launch",
            new LaunchChamberRequest(DetonationChamber.WithoutCase, null, null, NekoBrowserProfile.Firefox, 15),
            NineLivesJsonContext.Default.LaunchChamberRequest);
        Assert.Equal(HttpStatusCode.Created, allowed.StatusCode);
        Assert.Equal(1, docker.ChamberContainersCreated);

        var opMeAfter = (await op.GetFromJsonAsync("/api/v1/rbac/me", NineLivesJsonContext.Default.RbacMeResponse))!;
        Assert.Null(opMeAfter.NekoFirewallWarning);
        var opStatusAfter = (await op.GetFromJsonAsync("/api/v1/auth/status", NineLivesJsonContext.Default.SamlStatusResponse))!;
        Assert.Null(opStatusAfter.NekoFirewallWarning);
    }

    [Fact]
    public async Task UnfirewalledNekoHost_WithAllowUnverifiedFirewall_AllowsLaunch()
    {
        var docker = new FakeDockerFirewallHost { ProbeExitCode = NekoFirewallChecker.ExitCodeMissingBothRules };
        await using var factory = new NekoFirewallApiFactory(docker, allowUnverifiedFirewall: true);
        using var op = await SignInAsync(factory, "op@corp.local", NineLivesRoles.DetonationOperator);

        var opMe = (await op.GetFromJsonAsync("/api/v1/rbac/me", NineLivesJsonContext.Default.RbacMeResponse))!;
        Assert.Null(opMe.NekoFirewallWarning);

        using var allowed = await op.PostAsJsonAsync(
            "/api/v1/chambers/launch",
            new LaunchChamberRequest(DetonationChamber.WithoutCase, null, null, NekoBrowserProfile.Firefox, 15),
            NineLivesJsonContext.Default.LaunchChamberRequest);
        Assert.Equal(HttpStatusCode.Created, allowed.StatusCode);
        Assert.Equal(1, docker.ChamberContainersCreated);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EndSessions_MissingProviderIdStaysDegradedUntilConfirmed(bool alreadyLost)
    {
        var docker = new FakeDockerFirewallHost();
        await using var factory = new NekoFirewallApiFactory(docker);
        using var admin = await SignInAsync(factory, "admin@corp.local", NineLivesRoles.PlatformAdmin);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var orphaned = new DetonationChamber(
            ChamberId: "chm-orphaned01",
            CaseId: "CASE-ADHOC",
            ContainerId: string.Empty,
            ContainerName: "ninelives-chm-orphaned01",
            BrowserProfile: NekoBrowserProfile.Chromium,
            TargetUrl: null,
            SampleSha256: null,
            AllocatedUdpStart: 0,
            AllocatedUdpEnd: 0,
            InternalEndpoint: string.Empty,
            AccessUrl: string.Empty,
            RoomPasswordHash: string.Empty,
            Status: alreadyLost ? ChamberStatus.Failed : ChamberStatus.Provisioning,
            CreatedBy: "Äsa@corp.local",
            CreatedAtUtc: DateTimeOffset.UtcNow.AddMinutes(-2),
            ExpiresAtUtc: DateTimeOffset.UtcNow.AddMinutes(13))
        {
            BurnReason = alreadyLost ? "Check NINELIVES_CHAMBER_ID=chm-orphaned01" : null
        };
        await store.SaveChamberAsync(orphaned);

        async Task<EndSessionsResult> CutOff()
        {
            using var end = await admin.PostAsJsonAsync(
                "/api/v1/sessions/end",
                new EndSessionsRequest("äsa@corp.local"),
                NineLivesJsonContext.Default.EndSessionsRequest);
            end.EnsureSuccessStatusCode();
            return (await end.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.EndSessionsResult))!;
        }

        var result = await CutOff();

        Assert.NotNull(result);
        Assert.Equal(0, result.ChambersEnded);
        Assert.Equal(0, result.ChambersFailed);
        Assert.Equal(1, result.ChambersNeedingManualCleanup);
        Assert.NotNull(result.ManualCleanupInstructions);
        Assert.Contains("NINELIVES_CHAMBER_ID=chm-orphaned01", Assert.Single(result.ManualCleanupInstructions));

        var entries = await store.GetAuditEntriesAsync(limit: 10);
        var endEntry = Assert.Single(entries, e => e.Action == "session.end" && e.ResourceId == "äsa@corp.local");
        Assert.Equal("Degraded", endEntry.Outcome);

        var repeated = await CutOff();
        Assert.Equal(1, repeated.ChambersNeedingManualCleanup);
        Assert.Equal(result.ManualCleanupInstructions, repeated.ManualCleanupInstructions);
        Assert.Equal("Degraded", (await store.GetAuditEntriesAsync(1)).Single().Outcome);

        const string path = "/api/v1/chambers/chm-orphaned01/confirm-end";
        const string list = "/api/v1/chambers/unconfirmed";
        using var viewer = await SignInAsync(factory, "viewer@corp.local", NineLivesRoles.SocViewer);
        var pending = await viewer.GetFromJsonAsync(list, NineLivesJsonContext.Default.UnconfirmedChambers);
        var item = Assert.Single(pending!.Items);
        Assert.Equal((orphaned.ChamberId, orphaned.CreatedBy, "Failed"), (item.ChamberId, item.Owner, item.Status));
        static Task<HttpResponseMessage> Confirm(HttpClient client, string reference) => client.PostAsJsonAsync(path,
            new ConfirmChamberEndRequest(reference), NineLivesJsonContext.Default.ConfirmChamberEndRequest);
        Assert.Equal(HttpStatusCode.Forbidden, (await Confirm(viewer, "INC-42")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Confirm(admin, "https://example.test")).StatusCode);
        var answers = await Task.WhenAll(Confirm(admin, "INC-42"), Confirm(admin, "INC-42"));
        Assert.Single(answers, a => a.StatusCode == HttpStatusCode.NoContent);
        Assert.Single(answers, a => a.StatusCode == HttpStatusCode.Conflict);
        Assert.Empty((await store.UnconfirmedChambersAsync(default)).Items);
        var entry = Assert.Single(await store.GetAuditEntriesAsync(20), e => e.Action == "chamber.end_confirmed");
        Assert.Equal(("admin@corp.local", orphaned.ChamberId), (entry.Actor, entry.ResourceId));
        Assert.Contains("INC-42", entry.DetailsJson);
        Assert.Equal(ChamberStatus.Failed, (await store.GetChamberAsync(item.ChamberId))!.Status);
        await store.SaveChamberAsync(orphaned with
        {
            ChamberId = "chm-other",
            CreatedBy = "other@corp.local",
            Status = ChamberStatus.Failed,
            NeedsProviderCheck = true
        });
        Assert.Equal(0, (await CutOff()).ChambersNeedingManualCleanup);
        Assert.Equal("Success", (await store.GetAuditEntriesAsync(1)).Single().Outcome);
    }

    [Fact]
    public async Task StartupLoad_KeepsLatestCutoff_AcrossNonAsciiCaseVariants()
    {
        var tempDir = Directory.CreateTempSubdirectory("ninelives-ended-case-");
        try
        {
            var dbPath = Path.Combine(tempDir.FullName, "case.db");
            var connStr = $"Data Source={dbPath}";
            var tEarlier = new DateTimeOffset(2026, 12, 29, 10, 0, 0, TimeSpan.Zero);
            var tLater = new DateTimeOffset(2026, 12, 29, 12, 0, 0, TimeSpan.Zero);

            using (var store = CreateFileStore(connStr))
            {
                await store.InitializeAsync();
            }

            // SQLite NOCASE treats non-ASCII case variants as distinct keys; insert T3 before T2 so naive assignment would overwrite with T2.
            await using (var conn = new SqliteConnection(connStr))
            {
                await conn.OpenAsync();
                await using var cmd = conn.CreateCommand();
                cmd.CommandText = """
                    INSERT INTO ended_people (person, ended_at_utc) VALUES ('JÖRG@corp.local', $later);
                    INSERT INTO ended_people (person, ended_at_utc) VALUES ('jörg@corp.local', $earlier);
                    """;
                cmd.Parameters.AddWithValue("$later", tLater.ToString("O"));
                cmd.Parameters.AddWithValue("$earlier", tEarlier.ToString("O"));
                await cmd.ExecuteNonQueryAsync();
            }

            using var reloaded = CreateFileStore(connStr);
            await reloaded.InitializeAsync();
            Assert.Equal(tLater, reloaded.GetSessionsEndedBefore("JÖRG@corp.local"));
            Assert.Equal(tLater, reloaded.GetSessionsEndedBefore("jörg@corp.local"));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            tempDir.Delete(recursive: true);
        }
    }

    [Fact]
    public void StartupWarnings_IgnoresOlderFirewallSequenceNumber()
    {
        var warnings = new StartupWarnings();
        warnings.SetCheckWarning(StartupWarnings.NekoFirewallKey, null, sequence: 2);
        warnings.SetCheckWarning(StartupWarnings.NekoFirewallKey, "stale warning from probe 1", sequence: 1);

        var (checkedFlag, warning, _) = warnings.GetCheckState(StartupWarnings.NekoFirewallKey);
        Assert.True(checkedFlag);
        Assert.Null(warning);
        Assert.Empty(warnings.All);
    }

    [Fact]
    public async Task AirGappedNekoFirewallCheck_IncludesConcreteProbeTargetExample()
    {
        var docker = new FakeDockerFirewallHost { ProbeExitCode = 0 };
        var checker = new NekoFirewallChecker(
            new SingleClientFactory(docker.Handle),
            Options.Create(new KasmOptions { Enabled = false }),
            Options.Create(new NekoOptions { DryRunMode = false, NetworkName = "ninelives_detonation_net" }),
            NullLogger<NekoFirewallChecker>.Instance)
        {
            HostReachabilityProbe = (_, _, _) => Task.FromResult(false),
            HostTtl1ReachabilityProbe = (_, _, _) => Task.FromResult(false),
            IsRunningInContainer = () => true,
            GetEnvironmentVariable = _ => null
        };

        var warning = await checker.CheckAsync();
        Assert.NotNull(warning);
        Assert.Contains("NEKO_FIREWALL_PROBE_TARGET", warning, StringComparison.Ordinal);
        Assert.Contains("10.0.0.5:3128", warning, StringComparison.Ordinal);
    }

    [Fact]
    public void ChamberCaddyfileAndBrowserPolicies_BlockHostClipboardDownloadsAndPopups()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "deploy", "caddy", "Caddyfile")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        foreach (var fileName in new[] { "Caddyfile", "Caddyfile.homelab" })
        {
            var caddyfile = File.ReadAllText(Path.Combine(dir!.FullName, "deploy", "caddy", fileName));
            var chamberIdx = caddyfile.IndexOf("handle @chamber", StringComparison.Ordinal);
            Assert.True(chamberIdx > 0, $"{fileName} must define handle @chamber");
            var chamberBlock = caddyfile[chamberIdx..];

            Assert.DoesNotContain("allow-downloads", chamberBlock, StringComparison.Ordinal);
            Assert.Contains("clipboard-read=()", chamberBlock, StringComparison.Ordinal);
            Assert.Contains("clipboard-write=()", chamberBlock, StringComparison.Ordinal);
            Assert.Contains("display-capture=()", chamberBlock, StringComparison.Ordinal);
        }

        using var store = CreateFileStore("Data Source=:memory:");
        var orchestrator = new NekoChamberOrchestrator(
            new SingleClientFactory(_ => new HttpResponseMessage(HttpStatusCode.OK)),
            Options.Create(new NekoOptions { DryRunMode = false }),
            store,
            new SsrfGuard(),
            NullLogger<NekoChamberOrchestrator>.Instance);
        foreach (var profile in new[] { NekoBrowserProfile.Firefox, NekoBrowserProfile.Chromium, NekoBrowserProfile.TorBrowser })
        {
            var spec = orchestrator.BuildHardenedContainerSpec(
                "chm-test01",
                "CASE-TEST",
                profile,
                "https://example.com/",
                52000,
                52009,
                "admin-pass",
                "user-pass",
                "ana@contoso.example",
                DateTimeOffset.UtcNow.AddMinutes(30));

            var startScript = Assert.Single(spec.Cmd!, arg => arg.Contains("policies.json", StringComparison.Ordinal));
            Assert.Contains("tor-browser", startScript, StringComparison.Ordinal);
            Assert.Contains("PopupBlocking", startScript, StringComparison.Ordinal);
            Assert.Contains("BlockNewRequests", startScript, StringComparison.Ordinal);
            Assert.Contains("DownloadRestrictions", startScript, StringComparison.Ordinal);
            Assert.Contains("DefaultPopupsSetting", startScript, StringComparison.Ordinal);
            Assert.Contains("DefaultNotificationsSetting", startScript, StringComparison.Ordinal);
            Assert.Contains("PasswordManagerEnabled", startScript, StringComparison.Ordinal);
        }
    }

    private static SqliteAuditAndCaseStore CreateFileStore(string connectionString) =>
        new(
            Options.Create(new StorageOptions { SqliteConnectionString = connectionString }),
            new AuditHashChain(),
            NullLogger<SqliteAuditAndCaseStore>.Instance);

    private static async Task<HttpClient> SignInAsync(WebApplicationFactory<Program> factory, string email, string role)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        using var response = await client.PostAsJsonAsync(
            "/api/v1/auth/dev-login",
            new DevLoginRequest(email, null, [role]),
            NineLivesJsonContext.Default.DevLoginRequest);
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DictionaryStringString);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", body!["token"]);
        return client;
    }

    private static async Task<DetonationChamber> LaunchChamberAsync(HttpClient client)
    {
        using var response = await client.PostAsJsonAsync(
            "/api/v1/chambers/launch",
            new LaunchChamberRequest(DetonationChamber.WithoutCase, null, null),
            NineLivesJsonContext.Default.LaunchChamberRequest);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber))!;
    }

    private static async Task<string> IssueChamberTokenAsync(HttpClient client, string chamberId)
    {
        using var response = await client.PostAsync($"/api/v1/chambers/{chamberId}/token", content: null);
        response.EnsureSuccessStatusCode();
        var body = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ChamberAccessTokenResponse))!;
        return body.EphemeralToken;
    }

    private sealed class SandboxApiFactory : WebApplicationFactory<Program>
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
                ["Security:EnableDevBootstrapAuth"] = "true"
            }));
        }
    }

    private sealed class NekoFirewallApiFactory(FakeDockerFirewallHost docker, bool allowUnverifiedFirewall = false) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = "Data Source=:memory:",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Kasm:Enabled"] = "false",
                ["Neko:DryRunMode"] = "false",
                ["Neko:AllowUnverifiedFirewall"] = allowUnverifiedFirewall ? "true" : "false",
                ["Neko:DockerApiBaseUrl"] = "http://docker-proxy:2375",
                ["Neko:NetworkName"] = "ninelives_detonation_net",
                ["Cyberbro:Enabled"] = "false",
                ["Security:EnableDevBootstrapAuth"] = "true"
            }));
            builder.ConfigureServices(services =>
            {
                services.AddHttpClient("docker").ConfigurePrimaryHttpMessageHandler(() => new DelegateHandler(docker.Handle));
                services.AddSingleton(sp => new NekoFirewallChecker(
                    sp.GetRequiredService<IHttpClientFactory>(),
                    sp.GetRequiredService<IOptions<KasmOptions>>(),
                    sp.GetRequiredService<IOptions<NekoOptions>>(),
                    sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<NekoFirewallChecker>>())
                {
                    HostReachabilityProbe = (_, _, _) => Task.FromResult(true),
                    HostTtl1ReachabilityProbe = (_, _, _) => Task.FromResult(false),
                    IsRunningInContainer = () => false,
                    GetEnvironmentVariable = _ => null
                });
            });
        }
    }

    private sealed class FakeDockerFirewallHost
    {
        public int ProbeExitCode { get; set; }
        public Action? DuringStart { get; set; }
        public bool FailDestroy { get; set; }
        public bool OmitGateway { get; set; }
        public bool DualStackIpv6First { get; set; }
        public string? CustomBridgeName { get; set; }
        public string ExtraNetworksJson { get; set; } = "[]";
        public HashSet<string> MissingImages { get; } = new(StringComparer.Ordinal);
        public string? LastCreatedImage { get; private set; }
        public List<string> LastCreatedEnv { get; private set; } = [];
        public List<string> RemovedContainers { get; } = [];
        public int ChamberContainersCreated => _nextId;
        private int _nextId;

        public HttpResponseMessage Handle(HttpRequestMessage request)
        {
            var path = request.RequestUri?.AbsolutePath ?? string.Empty;
            if (request.Method == HttpMethod.Get && path == "/v1.47/networks")
            {
                return Json(HttpStatusCode.OK, ExtraNetworksJson);
            }

            if (request.Method == HttpMethod.Get && path.StartsWith("/v1.47/networks/", StringComparison.Ordinal))
            {
                var optionsJson = CustomBridgeName is { Length: > 0 }
                    ? $$"""{"com.docker.network.bridge.name":"{{CustomBridgeName}}"}"""
                    : "{}";
                return Json(HttpStatusCode.OK, OmitGateway
                    ? $$$"""{"Id":"1234567890abcdef1234567890abcdef","Name":"ninelives_detonation_net","Internal":false,"Options":{{{optionsJson}}},"IPAM":{"Config":[{"Subnet":"10.219.3.0/26"}]}}"""
                    : DualStackIpv6First
                        ? $$$"""{"Id":"1234567890abcdef1234567890abcdef","Name":"ninelives_detonation_net","Internal":false,"Options":{{{optionsJson}}},"IPAM":{"Config":[{"Subnet":"fd00:219:3::/64","Gateway":"fd00:219:3::1"},{"Subnet":"10.219.3.0/26","Gateway":"10.219.3.1"}]}}"""
                        : $$$"""{"Id":"1234567890abcdef1234567890abcdef","Name":"ninelives_detonation_net","Internal":false,"Options":{{{optionsJson}}},"IPAM":{"Config":[{"Subnet":"10.219.3.0/26","Gateway":"10.219.3.1"}]}}""");
            }

            if (request.Method == HttpMethod.Get && path == "/v1.47/containers/json")
            {
                return Json(HttpStatusCode.OK, "[]");
            }

            if (request.Method == HttpMethod.Post && path == "/v1.47/containers/create")
            {
                var body = request.Content?.ReadAsStringAsync().GetAwaiter().GetResult() ?? "{}";
                using var doc = JsonDocument.Parse(body);
                var image = doc.RootElement.GetProperty("Image").GetString() ?? string.Empty;
                if (MissingImages.Contains(image))
                {
                    return Json(HttpStatusCode.NotFound, """{"message":"No such image"}""");
                }

                LastCreatedImage = image;
                LastCreatedEnv = doc.RootElement.TryGetProperty("Env", out var envEl) && envEl.ValueKind == JsonValueKind.Array
                    ? [.. envEl.EnumerateArray().Select(e => e.GetString() ?? string.Empty)]
                    : [];
                var id = request.RequestUri?.Query.Contains("fwprobe", StringComparison.Ordinal) == true ? "probe-1" : $"ctr-{++_nextId}";
                return Json(HttpStatusCode.Created, $$"""{"Id":"{{id}}"}""");
            }

            if (request.Method == HttpMethod.Post && path.EndsWith("/start", StringComparison.Ordinal))
            {
                if (path.Contains("/containers/ctr-", StringComparison.Ordinal)) DuringStart?.Invoke();
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            if (request.Method == HttpMethod.Post && path.EndsWith("/wait", StringComparison.Ordinal))
            {
                return Json(HttpStatusCode.OK, $$"""{"StatusCode":{{ProbeExitCode}}}""");
            }

            if (request.Method == HttpMethod.Get && path.EndsWith("/json", StringComparison.Ordinal))
            {
                return Json(HttpStatusCode.OK, """{"Id":"ctr-1","NetworkSettings":{"IPAddress":"10.219.3.10"},"Config":{"Env":[]}}""");
            }

            if (request.Method == HttpMethod.Delete && path.Contains("/containers/", StringComparison.Ordinal))
            {
                var id = path.Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? string.Empty;
                if (FailDestroy && !id.StartsWith("probe-", StringComparison.Ordinal))
                {
                    return Json(HttpStatusCode.InternalServerError, """{"message":"daemon busy"}""");
                }

                RemovedContainers.Add(id);
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private static HttpResponseMessage Json(HttpStatusCode status, string json) =>
            new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }

    private sealed class SingleClientFactory(Func<HttpRequestMessage, HttpResponseMessage> handle) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new DelegateHandler(handle)) { BaseAddress = new Uri("http://docker-proxy:2375/") };
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, HttpResponseMessage> handle) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handle(request));
    }
}
