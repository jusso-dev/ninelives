using System.Collections.Concurrent;
using System.Globalization;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator;

/// <summary>A session that a product runs. The time is null when the product does not know what NineLives planned.</summary>
public sealed record UpstreamSession(string Id, string? ChamberId = null, DateTimeOffset? ExpiresAtUtc = null);

/// <summary>
/// The life of a chamber, whichever product runs it. A chamber is stored before the product is asked for a session, and
/// locked before the product is asked to hold or end one. So a product that does not answer, or a restart in between, never
/// leaves a session that nobody knows of, or one that is still open to others.
/// </summary>
public abstract partial class ChamberOrchestrator(IAuditAndCaseStore store, ISsrfGuard ssrfGuard, ILogger logger) : INekoChamberOrchestrator, IDisposable
{
    // For the calls before and after the wait, each of which has its own time limit
    private static readonly TimeSpan LaunchGrace = TimeSpan.FromMinutes(3);

    // A product need not list a new session at once
    private static readonly TimeSpan TimeToAppear = TimeSpan.FromMinutes(2);

    // Another NineLives on the same host ends its own sessions within this time
    private static readonly TimeSpan LeftoverGrace = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan IdleListInterval = TimeSpan.FromMinutes(10);
    private readonly SemaphoreSlim _allocationLock = new(1, 1);
    private readonly KeyedLocks _transitions = new();

    // Ends the wait of whoever launched a chamber that somebody burns. Only used by those who hold its lock.
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _starting = new(StringComparer.Ordinal);
    private HashSet<string> _missing = new(StringComparer.Ordinal);
    private DateTimeOffset _nextList = DateTimeOffset.MinValue;

    // Kasm allows an hour without a connection by default, and an administrator can have made it shorter
    private static readonly TimeSpan KeepInterval = TimeSpan.FromMinutes(5);
    private DateTimeOffset _nextKeep = DateTimeOffset.MinValue;
    private bool _hasListFailed;
    private bool _isListUsable = true;

    /// <summary>The name of the product in the ledger.</summary>
    protected abstract string Provider { get; }

    /// <summary>The name of the product in a message.</summary>
    protected abstract string Product { get; }

    /// <summary>What the ledger calls the ID of a session.</summary>
    protected abstract string UpstreamIdName { get; }

    protected abstract bool IsDryRun { get; }

    protected abstract (int DefaultMinutes, int MaxMinutes, int MaxConcurrent) Limits { get; }

    /// <summary>How long a quarantined chamber is kept. A hold that ends with the time of the chamber destroys what it should keep.</summary>
    protected abstract TimeSpan QuarantineHold { get; }

    protected virtual TimeSpan ReadyTimeout => TimeSpan.Zero;

    /// <summary>What an administrator reads when the session could not be held.</summary>
    protected abstract string HoldFailedWarning { get; }

    /// <summary>What an administrator reads when the session could be held and not ended.</summary>
    protected abstract string OnlyHeldWarning { get; }

    /// <summary>Whether this product runs the chamber.</summary>
    public abstract bool Owns(DetonationChamber chamber);

    /// <summary>Checks what a launch needs. Nothing is started or stored yet.</summary>
    protected abstract Task<string> ResolveImageAsync(NekoBrowserProfile profile, CancellationToken ct);

    /// <summary>Gives the chamber what no other may have, before it is stored.</summary>
    protected virtual DetonationChamber Reserve(DetonationChamber chamber, IReadOnlyList<DetonationChamber> active) => chamber;

    protected abstract DetonationChamber Simulate(DetonationChamber chamber);

    /// <summary>
    /// Asks for the session. This cannot be cancelled, because the product may have accepted it already. Throws an
    /// <see cref="UpstreamServiceException"/> when it is not certain that there is none.
    /// </summary>
    protected abstract Task<DetonationChamber> StartAsync(DetonationChamber chamber, string image, AuditActor actor);

    /// <summary>Waits until a session can be used, and returns its newest link, if there is a new one.</summary>
    protected virtual Task<string?> WaitUntilReadyAsync(DetonationChamber chamber, CancellationToken ct) => Task.FromResult<string?>(null);

    /// <summary>Returns true only when the product has ended the session or says that there is none.</summary>
    protected abstract Task<bool> TryEndAsync(DetonationChamber chamber);

    /// <summary>Cuts off whoever is connected.</summary>
    protected abstract Task<(DetonationChamber Chamber, bool IsHeld)> TryHoldAsync(DetonationChamber chamber);

    /// <summary>Some products end a session by themselves when nobody is connected, which is just what a quarantine leads to.</summary>
    protected virtual Task KeepAsync(DetonationChamber chamber, CancellationToken ct) => Task.CompletedTask;

    /// <summary>Makes a session that was held usable again, or throws.</summary>
    protected abstract Task<DetonationChamber> ResumeAsync(DetonationChamber chamber);

    /// <summary>True only when the product says that there is no such session. It is asked before one that is missing in the list is ended.</summary>
    protected abstract Task<bool> IsGoneAsync(DetonationChamber chamber);

    /// <summary>All sessions that the product knows, or null when it does not say.</summary>
    protected abstract Task<IReadOnlyList<UpstreamSession>?> ListSessionsAsync(CancellationToken ct);

    public virtual Task<string?> GetRoomPasswordAsync(DetonationChamber chamber, CancellationToken ct = default) => Task.FromResult<string?>(null);

    /// <summary>Backend-specific safety check run before allocating or starting a new detonation chamber.</summary>
    protected virtual Task EnsureSafeToLaunchAsync(string caseId, AuditActor actor, CancellationToken ct) => Task.CompletedTask;

    public async Task<DetonationChamber> LaunchChamberAsync(
        string caseId,
        string? targetUrl,
        string? sampleSha256,
        NekoBrowserProfile profile,
        int? ttlMinutes,
        AuditActor actor,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(caseId);
        if (targetUrl is not null && HasSecondLink().IsMatch(targetUrl))
        {
            throw new InvalidOperationException("These are several links. Enter one of them.");
        }

        if (targetUrl is not null && targetUrl.AsSpan().IndexOfAny('\r', '\n', '\0') >= 0)
        {
            throw new ArgumentException("Target URL must not contain CR, LF, or NUL control characters.", nameof(targetUrl));
        }

        if (!string.IsNullOrWhiteSpace(targetUrl))
        {
            await RefuseInternalTargetAsync(caseId, targetUrl, actor, ct).ConfigureAwait(false);
        }

        await EnsureSafeToLaunchAsync(caseId, actor, ct).ConfigureAwait(false);

        bool Ended() => actor.LaunchSession is { } user &&
            (store is not ISessionRevocationStore sessions || sessions.Deadline(user) <= DateTimeOffset.UtcNow);
        const string stopped = "The session ended during workspace launch. Sign in again.";

        var isDryRun = IsDryRun;
        var image = isDryRun ? string.Empty : await OrRecordAsync(() => ResolveImageAsync(profile, ct), caseId, targetUrl, actor).ConfigureAwait(false);
        var maxMinutes = Math.Max(1, Limits.MaxMinutes);
        var createdAtUtc = DateTimeOffset.UtcNow;
        var chamber = new DetonationChamber(
            ChamberId: $"chm-{Guid.NewGuid():N}"[..16],
            CaseId: caseId,
            ContainerId: string.Empty,
            ContainerName: string.Empty,
            BrowserProfile: profile,
            TargetUrl: targetUrl,
            SampleSha256: sampleSha256,
            AllocatedUdpStart: 0,
            AllocatedUdpEnd: 0,
            InternalEndpoint: string.Empty,
            AccessUrl: string.Empty,
            RoomPasswordHash: string.Empty,
            Status: ChamberStatus.Provisioning,
            CreatedBy: actor.Name,
            CreatedAtUtc: createdAtUtc,
            ExpiresAtUtc: createdAtUtc.AddMinutes(Math.Clamp(ttlMinutes ?? Math.Clamp(Limits.DefaultMinutes, 1, maxMinutes), 1, maxMinutes)))
        {
            OpenedBy = []
        };

        // Whoever burns or holds this chamber meanwhile waits until the product has said which session it is
        using (await _transitions.AcquireAsync(chamber.ChamberId, ct).ConfigureAwait(false))
        {
            chamber = await OrRecordAsync(() => StoreWithinLimitAsync(chamber, ct), caseId, targetUrl, actor).ConfigureAwait(false);
            var isStarted = false;
            try
            {
                ct.ThrowIfCancellationRequested();
                if (Ended()) throw new InvalidOperationException(stopped);
                chamber = isDryRun ? Simulate(chamber) : await StartAsync(chamber, image, actor).ConfigureAwait(false);
                isStarted = true;
                await store.SaveChamberAsync(chamber, CancellationToken.None).ConfigureAwait(false);
                await NoteAsync(chamber, actor, "Started").ConfigureAwait(false);
                if (chamber.Status == ChamberStatus.Provisioning)
                {
                    _starting[chamber.ChamberId] = new CancellationTokenSource();
                }
            }
            catch (Exception ex)
            {
                await FailLaunchAsync(chamber, actor, ex, mayRun: isStarted || MayHaveStarted(ex)).ConfigureAwait(false);
                throw;
            }
        }

        if (chamber.Status == ChamberStatus.Provisioning)
        {
            chamber = await FinishLaunchAsync(chamber, actor, ct).ConfigureAwait(false);
        }

        if (Ended())
        {
            try
            {
                await BurnActiveChamberAsync(chamber.ChamberId, stopped, actor, CancellationToken.None).ConfigureAwait(false);
            }
            finally
            {
                await AuditAsync(actor, "chamber.launch", chamber, "Failed", new() { ["reason"] = stopped }).ConfigureAwait(false);
            }
            throw new InvalidOperationException(stopped);
        }

        try
        {
            await AuditAsync(actor, "chamber.launch", chamber, "Success", new()
            {
                ["targetUrl"] = chamber.TargetUrl ?? string.Empty,
                ["sampleSha256"] = chamber.SampleSha256 ?? string.Empty,
                ["profile"] = chamber.BrowserProfile.ToString(),
                ["expiresAtUtc"] = chamber.ExpiresAtUtc.ToString("O", CultureInfo.InvariantCulture),
                ["dryRun"] = isDryRun ? "true" : "false"
            }).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // Nobody may work in a browser that the ledger does not know
            await FailLaunchAsync(chamber, actor, ex, mayRun: true).ConfigureAwait(false);
            throw;
        }

        return chamber;
    }

    /// <summary>Until a chamber is stored, there is nothing that <see cref="FailLaunchAsync"/> could record.</summary>
    private async Task<T> OrRecordAsync<T>(Func<Task<T>> step, string caseId, string? targetUrl, AuditActor actor)
    {
        try
        {
            return await step().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await RecordRefusedLaunchAsync(caseId, targetUrl, actor, ex.Message).ConfigureAwait(false);
            throw;
        }
    }

    private Task RecordRefusedLaunchAsync(string caseId, string? targetUrl, AuditActor actor, string reason) => store.AppendAuditAsync(new LedgerEntry(
        actor, "chamber.launch", "DetonationChamber", "none", "Failed",
        new() { ["provider"] = Provider, ["caseId"] = caseId, ["targetUrl"] = targetUrl ?? string.Empty, ["reason"] = reason }));

    /// <summary>Fail-closed, and before anything else is asked.</summary>
    private async Task RefuseInternalTargetAsync(string caseId, string targetUrl, AuditActor actor, CancellationToken ct)
    {
        // A typing error is no attempt to get into the network, so the ledger does not have to know
        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out _))
        {
            throw new InvalidOperationException("This is not a link. Enter it as in https://example.com/page.");
        }

        var target = await ssrfGuard.ValidateUrlAsync(targetUrl, ct).ConfigureAwait(false);
        if (target.HostNotFound)
        {
            await RecordRefusedLaunchAsync(caseId, targetUrl, actor, target.Reason ?? "The host was not found.").ConfigureAwait(false);
            throw new InvalidOperationException($"The target cannot be opened. {target.Reason}");
        }

        if (target.IsAllowed)
        {
            return;
        }

        await store.AppendAuditAsync(
            actor: actor.Name,
            actorRole: actor.Role,
            authMethod: actor.AuthMethod,
            sourceIp: actor.SourceIp,
            action: "chamber.launch.blocked_ssrf",
            resourceType: "DetonationChamber",
            resourceId: caseId,
            outcome: "Denied",
            detailsJson: AsJson(new() { ["provider"] = Provider, ["caseId"] = caseId, ["targetUrl"] = targetUrl, ["reason"] = target.Reason ?? "Blocked by SSRF policy" }),
            ct: ct).ConfigureAwait(false);
        throw new InvalidOperationException($"This link is not opened. {target.Reason ?? "It leads to a disallowed target."}");
    }

    private async Task<DetonationChamber> StoreWithinLimitAsync(DetonationChamber chamber, CancellationToken ct)
    {
        await _allocationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var active = (await store.ListChambersAsync(activeOnly: true, ct).ConfigureAwait(false)).Where(Owns).ToList();
            var limit = Math.Max(1, Limits.MaxConcurrent);
            if (active.Count >= limit)
            {
                var who = string.Join(", ", active.CountBy(c => c.CreatedBy, StringComparer.OrdinalIgnoreCase).OrderByDescending(p => p.Value).Select(p => $"{p.Key} has {p.Value.ToString(CultureInfo.InvariantCulture)}"));
                throw new ChamberLimitException($"All {limit.ToString(CultureInfo.InvariantCulture)} places are taken: {who}. The next one ends at {active.Min(c => c.ExpiresAtUtc).UtcDateTime.ToString("HH:mm", CultureInfo.InvariantCulture)} UTC. Burn one, or ask whoever started it.");
            }

            chamber = Reserve(chamber, active);
            await store.SaveChamberAsync(chamber, CancellationToken.None).ConfigureAwait(false);
            return chamber;
        }
        finally
        {
            _allocationLock.Release();
        }
    }

    /// <summary>Waits until the session is ready. Others may burn or hold the chamber in the meantime.</summary>
    private async Task<DetonationChamber> FinishLaunchAsync(DetonationChamber chamber, AuditActor actor, CancellationToken ct)
    {
        string? newestLink = null;
        Exception? failure = null;
        using var burned = _starting[chamber.ChamberId];
        try
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct, burned.Token);
            newestLink = await WaitUntilReadyAsync(chamber, stop.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            failure = ex;
        }

        using var transition = await _transitions.AcquireAsync(chamber.ChamberId, CancellationToken.None).ConfigureAwait(false);
        _starting.TryRemove(chamber.ChamberId, out _);
        var current = await store.GetChamberAsync(chamber.ChamberId, CancellationToken.None).ConfigureAwait(false) ?? chamber;
        if (IsEnded(current) || current.Status == ChamberStatus.Terminating)
        {
            // The ledger has who burned it, and must also have who launched it
            const string reason = "The chamber was burned while it was starting.";
            await AuditAsync(actor, "chamber.launch", current, "Failed", new() { ["reason"] = reason }).ConfigureAwait(false);
            throw new InvalidOperationException(reason);
        }

        // An administrator can also hold a chamber that is still starting. That must not end because the launcher has gone.
        var isHeld = current.Status == ChamberStatus.Quarantined;
        if (failure is not null && !(isHeld && failure is OperationCanceledException))
        {
            await FailLaunchAsync(current, actor, failure, mayRun: true).ConfigureAwait(false);
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(failure);
        }

        var ready = current with { Status = isHeld ? ChamberStatus.Quarantined : ChamberStatus.Running, AccessUrl = newestLink ?? current.AccessUrl };
        if (isHeld || current.AccessUrl != chamber.AccessUrl)
        {
            // Both the wait and the hold got new links, and nobody knows whose is the newest
            (ready, var isConfirmed) = await TryHoldAsync(current with { Status = ready.Status }).ConfigureAwait(false);
            ready = ready with { QuarantineWarning = isHeld && !isConfirmed ? HoldFailedWarning : null };
        }

        await SaveAsync(ready).ConfigureAwait(false);
        if (failure is not null)
        {
            await AuditAsync(actor, "chamber.launch", ready, "Success", new() { ["note"] = $"The caller stopped waiting. {ready.QuarantinedBy} holds the chamber, so it was not ended." }).ConfigureAwait(false);
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(failure);
        }

        return ready;
    }

    /// <summary>False only when the product has refused the session or was never reached.</summary>
    private static bool MayHaveStarted(Exception failure) => failure switch
    {
        UpstreamServiceException { InnerException: HttpRequestException { StatusCode: { } status } } => (int)status >= 500,
        UpstreamServiceException { InnerException: HttpRequestException { HttpRequestError: HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError or HttpRequestError.SecureConnectionError or HttpRequestError.ProxyTunnelError } } => false,
        InvalidOperationException or OperationCanceledException => false,
        _ => true
    };

    /// <summary>Ends what the product may have started, and leaves a record in any case.</summary>
    private async Task FailLaunchAsync(DetonationChamber chamber, AuditActor actor, Exception failure, bool mayRun)
    {
        var reason = failure is OperationCanceledException ? "The caller stopped waiting." : failure.Message;
        var isGone = !mayRun || IsSimulated(chamber) || (chamber.ContainerId.Length > 0 && await TryEndAsync(chamber).ConfigureAwait(false));
        try
        {
            if (!isGone && chamber.ContainerId.Length > 0)
            {
                await KeepEndingAsync(chamber, reason, actor, isRetry: false).ConfigureAwait(false);
            }
            else
            {
                reason = isGone ? reason : $"{reason} {HowToFind(chamber)}";
                await SaveAsync(chamber with
                {
                    Status = ChamberStatus.Failed,
                    AccessUrl = string.Empty,
                    BurnedAtUtc = DateTimeOffset.UtcNow,
                    BurnReason = reason,
                    NeedsProviderCheck = !isGone
                }).ConfigureAwait(false);
            }

            await store.UpdateCaseAsync(chamber.CaseId, c => c.WithActivity(actor.Name, ChamberCaseLink.NotStarted, reason), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // The first failure is the one that the caller has to know
            logger.LogError(ex, "Could not store that the launch of chamber {ChamberId} failed.", chamber.ChamberId);
        }

        await AuditAsync(actor, "chamber.launch", chamber, "Failed", new() { ["targetUrl"] = chamber.TargetUrl ?? string.Empty, ["reason"] = reason }).ConfigureAwait(false);
    }

    /// <summary>Without an answer there is no ID to end the session with, so all we can do is tell someone.</summary>
    private string HowToFind(DetonationChamber chamber) =>
        $"{Product} may have started the session. Look there for one with {DetonationChamber.SearchHint}{chamber.ChamberId} and delete it.";

    private static bool IsEnded(DetonationChamber chamber) => chamber.Status is ChamberStatus.Burned or ChamberStatus.Failed;

    /// <summary>Decided by the chamber and not by today's setting, which can have changed since it was launched.</summary>
    private static bool IsSimulated(DetonationChamber chamber) =>
        chamber.ContainerId.StartsWith("kasm-dryrun-", StringComparison.OrdinalIgnoreCase) || chamber.ContainerId.StartsWith("dryrun-", StringComparison.OrdinalIgnoreCase);

    /// <summary>However often it gets more time. Others wait for its place, and nobody works longer than a shift.</summary>
    private static readonly TimeSpan LongestLife = TimeSpan.FromHours(8);

    /// <summary>Tells the case what a person has done with its chamber. What NineLives does by itself is no news.</summary>
    /// <param name="reason">Only what somebody has typed. It counts as a note, and must not hide one that a colleague has written.</param>
    private Task NoteAsync(DetonationChamber chamber, AuditActor actor, string verb, string? reason = null) => NoteAsync(chamber, actor.IsSystem ? null : actor.Name, verb, reason);

    private Task NoteAsync(DetonationChamber chamber, string? person, string verb, string? reason) =>
        ChamberCaseLink.SyncAsync(store, chamber, logger, person is null ? null : new CaseActivity(DateTimeOffset.UtcNow, person, $"{verb} {ChamberCaseLink.Describe(chamber)}", string.IsNullOrWhiteSpace(reason) ? null : reason.Trim()));

    public async Task<DetonationChamber?> RecordOpeningAsync(string chamberId, AuditActor actor, CancellationToken ct = default)
    {
        using var transition = await _transitions.AcquireAsync(chamberId, ct).ConfigureAwait(false);
        if (await store.GetChamberAsync(chamberId, ct).ConfigureAwait(false) is not { Status: ChamberStatus.Running } chamber || (chamber.OpenedBy ?? []).Any(o => o.Person.Equals(actor.Name, StringComparison.OrdinalIgnoreCase)))
        {
            // Somebody can have quarantined or burned it while this one waited
            return await store.GetChamberAsync(chamberId, ct).ConfigureAwait(false);
        }

        chamber = chamber with { OpenedBy = [.. chamber.OpenedBy ?? [], new ChamberOpening(actor.Name, DateTimeOffset.UtcNow)] };
        await store.SaveChamberAsync(chamber, CancellationToken.None).ConfigureAwait(false);
        await NoteAsync(chamber, actor, "Opened").ConfigureAwait(false);
        return chamber;
    }

    public async Task<DetonationChamber?> ExtendChamberAsync(string chamberId, int minutes, AuditActor actor, CancellationToken ct = default)
    {
        using var transition = await _transitions.AcquireAsync(chamberId, ct).ConfigureAwait(false);
        if (await store.GetChamberAsync(chamberId, ct).ConfigureAwait(false) is not { } chamber)
        {
            return null;
        }

        var now = DateTimeOffset.UtcNow;
        if (chamber.Status != ChamberStatus.Running || chamber.ExpiresAtUtc <= now)
        {
            throw new InvalidOperationException("Only a running chamber can get more time.");
        }

        var maxMinutes = Math.Max(1, Limits.MaxMinutes);
        var (fromNow, atAll) = (now.AddMinutes(maxMinutes), chamber.CreatedAtUtc + LongestLife);
        var latest = fromNow < atAll ? fromNow : atAll;
        var end = chamber.ExpiresAtUtc.AddMinutes(Math.Clamp(minutes, 1, maxMinutes)) is var wanted && wanted < latest ? wanted : latest;
        if (end <= chamber.ExpiresAtUtc)
        {
            throw new InvalidOperationException(atAll < fromNow
                ? $"A chamber can run for {LongestLife.TotalHours.ToString(CultureInfo.InvariantCulture)} hours at most. Start a new one."
                : $"It already has the longest time, which is {maxMinutes.ToString(CultureInfo.InvariantCulture)} minutes from now.");
        }

        var previous = chamber.ExpiresAtUtc;
        chamber = chamber with { ExpiresAtUtc = end };
        await SaveAsync(chamber).ConfigureAwait(false);
        await AuditAsync(actor, "chamber.extend", chamber, "Success", new()
        {
            ["previousExpiresAtUtc"] = previous.ToString("O", CultureInfo.InvariantCulture),
            ["expiresAtUtc"] = end.ToString("O", CultureInfo.InvariantCulture)
        }).ConfigureAwait(false);
        return chamber;
    }

    [GeneratedRegex(@"\s\S*://")]
    private static partial Regex HasSecondLink();

    public Task<DetonationChamber?> BurnChamberAsync(string chamberId, string reason, AuditActor actor, CancellationToken ct = default) => BurnAsync(chamberId, _ => reason, actor, ct);

    public Task<DetonationChamber?> BurnActiveChamberAsync(string chamberId, string reason, AuditActor actor, CancellationToken ct = default) =>
        BurnAsync(chamberId, c => c.Status is ChamberStatus.Running or ChamberStatus.Provisioning ? reason : null, actor, ct);

    /// <param name="reasonOf">Null when the chamber, as it is now, should not be ended after all.</param>
    private async Task<DetonationChamber?> BurnAsync(string chamberId, Func<DetonationChamber, string?> reasonOf,
        AuditActor actor, CancellationToken ct, bool checkRoleCleanup = false)
    {
        using var transition = await _transitions.AcquireAsync(chamberId, ct).ConfigureAwait(false);
        var chamber = await store.GetChamberAsync(chamberId, ct).ConfigureAwait(false);
        if (chamber is null || IsEnded(chamber))
        {
            return chamber;
        }

        var reason = reasonOf(chamber);
        // Quarantine cancels a pending removal. Even a Running chamber may have been held
        // and released between the sweep and this transition lock.
        if (reason is null && checkRoleCleanup && chamber.Status is ChamberStatus.Running or ChamberStatus.Provisioning &&
            await store.IsRoleCleanupPendingAsync(chamberId, ct).ConfigureAwait(false))
        {
            reason = "Owner lost workspace access";
        }
        if (reason is null) return chamber;

        // From here on, finish even if the caller disconnects; stopping half-way would leave state and upstream apart.
        var effectiveReason = string.IsNullOrWhiteSpace(reason) ? "Ended by hand" : reason;
        var isSimulated = IsSimulated(chamber);
        if (!isSimulated && !chamber.UpstreamTerminated)
        {
            var isRetry = chamber.Status == ChamberStatus.Terminating;
            if (!isRetry)
            {
                // First, because others could still open the chamber while the product takes its time
                chamber = chamber with
                {
                    Status = ChamberStatus.Terminating,
                    AccessUrl = string.Empty,
                    BurnReason = effectiveReason,
                    BurnedBy = actor.Name,
                    EndRequestedAtUtc = DateTimeOffset.UtcNow,
                    EndFailures = 0
                };
                await SaveAsync(chamber).ConfigureAwait(false);
                if (_starting.TryGetValue(chamberId, out var launch))
                {
                    await launch.CancelAsync().ConfigureAwait(false);
                }
            }

            if (chamber.ContainerId.Length == 0)
            {
                // NineLives stopped before the product had answered
                var lost = chamber with
                {
                    Status = ChamberStatus.Failed,
                    AccessUrl = string.Empty,
                    BurnedAtUtc = DateTimeOffset.UtcNow,
                    BurnReason = $"The launch was interrupted before {Product} answered. {HowToFind(chamber)}",
                    NeedsProviderCheck = true
                };
                await SaveAsync(lost).ConfigureAwait(false);
                await AuditAsync(actor, "chamber.burn", lost, "Failed", new() { ["reason"] = lost.BurnReason, ["launchedBy"] = lost.CreatedBy, ["requestedBy"] = lost.BurnedBy ?? actor.Name }).ConfigureAwait(false);
                return lost;
            }

            if (!await TryEndAsync(chamber).ConfigureAwait(false))
            {
                await KeepEndingAsync(chamber, effectiveReason, actor, isRetry).ConfigureAwait(false);
                throw new UpstreamServiceException($"Chamber '{chamber.ChamberId}' could not be destroyed upstream. Access is blocked and NineLives will keep retrying.");
            }
        }

        var burned = chamber with { Status = ChamberStatus.Burned, AccessUrl = string.Empty, BurnedAtUtc = DateTimeOffset.UtcNow, BurnReason = effectiveReason, BurnedBy = chamber.BurnedBy ?? actor.Name };
        await store.SaveChamberAsync(burned, CancellationToken.None).ConfigureAwait(false);
        // The reaper finishes what the product did not confirm when a person asked for it
        await NoteAsync(burned, burned.BurnedBy is { } by && !by.StartsWith(AuditActor.SystemPrefix, StringComparison.Ordinal) ? by : null, "Burned", reason: null).ConfigureAwait(false);
        await AuditAsync(actor, "chamber.burn", burned, "Success", new()
        {
            ["reason"] = effectiveReason,
            ["launchedBy"] = burned.CreatedBy,

            // Somebody may have wanted to keep it
            ["quarantinedBy"] = chamber.QuarantinedBy ?? string.Empty,
            ["quarantineReason"] = chamber.QuarantineReason ?? string.Empty,

            // NineLives can have been stopped before, and then the reaper finishes what somebody has asked for
            ["requestedBy"] = burned.BurnedBy ?? actor.Name,
            ["dryRun"] = isSimulated ? "true" : "false"
        }).ConfigureAwait(false);
        logger.LogInformation("Burned {Product} detonation chamber {ChamberId} ({UpstreamId}): {Reason}", Product, burned.ChamberId, burned.ContainerId, effectiveReason);
        return burned;
    }

    /// <summary>
    /// Records an end that the product did not confirm. The chamber stays <see cref="ChamberStatus.Terminating"/>: access is
    /// denied, it still counts against the quota, and the reaper retries. Reporting it as burned would leave a live session
    /// that nothing tracks.
    /// </summary>
    private async Task KeepEndingAsync(DetonationChamber chamber, string reason, AuditActor actor, bool isRetry)
    {
        await SaveAsync(chamber with
        {
            Status = ChamberStatus.Terminating,
            AccessUrl = string.Empty,
            BurnReason = reason,
            EndRequestedAtUtc = isRetry ? chamber.EndRequestedAtUtc : chamber.EndRequestedAtUtc ?? DateTimeOffset.UtcNow,
            EndFailures = isRetry ? chamber.EndFailures + 1 : 1
        }).ConfigureAwait(false);

        // The reaper retries every 30 seconds; one ledger entry per failed burn is enough.
        if (!isRetry || !actor.IsSystem)
        {
            await AuditAsync(actor, "chamber.burn", chamber, "Failed", new()
            {
                ["reason"] = reason,
                ["failure"] = "Upstream session could not be confirmed destroyed; retrying automatically."
            }).ConfigureAwait(false);
        }
    }

    public async Task<DetonationChamber?> QuarantineChamberAsync(string chamberId, string reason, AuditActor actor, bool terminateUpstreamSession = false, CancellationToken ct = default)
    {
        using var transition = await _transitions.AcquireAsync(chamberId, ct).ConfigureAwait(false);
        var chamber = await store.GetChamberAsync(chamberId, ct).ConfigureAwait(false);
        if (chamber is null)
        {
            return null;
        }

        if (chamber.Status is not (ChamberStatus.Running or ChamberStatus.Provisioning or ChamberStatus.Quarantined))
        {
            throw new InvalidOperationException($"Cannot quarantine a chamber that is already {chamber.Status.ToString().ToLowerInvariant()}.");
        }

        // An existing hold can still be confirmed, or escalated to terminate the upstream session.
        var isNew = chamber.Status != ChamberStatus.Quarantined;
        if (isNew && actor.IsSystem)
        {
            // An administrator has released it since the reaper has seen it
            return chamber;
        }

        if (!isNew && (chamber.UpstreamTerminated || (!terminateUpstreamSession && chamber.QuarantineWarning is null)))
        {
            return chamber;
        }

        // From here on, finish even if the caller disconnects; stopping half-way would leave state and upstream apart.
        // Without a reason, none is recorded. An auditor would take one from the program for that of a person.
        var given = reason?.Trim() ?? string.Empty;
        var isSimulated = IsSimulated(chamber);
        var held = chamber with
        {
            Status = ChamberStatus.Quarantined,
            QuarantinedAtUtc = chamber.QuarantinedAtUtc ?? DateTimeOffset.UtcNow,
            QuarantinedBy = chamber.QuarantinedBy ?? actor.Name,
            QuarantineReason = chamber.QuarantineReason ?? (given.Length > 0 ? given : null),
            QuarantineWarning = isSimulated ? null : HoldFailedWarning
        };
        if (isNew && DateTimeOffset.UtcNow + QuarantineHold is var end && end > chamber.ExpiresAtUtc)
        {
            held = held with { ExpiresAtUtc = end, HeldSecondsLeft = SecondsLeft(chamber) };
        }

        var (isTerminated, warning) = (terminateUpstreamSession, (string?)null);
        if (!isSimulated)
        {
            // First, because others could still open the chamber while the product takes its time
            await SaveAsync(held).ConfigureAwait(false);
            if (isNew)
            {
                await AuditAsync(actor, "chamber.quarantine", held, "Success", new() { ["reason"] = given, ["effect"] = $"Access is locked. {Product} is being asked to hold the session." }).ConfigureAwait(false);
            }

            isTerminated = terminateUpstreamSession && await TryEndAsync(held).ConfigureAwait(false);
            if (!isTerminated)
            {
                (held, var isHeld) = await TryHoldAsync(held).ConfigureAwait(false);
                warning = !isHeld ? HoldFailedWarning : terminateUpstreamSession ? OnlyHeldWarning : null;
            }
        }

        // It is no news that the reaper could not confirm a hold again, or that one was confirmed whose entry was just written
        var isKnown = warning is not null ? actor.IsSystem : isNew && !terminateUpstreamSession && !isSimulated;
        held = held with { UpstreamTerminated = isTerminated, QuarantineWarning = warning, AccessUrl = isTerminated ? string.Empty : held.AccessUrl };
        if (isTerminated)
        {
            // Nothing is left that would be worth keeping, and others wait for its place
            held = WithTimeLeft(held);
        }

        await SaveAsync(held).ConfigureAwait(false);
        if (isNew)
        {
            await NoteAsync(held, actor, "Quarantined", reason).ConfigureAwait(false);
        }

        if (isKnown)
        {
            return held;
        }

        await AuditAsync(actor, "chamber.quarantine", held, warning is null ? "Success" : "Degraded", new()
        {
            ["reason"] = given,
            ["terminateUpstreamSession"] = terminateUpstreamSession ? "true" : "false",
            ["upstreamTerminated"] = held.UpstreamTerminated ? "true" : "false",
            ["warning"] = warning ?? string.Empty,
            ["dryRun"] = isSimulated ? "true" : "false"
        }).ConfigureAwait(false);
        logger.LogWarning("Quarantined {Product} detonation chamber {ChamberId} ({UpstreamId}) by {Actor}: {Reason}", Product, held.ChamberId, held.ContainerId, actor.Name, given);
        return held;
    }

    public async Task<DetonationChamber?> ReleaseChamberAsync(string chamberId, string reason, AuditActor actor, CancellationToken ct = default)
    {
        using var transition = await _transitions.AcquireAsync(chamberId, ct).ConfigureAwait(false);
        var chamber = await store.GetChamberAsync(chamberId, ct).ConfigureAwait(false);
        if (chamber is null)
        {
            return null;
        }

        if (chamber.Status != ChamberStatus.Quarantined)
        {
            throw new InvalidOperationException("Only quarantined chambers can be released back to running state.");
        }

        if (chamber.ExpiresAtUtc <= DateTimeOffset.UtcNow)
        {
            throw new InvalidOperationException("Cannot release an expired chamber; burn it instead.");
        }

        if (chamber.UpstreamTerminated)
        {
            throw new InvalidOperationException("Cannot release a chamber whose upstream session was terminated; burn it instead.");
        }

        // From here on, finish even if the caller disconnects; stopping half-way would leave state and upstream apart.
        var given = reason?.Trim() ?? string.Empty;
        var released = WithTimeLeft(IsSimulated(chamber) ? chamber : await ResumeAsync(chamber).ConfigureAwait(false)) with
        {
            Status = ChamberStatus.Running,
            QuarantinedAtUtc = null,
            QuarantinedBy = null,
            QuarantineReason = null,
            QuarantineWarning = null
        };
        await store.SaveChamberAsync(released, CancellationToken.None).ConfigureAwait(false);
        await NoteAsync(released, actor, "Released", reason).ConfigureAwait(false);
        await AuditAsync(actor, "chamber.quarantine.released", released, "Success", new() { ["reason"] = given }).ConfigureAwait(false);
        logger.LogInformation("Released {Product} detonation chamber {ChamberId} from quarantine by {Actor}: {Reason}", Product, released.ChamberId, actor.Name, given);
        return released;
    }

    public async Task<int> ReapExpiredChambersAsync(CancellationToken ct = default)
    {
        var active = (await store.ListChambersAsync(activeOnly: true, ct).ConfigureAwait(false)).Where(Owns).ToList();
        var now = DateTimeOffset.UtcNow;
        var pending = await store.WorkspacesToEndAsync(ct).ConfigureAwait(false);
        var due = active.Where(chamber => pending.Contains(chamber.ChamberId) || ReasonToEnd(chamber, now) is not null).ToList();

        // While others take their time to end, an administrator can quarantine one that is on the list
        var count = await EndAllAsync(due, chamber => ReasonToEnd(chamber, DateTimeOffset.UtcNow), ct, pending).ConfigureAwait(false);

        // Somebody who is connected to one of these may still be able to go on
        await Parallel.ForEachAsync(
            active.Where(c => c is { Status: ChamberStatus.Quarantined, UpstreamTerminated: false } && c.QuarantineWarning == HoldFailedWarning && ReasonToEnd(c, now) is null),
            new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct },
            async (held, token) =>
            {
                try
                {
                    await QuarantineChamberAsync(held.ChamberId, held.QuarantineReason ?? string.Empty, AuditActor.System("chamber-reaper"), ct: token).ConfigureAwait(false);
                }
                catch (InvalidOperationException)
                {
                    // It has been burned since
                }
            }).ConfigureAwait(false);
        if (now >= _nextKeep)
        {
            _nextKeep = now + KeepInterval;
            foreach (var held in active.Where(c => c is { Status: ChamberStatus.Quarantined, UpstreamTerminated: false } && !IsSimulated(c) && ReasonToEnd(c, now) is null))
            {
                await KeepAsync(held, ct).ConfigureAwait(false);
            }
        }

        return count + await EndMissingAsync(active.Except(due).ToList(), now, ct).ConfigureAwait(false);
    }

    private static int SecondsLeft(DetonationChamber chamber) => (int)Math.Max(0, (chamber.ExpiresAtUtc - DateTimeOffset.UtcNow).TotalSeconds);

    /// <summary>Goes on with the time that the chamber had left before the quarantine, and at least long enough to do something with it.</summary>
    private static DetonationChamber WithTimeLeft(DetonationChamber chamber)
    {
        const int shortest = 60;
        return chamber.HeldSecondsLeft is { } left
            ? chamber with { ExpiresAtUtc = DateTimeOffset.UtcNow.AddSeconds(Math.Max(shortest, left)), HeldSecondsLeft = null }
            : chamber;
    }

    private string? ReasonToEnd(DetonationChamber chamber, DateTimeOffset now) => chamber switch
    {
        // Burns that the product did not confirm. They are repeated however long the chamber was meant to live.
        { Status: ChamberStatus.Terminating } => chamber.BurnReason ?? "The session was not ended before",

        // Nothing waits for this session any more, for example because NineLives was restarted.
        { Status: ChamberStatus.Provisioning } when now - chamber.CreatedAtUtc > ReadyTimeout + LaunchGrace => "The launch was interrupted before the session was ready",
        { HeldSecondsLeft: not null } when chamber.ExpiresAtUtc <= now => "The time for a quarantined session is over: it was burned automatically",
        _ => chamber.ExpiresAtUtc <= now ? "TTL expired: the session was burned automatically" : null
    };

    /// <summary>Several at once, so that one that hangs does not leave the others open.</summary>
    private async Task<int> EndAllAsync(IEnumerable<DetonationChamber> due, Func<DetonationChamber, string?> reasonOf,
        CancellationToken ct, HashSet<string>? pending = null)
    {
        var count = 0;
        await Parallel.ForEachAsync(due, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct }, async (item, token) =>
        {
            try
            {
                if (await BurnAsync(item.ChamberId, reasonOf, AuditActor.System("chamber-reaper"), token,
                    checkRoleCleanup: pending?.Contains(item.ChamberId) == true).ConfigureAwait(false) is { } chamber && IsEnded(chamber))
                {
                    Interlocked.Increment(ref count);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Failed to end {Product} chamber {ChamberId} (expires at {ExpiresAtUtc})", Product, item.ChamberId, item.ExpiresAtUtc);
            }
        }).ConfigureAwait(false);
        return count;
    }

    /// <summary>
    /// Somebody can end a session in the product itself, or the product can do it. Its chamber would keep its place until it
    /// expires. A session has to be missing twice, because one list says little.
    /// </summary>
    private async Task<int> EndMissingAsync(IReadOnlyList<DetonationChamber> active, DateTimeOffset now, CancellationToken ct)
    {
        var expected = active.Where(c => c is { Status: ChamberStatus.Running or ChamberStatus.Quarantined, UpstreamTerminated: false } && !IsSimulated(c) && now - c.CreatedAtUtc > TimeToAppear).ToList();
        if (IsDryRun || !_isListUsable || (now < _nextList && (expected.Count == 0 || _hasListFailed)))
        {
            return 0;
        }

        IReadOnlyList<UpstreamSession>? sessions = null;
        try
        {
            sessions = await ListSessionsAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is UpstreamServiceException or InvalidOperationException)
        {
            logger.LogWarning(ex, "{Product} does not list its sessions, so chambers whose session has ended keep their place until they expire.", Product);
        }

        _nextList = now + IdleListInterval;
        _hasListFailed = sessions is null;
        if (sessions is null)
        {
            return 0;
        }

        var running = sessions.Select(s => KeyOf(s.Id)).ToHashSet(StringComparer.Ordinal);
        var chambers = sessions.Select(s => s.ChamberId).OfType<string>().ToHashSet(StringComparer.Ordinal);
        var missing = expected.Where(c => !running.Contains(KeyOf(c.ContainerId)) && !chambers.Contains(c.ChamberId)).ToList();
        var known = active.Select(c => c.ChamberId).ToHashSet(StringComparer.Ordinal);
        foreach (var leftover in sessions.Where(s => s.ExpiresAtUtc + LeftoverGrace < now && s.ChamberId is not null && !known.Contains(s.ChamberId)))
        {
            await EndLeftoverAsync(leftover, now).ConfigureAwait(false);
        }

        var before = _missing;
        _missing = [.. missing.Select(c => c.ChamberId)];
        var gone = new List<DetonationChamber>();
        foreach (var chamber in missing.Where(c => before.Contains(c.ChamberId)))
        {
            if (await IsGoneAsync(chamber).ConfigureAwait(false))
            {
                gone.Add(chamber);
                continue;
            }

            // A list that is wrong once would end the work of everybody
            logger.LogWarning("{Product} does not list the session of chamber {ChamberId} and does not say that it has ended. Its list is not used any more, so chambers whose session has ended keep their place until they expire.", Product, chamber.ChamberId);
            _isListUsable = false;
            break;
        }

        return await EndAllAsync(gone, _ => $"The session had already ended in {Product}", ct).ConfigureAwait(false);
    }

    /// <summary>A session without a chamber, for example because the disk was full when it started.</summary>
    private async Task EndLeftoverAsync(UpstreamSession session, DateTimeOffset now)
    {
        var stored = await store.GetChamberAsync(session.ChamberId!).ConfigureAwait(false);
        if (stored is null && session.ExpiresAtUtc + LeftoverGrace + QuarantineHold + TimeSpan.FromMinutes(Limits.MaxMinutes) > now)
        {
            // It can belong to another NineLives, which may have quarantined it and released it afterwards
            return;
        }

        var chamber = stored ??
            new DetonationChamber(session.ChamberId!, "unknown", session.Id, string.Empty, default, null, null, 0, 0, string.Empty, string.Empty, string.Empty, ChamberStatus.Burned, "unknown", default, session.ExpiresAtUtc!.Value);
        if (IsEnded(chamber) && await TryEndAsync(chamber with { ContainerId = session.Id }).ConfigureAwait(false))
        {
            await AuditAsync(AuditActor.System("chamber-reaper"), "chamber.burn", chamber with { ContainerId = session.Id }, "Success", new() { ["reason"] = $"{Product} still ran a session of this chamber after its time" }).ConfigureAwait(false);
        }
    }

    /// <summary>The same ID is written with and without dashes.</summary>
    private static string KeyOf(string upstreamId) => upstreamId.Replace("-", string.Empty, StringComparison.Ordinal).ToLowerInvariant();

    private async Task SaveAsync(DetonationChamber chamber)
    {
        await store.SaveChamberAsync(chamber, CancellationToken.None).ConfigureAwait(false);
        await ChamberCaseLink.SyncAsync(store, chamber, logger).ConfigureAwait(false);
    }

    private Task<AuditEntry> AuditAsync(AuditActor actor, string action, DetonationChamber chamber, string outcome, Dictionary<string, string> details)
    {
        details["provider"] = Provider;
        details["caseId"] = chamber.CaseId;
        details[UpstreamIdName] = chamber.ContainerId.Length > 0 ? chamber.ContainerId : "unknown";
        return store.AppendAuditAsync(
            actor: actor.Name,
            actorRole: actor.Role,
            authMethod: actor.AuthMethod,
            sourceIp: actor.SourceIp,
            action: action,
            resourceType: "DetonationChamber",
            resourceId: chamber.ChamberId,
            outcome: outcome,
            detailsJson: AsJson(details));
    }

    private static string AsJson(Dictionary<string, string> details) => JsonSerializer.Serialize(details, OrchestratorJsonContext.Default.DictionaryStringString);

    public void Dispose()
    {
        _allocationLock.Dispose();
        GC.SuppressFinalize(this);
    }
}

/// <summary>
/// Launches with the product that is configured, and leaves every chamber to the one that runs it. So a chamber can still be
/// burned after the setting was changed.
/// </summary>
public sealed class ChamberOrchestrators(ChamberOrchestrator current, ChamberOrchestrator other, IAuditAndCaseStore store) : INekoChamberOrchestrator
{
    public Task<DetonationChamber> LaunchChamberAsync(string caseId, string? targetUrl, string? sampleSha256, NekoBrowserProfile profile, int? ttlMinutes, AuditActor actor, CancellationToken ct = default) =>
        current.LaunchChamberAsync(caseId, targetUrl, sampleSha256, profile, ttlMinutes, actor, ct);

    public async Task<DetonationChamber?> BurnChamberAsync(string chamberId, string reason, AuditActor actor, CancellationToken ct = default) =>
        await (await FindAsync(chamberId, ct).ConfigureAwait(false)).BurnChamberAsync(chamberId, reason, actor, ct).ConfigureAwait(false);

    public async Task<DetonationChamber?> BurnActiveChamberAsync(string chamberId, string reason, AuditActor actor, CancellationToken ct = default) =>
        await (await FindAsync(chamberId, ct).ConfigureAwait(false)).BurnActiveChamberAsync(chamberId, reason, actor, ct).ConfigureAwait(false);

    public async Task<DetonationChamber?> QuarantineChamberAsync(string chamberId, string reason, AuditActor actor, bool terminateUpstreamSession = false, CancellationToken ct = default) =>
        await (await FindAsync(chamberId, ct).ConfigureAwait(false)).QuarantineChamberAsync(chamberId, reason, actor, terminateUpstreamSession, ct).ConfigureAwait(false);

    public async Task<DetonationChamber?> ReleaseChamberAsync(string chamberId, string reason, AuditActor actor, CancellationToken ct = default) =>
        await (await FindAsync(chamberId, ct).ConfigureAwait(false)).ReleaseChamberAsync(chamberId, reason, actor, ct).ConfigureAwait(false);

    public async Task<DetonationChamber?> RecordOpeningAsync(string chamberId, AuditActor actor, CancellationToken ct = default) =>
        await (await FindAsync(chamberId, ct).ConfigureAwait(false)).RecordOpeningAsync(chamberId, actor, ct).ConfigureAwait(false);

    public async Task<DetonationChamber?> ExtendChamberAsync(string chamberId, int minutes, AuditActor actor, CancellationToken ct = default) =>
        await (await FindAsync(chamberId, ct).ConfigureAwait(false)).ExtendChamberAsync(chamberId, minutes, actor, ct).ConfigureAwait(false);

    public Task<string?> GetRoomPasswordAsync(DetonationChamber chamber, CancellationToken ct = default) =>
        (other.Owns(chamber) ? other : current).GetRoomPasswordAsync(chamber, ct);

    public async Task<int> ReapExpiredChambersAsync(CancellationToken ct = default)
    {
        var count = await current.ReapExpiredChambersAsync(ct).ConfigureAwait(false);
        return (await store.ListChambersAsync(activeOnly: true, ct).ConfigureAwait(false)).Any(other.Owns)
            ? count + await other.ReapExpiredChambersAsync(ct).ConfigureAwait(false)
            : count;
    }

    private async Task<ChamberOrchestrator> FindAsync(string chamberId, CancellationToken ct) =>
        await store.GetChamberAsync(chamberId, ct).ConfigureAwait(false) is { } chamber && other.Owns(chamber) ? other : current;
}
