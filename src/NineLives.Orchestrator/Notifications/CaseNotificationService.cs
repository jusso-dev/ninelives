using System.Globalization;
using System.Net.Http.Headers;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Connections;
using NineLives.Orchestrator.Workflow;

namespace NineLives.Orchestrator.Notifications;

/// <summary>
/// Tells a channel of Teams about dangerous cases that a playbook has brought in and nobody has taken yet. Somebody who
/// uploads a file sees the result, but nobody sees an email that was reported at night. What was told is stored with the
/// case, so a restart neither loses a message nor repeats one. Several reports are one message only when they are about the
/// same email as <see cref="SameEmail"/> sees it, because the sender chooses the subject.
/// </summary>
public sealed class CaseNotificationService(
    IAuditAndCaseStore store,
    IHttpClientFactory clients,
    IOptions<NotificationOptions> options,
    IOptions<SentinelOptions> sentinelOptions,
    TimeProvider clock,
    ILogger<CaseNotificationService> logger) : BackgroundService
{
    public const string ClientName = "notifications";
    private const string Action = "notification.send";

    // Whoever can write to the mailbox for reports must not be able to bury a message below a hundred others
    private const int MaxMessagesAtOnce = 5;
    private const int MaxMessagesInAnHour = 20;
    private static readonly TimeSpan BetweenSummaries = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan OnlySince = TimeSpan.FromHours(24);
    private static readonly TimeSpan SameEmailAgain = TimeSpan.FromHours(1);

    // Lost with a restart. Then a campaign that goes on is told once more.
    private readonly Dictionary<object, (DateTimeOffset AtUtc, ThreatVerdict Verdict)> _told = [];
    private readonly HashSet<object> _refused = [];
    private readonly Queue<DateTimeOffset> _sentAt = [];
    private DateTimeOffset _summaryAt;
    private bool _isFailing;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (options.Value.Address is null)
        {
            return;
        }

        try
        {
            while (true)
            {
                await Task.Delay(Interval, clock, stoppingToken).ConfigureAwait(false);
                try
                {
                    await TellAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "The messages about new cases could not be sent.");
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // The service stops
        }
    }

    /// <summary>One round. Returns how many messages were sent.</summary>
    public async Task<int> TellAsync(CancellationToken ct)
    {
        if (options.Value.Address is null)
        {
            return 0;
        }

        const int maxCases = 200;
        var now = clock.GetUtcNow();
        while (_sentAt.TryPeek(out var oldest) && oldest <= now.AddHours(-1))
        {
            _sentAt.Dequeue();
        }

        foreach (var old in _told.Where(t => t.Value.AtUtc <= now - SameEmailAgain).Select(t => t.Key).ToList())
        {
            _told.Remove(old);
        }

        var untold = (await store.QueryCasesAsync(new CaseQuery([CaseStatus.Open], Unassigned: true, MostUrgentFirst: true, Limit: maxCases) { CreatedAfter = now - OnlySince, UntoldFrom = options.Value.MinimumVerdict }, ct).ConfigureAwait(false)).Cases;
        var mayAddUp = now >= _summaryAt + BetweenSummaries;
        if (untold.Count == 0 || (_sentAt.Count >= MaxMessagesInAnHour && !mayAddUp && !untold[0].HasWordsOfColleague))
        {
            return 0;
        }

        var (tries, sent, rest) = (0, 0, new List<CaseSummary>());
        foreach (var (about, group) in await GroupAsync(untold, ct).ConfigureAwait(false))
        {
            var cases = group.OrderByDescending(c => c.Verdict).ThenByDescending(c => c.HasWordsOfColleague).ToList();
            var worst = cases[0];
            var written = cases.Where(c => c.HasWordsOfColleague).ToList();
            if (written.Count == 0 && _told.TryGetValue(about, out var told) && told.Verdict >= worst.Verdict)
            {
                // Forty people report the same email in one morning
                await MarkAsync(cases, told.AtUtc, told.Verdict).ConfigureAwait(false);
            }
            else if (_refused.Contains(about) || (written.Count == 0 && (tries == MaxMessagesAtOnce || _sentAt.Count >= MaxMessagesInAnHour)))
            {
                rest.AddRange(cases);
            }
            else if (tries < MaxMessagesAtOnce && await store.GetCaseAsync(worst.CaseId, ct).ConfigureAwait(false) is { } first)
            {
                // What does not fit into this message is the next one
                var shown = written.Take(TeamsCard.MaxReporters).ToList();
                var covered = cases.Where(c => !c.HasWordsOfColleague || shown.Contains(c)).ToList();
                tries++;
                var problem = await SendAsync(TeamsCard.ForCase(first, covered.Count - 1, shown, sentinelOptions.Value.PublicPortalBaseUrl, now), first.CaseId, covered.Count, ct).ConfigureAwait(false);
                if (problem is null)
                {
                    await MarkAsync(covered, now, worst.Verdict).ConfigureAwait(false);
                    _told[about] = (now, worst.Verdict);
                    _sentAt.Enqueue(now);
                    sent++;
                }
                else if (problem.IsAboutMessage)
                {
                    _refused.Add(about);
                    rest.AddRange(cases);
                }
                else
                {
                    return sent;
                }
            }
        }

        if (rest.Count > 0 && mayAddUp && await SendAsync(TeamsCard.ForMany(rest.Count, sentinelOptions.Value.PublicPortalBaseUrl), "queue", rest.Count, ct).ConfigureAwait(false) is null)
        {
            foreach (var c in rest)
            {
                await MarkAsync([c], now, c.Verdict).ConfigureAwait(false);
            }

            _summaryAt = now;
            _refused.Clear();
            sent++;
        }

        return sent;
    }

    /// <summary>Those about the same email together. Many different incidents of Sentinel have the same title, and each of them is on its own.</summary>
    private async Task<List<(object About, List<CaseSummary> Cases)>> GroupAsync(IReadOnlyList<CaseSummary> cases, CancellationToken ct)
    {
        var groups = new List<(object About, List<CaseSummary> Cases)>();
        var known = new Dictionary<object, List<CaseSummary>>();
        foreach (var c in cases)
        {
            object about = await store.GetCaseAsync(c.CaseId, ct).ConfigureAwait(false) is { } whole && SameEmail.KeyOf(whole) is { } email ? email : c.CaseId;
            if (known.TryGetValue(about, out var group))
            {
                group.Add(c);
            }
            else
            {
                known[about] = [c];
                groups.Add((about, known[about]));
            }
        }

        return groups;
    }

    /// <summary>Returns what is wrong, or null when Teams has taken the message.</summary>
    public async Task<string?> SendTestAsync(AuditActor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (options.Value.Address is not { } address)
        {
            return "Notifications:WebhookUrl is not set, or is no https address.";
        }

        var problem = await PostAsync(TeamsCard.ForTest(actor.Name, sentinelOptions.Value.PublicPortalBaseUrl), ct).ConfigureAwait(false);
        await store.AppendAuditAsync(new LedgerEntry(actor, "notification.test", "Channel", "teams", problem is null ? "Success" : "Failed", new() { ["to"] = address.Host, ["problem"] = problem?.Text ?? string.Empty })).ConfigureAwait(false);
        return problem?.Text;
    }

    private async Task MarkAsync(IEnumerable<CaseSummary> cases, DateTimeOffset toldAt, ThreatVerdict verdict)
    {
        foreach (var c in cases)
        {
            await store.UpdateCaseAsync(c.CaseId, current => current with { NotifiedAtUtc = toldAt, NotifiedVerdict = verdict }, CancellationToken.None).ConfigureAwait(false);
        }
    }

    private async Task<Problem?> SendAsync(byte[] message, string caseId, int count, CancellationToken ct)
    {
        var problem = await PostAsync(message, ct).ConfigureAwait(false);
        if (problem is null || !_isFailing)
        {
            // An outage has one entry, and not one every 30 seconds
            await store.AppendAuditAsync(new LedgerEntry(
                AuditActor.System("notifications"), Action, "InvestigationCase", caseId, problem is null ? "Success" : "Failed",
                new() { ["to"] = options.Value.Address!.Host, ["cases"] = count.ToString(CultureInfo.InvariantCulture), ["problem"] = problem?.Text ?? string.Empty })).ConfigureAwait(false);
        }

        if (problem is not null && !_isFailing)
        {
            logger.LogWarning("Teams did not take a message about case {CaseId}. NineLives tries again every 30 seconds. {Problem}", caseId, problem.Text);
        }

        _isFailing = problem is not null;
        return problem;
    }

    /// <summary>The address is a secret, so no message about a failure has it.</summary>
    private async Task<Problem?> PostAsync(byte[] message, CancellationToken ct)
    {
        using var content = new ByteArrayContent(message);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        try
        {
            using var response = await clients.CreateClient(ClientName).PostAsync(options.Value.Address, content, ct).ConfigureAwait(false);
            return (int)response.StatusCode switch
            {
                < 300 => null,
                400 or 413 => new($"The workflow does not take this message (HTTP {(int)response.StatusCode}).", IsAboutMessage: true),
                401 or 403 or 404 or 410 => new($"The workflow does not take messages (HTTP {(int)response.StatusCode}). It was probably deleted or switched off, or its address has changed."),
                429 => new("Too many messages for now (HTTP 429)."),
                var status => new($"The workflow answered HTTP {status}.")
            };
        }
        catch (HttpRequestException ex)
        {
            return new($"No connection: {ex.GetBaseException().Message}");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new("No answer in time.");
        }
    }

    /// <param name="IsAboutMessage">True when another message can still arrive.</param>
    private sealed record Problem(string Text, bool IsAboutMessage = false);
}
