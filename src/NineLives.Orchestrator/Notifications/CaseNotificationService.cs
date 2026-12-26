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
/// case, so a restart neither loses a message nor repeats one.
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

    // Teams takes four requests a second, and a person far fewer
    private const int MaxMessagesAtOnce = 5;
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan OnlySince = TimeSpan.FromHours(24);
    private static readonly TimeSpan SameThingAgain = TimeSpan.FromHours(1);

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
        var open = await store.QueryCasesAsync(new CaseQuery([CaseStatus.Open], Unassigned: true, MostUrgentFirst: true, Limit: maxCases) { CreatedAfter = now - OnlySince, NotNotified = true }, ct).ConfigureAwait(false);
        var (tries, sent, rest) = (0, 0, new List<CaseSummary>());
        foreach (var group in open.Cases.Where(c => c.TriagedAtUtc is not null && Automation.IsName(c.CreatedBy) && IsWorthAMessage(c)).GroupBy(c => SameEmail.IsTitle(c.Title) ? c.Title : c.CaseId, StringComparer.Ordinal))
        {
            // What a colleague has written matters more than how often the email came
            var cases = group.OrderByDescending(HasWords).ToList();
            if (!HasWords(cases[0]) && await WasToldAsync(cases, now, ct).ConfigureAwait(false))
            {
                // Forty people report the same email in one morning
                await MarkAsync(cases, now).ConfigureAwait(false);
            }
            else if (tries == MaxMessagesAtOnce)
            {
                rest.AddRange(cases);
            }
            else if (await store.GetCaseAsync(cases[0].CaseId, ct).ConfigureAwait(false) is { } first)
            {
                tries++;
                var problem = await SendAsync(TeamsCard.ForCase(first, cases.Count - 1, sentinelOptions.Value.PublicPortalBaseUrl, now), first.CaseId, cases.Count, ct).ConfigureAwait(false);
                if (problem is null)
                {
                    await MarkAsync(cases, now).ConfigureAwait(false);
                    sent++;
                }
                else if (!problem.IsAboutMessage)
                {
                    return sent;
                }
            }
        }

        if (rest.Count > 0 && await SendAsync(TeamsCard.ForMany(rest.Count, sentinelOptions.Value.PublicPortalBaseUrl), "queue", rest.Count, ct).ConfigureAwait(false) is null)
        {
            await MarkAsync(rest, now).ConfigureAwait(false);
            sent++;
        }

        return sent;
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

    /// <summary>A colleague who writes something with a report can have entered a password, whatever the verdict is.</summary>
    private bool IsWorthAMessage(CaseSummary c) => c.Verdict >= options.Value.MinimumVerdict || HasWords(c);

    private static bool HasWords(CaseSummary c) => c.ReporterMessage is not null && c.IsReporterConfirmed is true && c.Verdict != ThreatVerdict.Benign;

    /// <summary>True when a message in the last hour was about the same email, and it was not less dangerous then.</summary>
    private async Task<bool> WasToldAsync(List<CaseSummary> cases, DateTimeOffset now, CancellationToken ct) =>
        SameEmail.IsTitle(cases[0].Title) && (await store.QueryCasesAsync(new CaseQuery(Limit: 200) { Title = cases[0].Title, ChangedSince = now - SameThingAgain }, ct).ConfigureAwait(false)).Cases
            .Any(c => c.NotifiedAtUtc > now - SameThingAgain && c.Verdict >= cases.Max(other => other.Verdict));

    private async Task MarkAsync(IEnumerable<CaseSummary> cases, DateTimeOffset now)
    {
        foreach (var c in cases)
        {
            await store.UpdateCaseAsync(c.CaseId, current => current with { NotifiedAtUtc = now }, CancellationToken.None).ConfigureAwait(false);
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
