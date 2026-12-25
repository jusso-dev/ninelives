using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Cyberbro;

public sealed class CyberbroClient : ICyberbroClient
{
    private static readonly HashSet<string> MetadataKeys = new(StringComparer.Ordinal)
    {
        "observable",
        "type",
        "reversed_success",
        "extension"
    };

    /// <summary>Cyberbro starts one thread per indicator, and every lookup uses up the API quota of each engine.</summary>
    public const int MaxIndicators = 50;

    /// <summary>How long an analysis may be complete without any result before that is believed.</summary>
    internal TimeSpan EmptyResultGrace { get; init; } = TimeSpan.FromSeconds(3);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IIocExtractor _iocExtractor;
    private readonly CyberbroOptions _options;
    private readonly ILogger<CyberbroClient> _logger;

    public CyberbroClient(
        IHttpClientFactory httpClientFactory,
        IIocExtractor iocExtractor,
        IOptions<CyberbroOptions> options,
        ILogger<CyberbroClient> logger)
    {
        _httpClientFactory = httpClientFactory;
        _iocExtractor = iocExtractor;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<CyberbroAnalysisReport> AnalyzeAsync(
        string rawText,
        IReadOnlyList<string>? engines = null,
        CancellationToken ct = default)
    {
        if (!_options.Enabled)
        {
            return new CyberbroAnalysisReport(
                AnalysisId: string.Empty,
                Completed: false,
                SubmittedIndicators: [],
                EngineResults: [],
                MaliciousEngineCount: 0,
                SuspiciousEngineCount: 0,
                RetrievedAtUtc: DateTimeOffset.UtcNow,
                ErrorMessage: "Cyberbro CTI integration is disabled.");
        }

        if (string.IsNullOrWhiteSpace(rawText))
        {
            return new CyberbroAnalysisReport(
                AnalysisId: string.Empty,
                Completed: false,
                SubmittedIndicators: [],
                EngineResults: [],
                MaliciousEngineCount: 0,
                SuspiciousEngineCount: 0,
                RetrievedAtUtc: DateTimeOffset.UtcNow,
                ErrorMessage: "No text or indicators supplied for Cyberbro analysis.");
        }

        var selectedEngines = engines is { Count: > 0 }
            ? engines.Where(engine => !string.IsNullOrWhiteSpace(engine)).ToList()
            : new List<string>(_options.DefaultEngines);

        // Never the text itself. It is written by attackers, stored by Cyberbro and shown on its pages, and Cyberbro
        // accepts markup inside a URL. An email is also none of a sidecar's business.
        var indicators = _iocExtractor.Extract(rawText).Where(i => i.Type != IocType.Cve).Select(i => i.Value).ToList();
        if (indicators.Count == 0)
        {
            return FailedReport(string.Empty, "The text contains no indicators that can be looked up.");
        }

        var client = CreateCyberbroHttpClient();

        try
        {
            // Step 1: Submit analysis job
            var analyzeRequest = new CyberbroAnalyzeRequest
            {
                Text = string.Join('\n', indicators.Take(MaxIndicators)),
                Engines = selectedEngines
            };

            using var submitContent = JsonContent.Create(
                analyzeRequest,
                OrchestratorJsonContext.Default.CyberbroAnalyzeRequest);

            using var submitResponse = await client.PostAsync("api/analyze", submitContent, ct).ConfigureAwait(false);
            if (!submitResponse.IsSuccessStatusCode)
            {
                var errBody = await submitResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                return FailedReport(
                    string.Empty,
                    $"Cyberbro /api/analyze returned HTTP {(int)submitResponse.StatusCode}: {Truncate(errBody, 200)}");
            }

            var analyzeResponse = await submitResponse.Content.ReadFromJsonAsync(
                OrchestratorJsonContext.Default.CyberbroAnalyzeResponse,
                ct).ConfigureAwait(false);

            var analysisId = analyzeResponse?.AnalysisId;
            if (string.IsNullOrWhiteSpace(analysisId))
            {
                return FailedReport(string.Empty, "Cyberbro /api/analyze did not return a valid analysis_id.");
            }

            // Step 2: Poll until there are results. Cyberbro also reports an analysis that it has not stored yet as
            // complete, and keeps no entry for an indicator whose lookup crashed, so "complete" without any result is
            // believed only when it stays that way.
            var pollInterval = TimeSpan.FromMilliseconds(Math.Clamp(_options.PollIntervalMs, 100, 10_000));
            var timeout = TimeSpan.FromSeconds(Math.Clamp(_options.TimeoutSeconds, 1, 300));
            var deadline = DateTimeOffset.UtcNow + timeout;
            var emptySince = default(DateTimeOffset?);

            while (true)
            {
                CyberbroAnalysisReport? report = null;
                try
                {
                    report = await IsCompleteAsync(client, analysisId, ct).ConfigureAwait(false)
                        ? await ReadResultsAsync(client, analysisId, ct).ConfigureAwait(false)
                        : null;
                }
                catch (HttpRequestException ex)
                {
                    // The analysis goes on without this connection, so asking again is enough
                    _logger.LogDebug(ex, "Asking Cyberbro about analysis {AnalysisId} failed; trying again.", analysisId);
                }

                if (report is not null)
                {
                    if (report.SubmittedIndicators.Count > 0)
                    {
                        // It also keeps no entry for one whose lookup crashed
                        var answered = report.SubmittedIndicators.ToHashSet(StringComparer.OrdinalIgnoreCase);
                        return report with { SkippedIndicatorCount = indicators.Count(i => !answered.Contains(i)) };
                    }

                    emptySince ??= DateTimeOffset.UtcNow;
                    if (DateTimeOffset.UtcNow - emptySince >= EmptyResultGrace)
                    {
                        return FailedReport(analysisId, report.ErrorMessage ?? "Cyberbro finished without a result for any indicator.");
                    }
                }
                else
                {
                    emptySince = null;
                }

                var remaining = deadline - DateTimeOffset.UtcNow;
                if (remaining <= TimeSpan.Zero)
                {
                    return FailedReport(analysisId, $"Cyberbro analysis '{analysisId}' did not complete within {timeout.TotalSeconds:0}s.");
                }

                await Task.Delay(remaining < pollInterval ? remaining : pollInterval, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Cyberbro CTI lookup failed; continuing SOAR triage gracefully.");
            return FailedReport(string.Empty, $"Cyberbro unreachable or failed: {ex.Message}");
        }
    }

    private static async Task<bool> IsCompleteAsync(HttpClient client, string analysisId, CancellationToken ct)
    {
        using var response = await client.GetAsync($"api/is_analysis_complete/{Uri.EscapeDataString(analysisId)}", ct).ConfigureAwait(false);
        return response.IsSuccessStatusCode &&
               (await response.Content.ReadFromJsonAsync(OrchestratorJsonContext.Default.CyberbroStatusResponse, ct).ConfigureAwait(false))?.Complete == true;
    }

    private static async Task<CyberbroAnalysisReport> ReadResultsAsync(HttpClient client, string analysisId, CancellationToken ct)
    {
        using var response = await client.GetAsync($"api/results/{Uri.EscapeDataString(analysisId)}", ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            return FailedReport(analysisId, $"Cyberbro /api/results/{analysisId} returned HTTP {(int)response.StatusCode}: {Truncate(body, 200)}");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var document = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
        return ParseResultsDocument(analysisId, document.RootElement);
    }

    /// <summary>Reads Cyberbro's answer: one object per indicator, holding one property per engine that was asked.</summary>
    public static CyberbroAnalysisReport ParseResultsDocument(string analysisId, JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Array)
        {
            return FailedReport(analysisId, "Cyberbro returned results in an unknown format.");
        }

        var indicators = new List<string>();
        var results = new List<CyberbroEngineResult>();
        foreach (var item in root.EnumerateArray())
        {
            // An indicator whose lookup failed as a whole is null
            if (item.ValueKind != JsonValueKind.Object ||
                !item.TryGetProperty("observable", out var observable) ||
                observable.ValueKind != JsonValueKind.String ||
                observable.GetString() is not { Length: > 0 } indicator)
            {
                continue;
            }

            indicators.Add(indicator);
            foreach (var engine in item.EnumerateObject().Where(p => !MetadataKeys.Contains(p.Name)))
            {
                if (engine.Value.ValueKind == JsonValueKind.Null)
                {
                    results.Add(new CyberbroEngineResult(
                        engine.Name, indicator, CyberbroAnalysisReport.NoAnswer, ThreatVerdict.Unknown,
                        "No answer. The engine has no record of it, needs an API key or could not be reached."));
                    continue;
                }

                var (verdict, summary) = CyberbroVerdicts.Read(engine.Name, indicator, engine.Value);
                results.Add(new CyberbroEngineResult(engine.Name, indicator, "completed", verdict, Truncate(summary, 240)));
            }
        }

        return CyberbroAnalysisReport.FromResults(analysisId, indicators, results, DateTimeOffset.UtcNow);
    }

    private static CyberbroAnalysisReport FailedReport(string analysisId, string message) =>
        new(
            AnalysisId: analysisId,
            Completed: false,
            SubmittedIndicators: [],
            EngineResults: [],
            MaliciousEngineCount: 0,
            SuspiciousEngineCount: 0,
            RetrievedAtUtc: DateTimeOffset.UtcNow,
            ErrorMessage: message);

    private static string Truncate(string text, int maxLength) =>
        text.Length <= maxLength ? text : text[..maxLength] + "...";

    private HttpClient CreateCyberbroHttpClient()
    {
        var client = _httpClientFactory.CreateClient("cyberbro");
        if (client.BaseAddress is null && !string.IsNullOrWhiteSpace(_options.BaseUrl))
        {
            client.BaseAddress = new Uri(_options.BaseUrl.TrimEnd('/') + "/");
        }

        return client;
    }
}
