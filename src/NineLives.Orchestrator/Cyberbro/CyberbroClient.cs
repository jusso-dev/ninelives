using System.Buffers;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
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

    private const int MaxSummary = 240;
    private const int MaxControlResponseBytes = 64 * 1024;
    internal const int MaxResultsResponseBytes = 4 * 1024 * 1024;
    private const string QueryLeftOut = " (asked without the part from the first ? or # on)";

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
        if (selectedEngines.Count == 0)
        {
            return FailedReport(string.Empty, "No engine is selected in Cyberbro:DefaultEngines.");
        }

        // Never the text itself. It is written by attackers, stored by Cyberbro and shown on its pages, and Cyberbro
        // accepts markup inside a URL. An email is also none of a sidecar's business.
        var questions = _iocExtractor.Extract(rawText).Where(CanBeLookedUp).Select(i => new Question(i.Value, AsAsked(i))).ToList();
        if (questions.Count == 0)
        {
            return FailedReport(string.Empty, "The text contains no indicators that can be looked up. Email addresses and what is inside a network are left out.");
        }

        // Cyberbro passes over a domain that is also a part of a URL, although some engines know only one of the two. So
        // these domains get an analysis of their own.
        var asked = questions.Take(MaxIndicators).ToList();
        var addresses = asked.Where(q => q.Asked.Contains("://", StringComparison.Ordinal)).Select(q => q.Asked).ToList();
        var batches = asked.ToLookup(q => !q.Asked.Contains("://", StringComparison.Ordinal) && addresses.Exists(url => url.Contains(q.Asked, StringComparison.Ordinal)));
        var reports = await Task.WhenAll(new[] { false, true }.Where(batches.Contains).Select(isPartOfUrl => AskAsync([.. batches[isPartOfUrl].Select(q => q.Asked).Distinct(StringComparer.Ordinal)], selectedEngines, ct))).ConfigureAwait(false);
        return Combine(questions, asked, reports);
    }

    /// <param name="Indicator">How NineLives writes it.</param>
    /// <param name="Asked">How Cyberbro reads it.</param>
    private sealed record Question(string Indicator, string Asked);

    /// <summary>
    /// False for names and addresses inside a network. They mean something else everywhere, and the engines would be told
    /// about them. A private IP address alone stays inside Cyberbro, which asks only Defender about it. An email address is
    /// more often that of the victim than of the sender, and no engine is asked about one by default.
    /// </summary>
    public static bool CanBeLookedUp(ExtractedIoc ioc) => ioc.Type switch
    {
        IocType.Cve or IocType.Email => false,
        IocType.Domain => !IndicatorPolicy.IsInsideNetwork(ioc.Value),
        IocType.Url => Uri.TryCreate(ioc.Value, UriKind.Absolute, out var uri) && !IndicatorPolicy.IsInsideNetwork(uri.SafeHost()),
        _ => true
    };

    /// <summary>
    /// Cyberbro ends a URL at a question mark and reads what follows as more indicators, for example the address of the
    /// victim, which can also be behind a number sign. It finds only the first half of a shortened IPv6 address, which is another one.
    /// </summary>
    private static string AsAsked(ExtractedIoc ioc)
    {
        const int scheme = 9;
        return ioc.Type switch
        {
            IocType.Url when ioc.Value.Length > scheme && ioc.Value.AsSpan(scheme).IndexOfAny(EndOfUrl) is var end and >= 0 => ioc.Value[..(scheme + end)],
            IocType.IpAddress when IPAddress.TryParse(ioc.Value, out var address) && address.AddressFamily == AddressFamily.InterNetworkV6 =>
                string.Join(':', address.GetAddressBytes().Chunk(2).Select(pair => $"{pair[0]:x2}{pair[1]:x2}")),
            _ => ioc.Value
        };
    }

    private static readonly SearchValues<char> EndOfUrl = SearchValues.Create(" \t\r\n<>\"'?#,;[]{}");

    /// <summary>Gives the answers back to the indicators that were asked about, and counts those that got none.</summary>
    private static CyberbroAnalysisReport Combine(List<Question> questions, List<Question> asked, CyberbroAnalysisReport[] reports)
    {
        var completed = reports.Where(r => r.Completed).ToList();
        if (completed.Count == 0)
        {
            return reports[0];
        }

        // Index only indicators that were actually asked (accepting both the expanded Asked form and canonical Indicator form, e.g. compressed IPv6).
        var known = asked
            .SelectMany(q => IndicatorComparer.Instance.Equals(q.Asked, q.Indicator)
                ? new[] { (Key: q.Asked, Question: q) }
                : new[] { (Key: q.Asked, Question: q), (Key: q.Indicator, Question: q) })
            .ToLookup(pair => pair.Key, pair => pair.Question, IndicatorComparer.Instance);
        // Reject unrequested observables so a broken or dishonest Cyberbro cannot inject results from another sample.
        IEnumerable<string> Named(string answered) => known.Contains(answered) ? known[answered].Select(q => q.Indicator).Distinct(IndicatorComparer.Instance) : [];
        var indicators = completed.SelectMany(r => r.SubmittedIndicators).SelectMany(Named).Distinct(IndicatorComparer.Instance).ToList();
        if (indicators.Count == 0)
        {
            return FailedReport(completed[0].AnalysisId, "Cyberbro returned results only for indicators that were not requested.") with
            {
                SkippedIndicatorCount = questions.Count
            };
        }

        var results = completed.SelectMany(r => r.EngineResults)
            .SelectMany(r => Named(r.Indicator).Select(name => (Result: r, Name: name, IsShortened: name.Length > r.Indicator.Length && name.Contains("://", StringComparison.Ordinal))))
            .Select(a => a.Result with
            {
                Indicator = a.Name,

                // Behind the question mark can be another address, to which a harmless one sends its visitors
                Verdict = a.IsShortened && a.Result.Verdict == ThreatVerdict.Benign ? ThreatVerdict.Unknown : a.Result.Verdict,
                Summary = a.IsShortened ? $"{Truncate(a.Result.Summary, MaxSummary - QueryLeftOut.Length)}{QueryLeftOut}" : a.Result.Summary
            })

            // Keep the strongest verdict when an engine answers more than once (e.g. Malicious before Benign, answered before NoAnswer).
            .OrderBy(r => r.Status == CyberbroAnalysisReport.NoAnswer)
            .ThenByDescending(r => VerdictRank(r.Verdict))
            .GroupBy(r => r.EngineName).SelectMany(engine => engine.DistinctBy(r => r.Indicator, IndicatorComparer.Instance))
            .ToList();
        var answered = indicators.ToHashSet(IndicatorComparer.Instance);
        return CyberbroAnalysisReport.FromResults(completed[0].AnalysisId, indicators, results, DateTimeOffset.UtcNow) with
        {
            // It also keeps no entry for one whose lookup crashed
            SkippedIndicatorCount = questions.Count(q => !answered.Contains(q.Indicator))
        };

        static int VerdictRank(ThreatVerdict verdict) => verdict switch
        {
            ThreatVerdict.Malicious => 3,
            ThreatVerdict.Suspicious => 2,
            ThreatVerdict.Benign => 1,
            _ => 0
        };
    }

    private async Task<CyberbroAnalysisReport> AskAsync(IReadOnlyList<string> indicators, List<string> engines, CancellationToken ct)
    {
        var client = CreateCyberbroHttpClient();

        var timeout = TimeSpan.FromSeconds(Math.Clamp(_options.TimeoutSeconds, 1, 300));
        var deadline = DateTimeOffset.UtcNow + timeout;

        try
        {
            // Step 1: Submit analysis job (bounded by the overall analysis deadline across both headers and body read)
            var analyzeRequest = new CyberbroAnalyzeRequest
            {
                Text = string.Join('\n', indicators),
                Engines = engines
            };

            using var submitContent = JsonContent.Create(
                analyzeRequest,
                OrchestratorJsonContext.Default.CyberbroAnalyzeRequest);

            using var submitCts = CreateBoundedRequestCts(deadline, ct);
            using var submitRequest = new HttpRequestMessage(HttpMethod.Post, "api/analyze")
            {
                Content = submitContent
            };
            using var submitResponse = await client.SendAsync(submitRequest, HttpCompletionOption.ResponseHeadersRead, submitCts.Token).ConfigureAwait(false);
            if (!submitResponse.IsSuccessStatusCode)
            {
                var errBytes = await ReadBoundedAsync(submitResponse.Content, MaxControlResponseBytes, submitCts.Token).ConfigureAwait(false);
                var errBody = errBytes is null ? "response exceeded size limit" : System.Text.Encoding.UTF8.GetString(errBytes);
                return FailedReport(
                    string.Empty,
                    $"Cyberbro /api/analyze returned HTTP {(int)submitResponse.StatusCode}: {Truncate(errBody, 200)}");
            }

            var submitBytes = await ReadBoundedAsync(submitResponse.Content, MaxControlResponseBytes, submitCts.Token).ConfigureAwait(false);
            if (submitBytes is null)
            {
                return FailedReport(string.Empty, "Cyberbro /api/analyze response exceeded the 64 KiB safety limit.");
            }

            var analyzeResponse = JsonSerializer.Deserialize(
                submitBytes,
                OrchestratorJsonContext.Default.CyberbroAnalyzeResponse);

            var analysisId = analyzeResponse?.AnalysisId;
            if (string.IsNullOrWhiteSpace(analysisId))
            {
                return FailedReport(string.Empty, "Cyberbro /api/analyze did not return a valid analysis_id.");
            }

            // Step 2: Poll until there are results. Cyberbro also reports an analysis that it has not stored yet as
            // complete, and keeps no entry for an indicator whose lookup crashed, so "complete" without any result is
            // believed only when it stays that way.
            var pollInterval = TimeSpan.FromMilliseconds(Math.Clamp(_options.PollIntervalMs, 100, 10_000));
            var emptySince = default(DateTimeOffset?);

            while (true)
            {
                if (deadline - DateTimeOffset.UtcNow <= TimeSpan.Zero)
                {
                    return FailedReport(analysisId, $"Cyberbro analysis '{analysisId}' did not complete within {timeout.TotalSeconds:0}s.");
                }

                CyberbroAnalysisReport? report = null;
                try
                {
                    using var pollCts = CreateBoundedRequestCts(deadline, ct);
                    report = await IsCompleteAsync(client, analysisId, pollCts.Token).ConfigureAwait(false)
                        ? await ReadResultsAsync(client, analysisId, pollCts.Token).ConfigureAwait(false)
                        : null;
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    return FailedReport(analysisId, $"Cyberbro analysis '{analysisId}' did not complete within {timeout.TotalSeconds:0}s.");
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
                        return report;
                    }

                    // Do not loop for EmptyResultGrace on explicit failures such as oversized (>4 MiB) or malformed payloads;
                    // only wait out empty results or temporary 404s while Cyberbro finishes storing a fresh analysis.
                    if (!report.Completed && report.ErrorMessage is not null && !report.ErrorMessage.Contains("returned HTTP 404:", StringComparison.Ordinal))
                    {
                        return report;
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
        catch (OperationCanceledException)
        {
            return FailedReport(string.Empty, $"Cyberbro request timed out after {timeout.TotalSeconds:0}s.");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Cyberbro CTI lookup failed; continuing SOAR triage gracefully.");
            return FailedReport(string.Empty, $"Cyberbro unreachable or failed: {ex.Message}");
        }
    }

    private static CancellationTokenSource CreateBoundedRequestCts(DateTimeOffset deadline, CancellationToken callerCt)
    {
        var remaining = deadline - DateTimeOffset.UtcNow;
        var cts = CancellationTokenSource.CreateLinkedTokenSource(callerCt);
        cts.CancelAfter(remaining > TimeSpan.Zero ? remaining : TimeSpan.FromMilliseconds(1));
        return cts;
    }

    private static async Task<bool> IsCompleteAsync(HttpClient client, string analysisId, CancellationToken ct)
    {
        using var response = await client.GetAsync($"api/is_analysis_complete/{Uri.EscapeDataString(analysisId)}", HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            return false;
        }

        var bytes = await ReadBoundedAsync(response.Content, MaxControlResponseBytes, ct).ConfigureAwait(false);
        return bytes is not null &&
               JsonSerializer.Deserialize(bytes, OrchestratorJsonContext.Default.CyberbroStatusResponse)?.Complete == true;
    }

    private static async Task<CyberbroAnalysisReport> ReadResultsAsync(HttpClient client, string analysisId, CancellationToken ct)
    {
        using var response = await client.GetAsync($"api/results/{Uri.EscapeDataString(analysisId)}", HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            var errBytes = await ReadBoundedAsync(response.Content, MaxControlResponseBytes, ct).ConfigureAwait(false);
            var body = errBytes is null ? "response exceeded size limit" : System.Text.Encoding.UTF8.GetString(errBytes);
            return FailedReport(analysisId, $"Cyberbro /api/results/{analysisId} returned HTTP {(int)response.StatusCode}: {Truncate(body, 200)}");
        }

        if (response.Content.Headers.ContentLength is > MaxResultsResponseBytes)
        {
            return FailedReport(analysisId, "Cyberbro response exceeded the 4 MiB safety limit.");
        }

        var bytes = await ReadBoundedAsync(response.Content, MaxResultsResponseBytes, ct).ConfigureAwait(false);
        if (bytes is null)
        {
            return FailedReport(analysisId, "Cyberbro response exceeded the 4 MiB safety limit.");
        }

        using var document = JsonDocument.Parse(bytes);
        return ParseResultsDocument(analysisId, document.RootElement);
    }

    private static async Task<byte[]?> ReadBoundedAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        if (content.Headers.ContentLength is { } declared && declared > maxBytes)
        {
            return null;
        }

        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream(Math.Min(maxBytes, 16 * 1024));
        var buffer = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            var total = 0;
            while (true)
            {
                var read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                if (read == 0)
                {
                    return ms.ToArray();
                }

                total += read;
                if (total > maxBytes)
                {
                    return null;
                }

                ms.Write(buffer, 0, read);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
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
                results.Add(new CyberbroEngineResult(engine.Name, indicator, "completed", verdict, Truncate(summary, MaxSummary)));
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
