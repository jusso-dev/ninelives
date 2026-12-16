using System.Net.Http.Json;
using System.Text;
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
    private static readonly HashSet<string> MetadataKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "observable",
        "indicator",
        "type",
        "reversed_success",
        "analysis_id",
        "timestamp",
        "error"
    };

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly CyberbroOptions _options;
    private readonly ILogger<CyberbroClient> _logger;

    public CyberbroClient(
        IHttpClientFactory httpClientFactory,
        IOptions<CyberbroOptions> options,
        ILogger<CyberbroClient> logger)
    {
        _httpClientFactory = httpClientFactory;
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
            ? new List<string>(engines)
            : new List<string>(_options.DefaultEngines);

        var client = CreateCyberbroHttpClient();

        try
        {
            // Step 1: Submit analysis job
            var analyzeRequest = new CyberbroAnalyzeRequest
            {
                Text = rawText,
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

            // Step 2: Poll for completion
            var pollInterval = TimeSpan.FromMilliseconds(Math.Clamp(_options.PollIntervalMs, 100, 10_000));
            var timeout = TimeSpan.FromSeconds(Math.Clamp(_options.TimeoutSeconds, 1, 300));
            var deadline = DateTimeOffset.UtcNow + timeout;
            var completed = false;

            while (DateTimeOffset.UtcNow < deadline)
            {
                using var statusResponse = await client
                    .GetAsync($"api/is_analysis_complete/{Uri.EscapeDataString(analysisId)}", ct)
                    .ConfigureAwait(false);

                if (statusResponse.IsSuccessStatusCode)
                {
                    var statusPayload = await statusResponse.Content.ReadFromJsonAsync(
                        OrchestratorJsonContext.Default.CyberbroStatusResponse,
                        ct).ConfigureAwait(false);

                    if (statusPayload?.Complete == true)
                    {
                        completed = true;
                        break;
                    }
                }

                var remaining = deadline - DateTimeOffset.UtcNow;
                if (remaining <= TimeSpan.Zero)
                {
                    break;
                }

                await Task.Delay(remaining < pollInterval ? remaining : pollInterval, ct).ConfigureAwait(false);
            }

            if (!completed)
            {
                return FailedReport(
                    analysisId,
                    $"Cyberbro analysis '{analysisId}' did not complete within {timeout.TotalSeconds:0}s.");
            }

            // Step 3: Fetch and parse dynamic per-engine JSON results using AOT-safe JsonDocument
            using var resultsResponse = await client
                .GetAsync($"api/results/{Uri.EscapeDataString(analysisId)}", ct)
                .ConfigureAwait(false);

            if (!resultsResponse.IsSuccessStatusCode)
            {
                var errBody = await resultsResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                return FailedReport(
                    analysisId,
                    $"Cyberbro /api/results/{analysisId} returned HTTP {(int)resultsResponse.StatusCode}: {Truncate(errBody, 200)}");
            }

            await using var stream = await resultsResponse.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);

            return ParseResultsDocument(analysisId, document.RootElement);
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

    public static CyberbroAnalysisReport ParseResultsDocument(string analysisId, JsonElement root)
    {
        var indicators = new List<string>();
        var indicatorSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var engineResults = new List<CyberbroEngineResult>();

        if (root.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in root.EnumerateArray())
            {
                ParseObservableObject(item, null, indicators, indicatorSet, engineResults);
            }
        }
        else if (root.ValueKind == JsonValueKind.Object)
        {
            if (root.TryGetProperty("results", out var resultsProp) && resultsProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in resultsProp.EnumerateArray())
                {
                    ParseObservableObject(item, null, indicators, indicatorSet, engineResults);
                }
            }
            else if (root.TryGetProperty("observable", out _) || root.TryGetProperty("indicator", out _))
            {
                ParseObservableObject(root, null, indicators, indicatorSet, engineResults);
            }
            else
            {
                foreach (var prop in root.EnumerateObject())
                {
                    if (prop.Value.ValueKind == JsonValueKind.Object)
                    {
                        ParseObservableObject(prop.Value, prop.Name, indicators, indicatorSet, engineResults);
                    }
                }
            }
        }

        var maliciousCount = 0;
        var suspiciousCount = 0;
        foreach (var r in engineResults)
        {
            if (r.Verdict == ThreatVerdict.Malicious)
            {
                maliciousCount++;
            }
            else if (r.Verdict == ThreatVerdict.Suspicious)
            {
                suspiciousCount++;
            }
        }

        return new CyberbroAnalysisReport(
            AnalysisId: analysisId,
            Completed: true,
            SubmittedIndicators: indicators,
            EngineResults: engineResults,
            MaliciousEngineCount: maliciousCount,
            SuspiciousEngineCount: suspiciousCount,
            RetrievedAtUtc: DateTimeOffset.UtcNow);
    }

    private static void ParseObservableObject(
        JsonElement element,
        string? fallbackIndicator,
        List<string> indicators,
        HashSet<string> indicatorSet,
        List<CyberbroEngineResult> engineResults)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        var indicator = TryGetStringProperty(element, "observable")
                        ?? TryGetStringProperty(element, "indicator")
                        ?? fallbackIndicator
                        ?? "unknown";

        if (indicatorSet.Add(indicator))
        {
            indicators.Add(indicator);
        }

        foreach (var property in element.EnumerateObject())
        {
            if (MetadataKeys.Contains(property.Name))
            {
                continue;
            }

            if (property.Value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            {
                continue;
            }

            var (status, verdict, summary) = EvaluateEnginePayload(property.Name, property.Value);
            engineResults.Add(new CyberbroEngineResult(
                EngineName: property.Name,
                Indicator: indicator,
                Status: status,
                Verdict: verdict,
                Summary: summary));
        }
    }

    private static (string Status, ThreatVerdict Verdict, string Summary) EvaluateEnginePayload(
        string engineName,
        JsonElement payload)
    {
        if (payload.ValueKind == JsonValueKind.String)
        {
            var text = payload.GetString() ?? string.Empty;
            var verdict = ClassifyText(text);
            return ("completed", verdict, Truncate(text, 240));
        }

        if (payload.ValueKind != JsonValueKind.Object)
        {
            return ("completed", ThreatVerdict.Unknown, Truncate(payload.GetRawText(), 240));
        }

        if (payload.TryGetProperty("error", out var errorProp) && errorProp.ValueKind == JsonValueKind.String)
        {
            var errMsg = errorProp.GetString() ?? "engine error";
            return ("error", ThreatVerdict.Unknown, Truncate(errMsg, 240));
        }

        var verdictResult = ThreatVerdict.Unknown;
        var summaryParts = new List<string>();

        // Numeric malicious / detection indicators (VirusTotal, ThreatFox, URLhaus, AbuseIPDB, etc.)
        if (TryGetLong(payload, "total_malicious", out var totalMalicious) ||
            TryGetLong(payload, "malicious", out totalMalicious) ||
            TryGetLong(payload, "positives", out totalMalicious) ||
            TryGetLong(payload, "detections", out totalMalicious))
        {
            summaryParts.Add($"malicious={totalMalicious}");
            if (totalMalicious > 0)
            {
                verdictResult = ThreatVerdict.Malicious;
            }
            else if (verdictResult == ThreatVerdict.Unknown)
            {
                verdictResult = ThreatVerdict.Benign;
            }
        }

        if (TryGetLong(payload, "total_suspicious", out var totalSuspicious) ||
            TryGetLong(payload, "suspicious", out totalSuspicious))
        {
            summaryParts.Add($"suspicious={totalSuspicious}");
            if (totalSuspicious > 0 && verdictResult < ThreatVerdict.Suspicious)
            {
                verdictResult = ThreatVerdict.Suspicious;
            }
        }

        if (TryGetLong(payload, "risk_score", out var riskScore) ||
            TryGetLong(payload, "abuse_confidence_score", out riskScore) ||
            TryGetLong(payload, "abuseConfidenceScore", out riskScore) ||
            TryGetLong(payload, "score", out riskScore))
        {
            summaryParts.Add($"score={riskScore}");
            if (riskScore >= 75)
            {
                verdictResult = ThreatVerdict.Malicious;
            }
            else if (riskScore >= 25 && verdictResult < ThreatVerdict.Suspicious)
            {
                verdictResult = ThreatVerdict.Suspicious;
            }
            else if (riskScore == 0 && verdictResult == ThreatVerdict.Unknown)
            {
                verdictResult = ThreatVerdict.Benign;
            }
        }

        if (TryGetLong(payload, "reports", out var reports) ||
            TryGetLong(payload, "total_reports", out reports))
        {
            summaryParts.Add($"reports={reports}");
            if (reports >= 10 && verdictResult < ThreatVerdict.Malicious)
            {
                verdictResult = ThreatVerdict.Malicious;
            }
            else if (reports > 0 && verdictResult < ThreatVerdict.Suspicious)
            {
                verdictResult = ThreatVerdict.Suspicious;
            }
        }

        if (TryGetLong(payload, "count", out var feedCount) &&
            IsThreatFeedEngine(engineName))
        {
            summaryParts.Add($"matches={feedCount}");
            if (feedCount > 0)
            {
                verdictResult = ThreatVerdict.Malicious;
            }
            else if (verdictResult == ThreatVerdict.Unknown)
            {
                verdictResult = ThreatVerdict.Benign;
            }
        }

        // Boolean threat flags
        if (TryGetBool(payload, "is_malicious", out var isMalicious) ||
            TryGetBool(payload, "malicious", out isMalicious))
        {
            summaryParts.Add($"is_malicious={isMalicious}");
            if (isMalicious)
            {
                verdictResult = ThreatVerdict.Malicious;
            }
            else if (verdictResult == ThreatVerdict.Unknown)
            {
                verdictResult = ThreatVerdict.Benign;
            }
        }

        if (TryGetBool(payload, "is_abuser", out var isAbuser) && isAbuser)
        {
            summaryParts.Add("abuser=true");
            if (verdictResult < ThreatVerdict.Suspicious)
            {
                verdictResult = ThreatVerdict.Suspicious;
            }
        }

        if (TryGetBool(payload, "is_tor", out var isTor) && isTor)
        {
            summaryParts.Add("tor=true");
            if (verdictResult < ThreatVerdict.Suspicious)
            {
                verdictResult = ThreatVerdict.Suspicious;
            }
        }

        if (TryGetBool(payload, "is_proxy", out var isProxy) && isProxy)
        {
            summaryParts.Add("proxy=true");
            if (verdictResult < ThreatVerdict.Suspicious)
            {
                verdictResult = ThreatVerdict.Suspicious;
            }
        }

        // String verdict / threat labels (Google Safe Browsing, MDE, URLhaus, etc.)
        foreach (var key in (ReadOnlySpan<string>)["threat_found", "verdict", "classification", "reputation", "status", "risk", "threat"])
        {
            var strVal = TryGetStringProperty(payload, key);
            if (string.IsNullOrWhiteSpace(strVal))
            {
                continue;
            }

            summaryParts.Add($"{key}={strVal}");
            var textVerdict = ClassifyText(strVal);
            if (textVerdict > verdictResult)
            {
                verdictResult = textVerdict;
            }
        }

        // Array of threats/malware families (e.g., ThreatFox malware_printable / urlhaus urls)
        if (payload.TryGetProperty("malware_printable", out var malwareArray) &&
            malwareArray.ValueKind == JsonValueKind.Array &&
            malwareArray.GetArrayLength() > 0)
        {
            var families = new List<string>();
            foreach (var item in malwareArray.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } fam)
                {
                    families.Add(fam);
                }
            }

            if (families.Count > 0)
            {
                summaryParts.Add($"malware=[{string.Join(", ", families)}]");
                verdictResult = ThreatVerdict.Malicious;
            }
        }

        var summary = summaryParts.Count > 0
            ? string.Join("; ", summaryParts)
            : BuildCompactObjectSummary(payload);

        if (verdictResult == ThreatVerdict.Unknown && summaryParts.Count == 0 && payload.EnumerateObject().MoveNext())
        {
            // Non-error informational engine (e.g. rdap_whois, reverse_dns)
            verdictResult = ThreatVerdict.Benign;
        }

        return ("completed", verdictResult, Truncate(summary, 240));
    }

    private static ThreatVerdict ClassifyText(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return ThreatVerdict.Unknown;
        }

        if (value.Contains("no threat", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("clean", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("benign", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("harmless", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("not found", StringComparison.OrdinalIgnoreCase))
        {
            return ThreatVerdict.Benign;
        }

        if (value.Contains("malicious", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("malware", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("phishing", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("threat found", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("ransomware", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("botnet", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("high", StringComparison.OrdinalIgnoreCase))
        {
            return ThreatVerdict.Malicious;
        }

        if (value.Contains("suspicious", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("medium", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("grayware", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("risky", StringComparison.OrdinalIgnoreCase))
        {
            return ThreatVerdict.Suspicious;
        }

        return ThreatVerdict.Unknown;
    }

    private static bool IsThreatFeedEngine(string engineName) =>
        engineName.Contains("threatfox", StringComparison.OrdinalIgnoreCase) ||
        engineName.Contains("urlhaus", StringComparison.OrdinalIgnoreCase) ||
        engineName.Contains("openphish", StringComparison.OrdinalIgnoreCase) ||
        engineName.Contains("phishtank", StringComparison.OrdinalIgnoreCase) ||
        engineName.Contains("virustotal", StringComparison.OrdinalIgnoreCase) ||
        engineName.Contains("mde", StringComparison.OrdinalIgnoreCase);

    private static string? TryGetStringProperty(JsonElement element, string propertyName)
    {
        if (element.TryGetProperty(propertyName, out var prop) && prop.ValueKind == JsonValueKind.String)
        {
            return prop.GetString();
        }

        return null;
    }

    private static bool TryGetLong(JsonElement element, string propertyName, out long value)
    {
        value = 0;
        if (!element.TryGetProperty(propertyName, out var prop))
        {
            return false;
        }

        if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt64(out value))
        {
            return true;
        }

        if (prop.ValueKind == JsonValueKind.String && long.TryParse(prop.GetString(), out value))
        {
            return true;
        }

        return false;
    }

    private static bool TryGetBool(JsonElement element, string propertyName, out bool value)
    {
        value = false;
        if (!element.TryGetProperty(propertyName, out var prop))
        {
            return false;
        }

        if (prop.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            value = prop.GetBoolean();
            return true;
        }

        return false;
    }

    private static string BuildCompactObjectSummary(JsonElement payload)
    {
        var sb = new StringBuilder();
        var count = 0;
        foreach (var prop in payload.EnumerateObject())
        {
            if (count >= 4)
            {
                break;
            }

            if (prop.Value.ValueKind is JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False)
            {
                if (sb.Length > 0)
                {
                    sb.Append("; ");
                }

                sb.Append(prop.Name).Append('=').Append(prop.Value.ToString());
                count++;
            }
        }

        return sb.Length > 0 ? sb.ToString() : "no detections";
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
