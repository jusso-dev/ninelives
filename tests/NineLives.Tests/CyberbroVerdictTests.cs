using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Cyberbro;
using Xunit;

namespace NineLives.Tests;

/// <summary>The shapes are those of the Cyberbro version pinned in docker-compose.yml.</summary>
public sealed class CyberbroVerdictTests
{
    [Theory]
    // Detections that name the threat in fields of their own
    [InlineData("mde", """{"orgPrevalence":"3","determinationType":"Malware","determinationValue":"Trojan:Win32/Emotet"}""", ThreatVerdict.Malicious)]
    [InlineData("mde", """{"orgPrevalence":"3","determinationType":"Pua"}""", ThreatVerdict.Suspicious)]
    [InlineData("mde", """{"orgPrevalence":"9000","determinationType":"Unknown"}""", ThreatVerdict.Unknown)]
    [InlineData("crowdstrike", """{"device_count":0,"indicator_found":true,"malicious_confidence":"high","actors":["X"],"malware_families":[]}""", ThreatVerdict.Malicious)]
    [InlineData("crowdstrike", """{"device_count":0,"indicator_found":false}""", ThreatVerdict.Unknown)]
    [InlineData("phishtank", """{"in_database":true,"verified":true,"valid":true}""", ThreatVerdict.Malicious)]
    [InlineData("phishtank", """{"in_database":true,"verified":true,"valid":false}""", ThreatVerdict.Unknown)]
    [InlineData("phishtank", """{"in_database":false}""", ThreatVerdict.Benign)]
    [InlineData("misp", """{"count":2,"events":[]}""", ThreatVerdict.Suspicious)]
    [InlineData("opencti", """{"global_count":4,"latest_indicator_name":"x","x_opencti_score":90,"revoked":false}""", ThreatVerdict.Malicious)]
    [InlineData("opencti", """{"global_count":4,"latest_indicator_name":"x","x_opencti_score":90,"revoked":true}""", ThreatVerdict.Unknown)]
    [InlineData("opencti", """{"global_count":0,"x_opencti_score":null,"revoked":null}""", ThreatVerdict.Unknown)]
    [InlineData("criminalip", """{"status":200,"score":{"inbound":"Critical","outbound":"Low"}}""", ThreatVerdict.Malicious)]
    [InlineData("criminalip", """{"status":200,"score":null}""", ThreatVerdict.Unknown)]
    [InlineData("google_safe_browsing", """{"threat_found":"Threat found","threat_types":["MALWARE"]}""", ThreatVerdict.Malicious)]
    [InlineData("google_safe_browsing", """{"threat_found":"No threat found","details":null}""", ThreatVerdict.Benign)]
    // Numbers that are not evidence
    [InlineData("abuseipdb", """{"reports":240,"risk_score":0,"is_whitelisted":true}""", ThreatVerdict.Benign)]
    [InlineData("abuseipdb", """{"reports":240,"risk_score":100,"is_whitelisted":false}""", ThreatVerdict.Malicious)]
    [InlineData("abuseipdb", """{"reports":3,"risk_score":7}""", ThreatVerdict.Unknown)]
    [InlineData("rl_analyze", """{"report_type":"network","report_color":"green","reports":63,"malicious":0,"suspicious":0}""", ThreatVerdict.Benign)]
    [InlineData("rl_analyze", """{"report_type":"file","report_color":"red","reports":40,"scanners":31,"riskscore":10}""", ThreatVerdict.Malicious)]
    [InlineData("rl_analyze", "{}", ThreatVerdict.Unknown)]
    [InlineData("virustotal", """{"detection_ratio":"1/94","total_malicious":1}""", ThreatVerdict.Suspicious)]
    [InlineData("virustotal", """{"detection_ratio":"0/94","total_malicious":0}""", ThreatVerdict.Benign)]
    [InlineData("virustotal", """{"detection_ratio":"0/0","total_malicious":0}""", ThreatVerdict.Unknown)]
    [InlineData("bad_asn", """{"status":"malicious","details":"Listed by Spamhaus","risk_score":90}""", ThreatVerdict.Suspicious)]
    [InlineData("alienvault", """{"count":5,"pulses":[],"malware_families":[],"adversary":[]}""", ThreatVerdict.Unknown)]
    [InlineData("ipquery", """{"is_vpn":true,"is_tor":false,"is_proxy":false,"risk_score":"Unknown"}""", ThreatVerdict.Unknown)]
    [InlineData("ipquery", """{"is_vpn":false,"is_tor":true,"is_proxy":false,"risk_score":40}""", ThreatVerdict.Suspicious)]
    // No opinion, whatever words the data happens to contain
    [InlineData("rdap_whois", """{"name":"malware-research.example","status":"high"}""", ThreatVerdict.Unknown)]
    [InlineData("some_new_engine", """{"malicious":4,"verdict":"malicious"}""", ThreatVerdict.Unknown)]
    [InlineData("virustotal", "\"rate limited\"", ThreatVerdict.Unknown)]
    public void EachEngine_IsReadByItsOwnMeaning(string engine, string result, ThreatVerdict expected)
    {
        using var json = JsonDocument.Parse(result);

        Assert.Equal(expected, CyberbroVerdicts.Read(engine, "203.0.113.9", json.RootElement).Verdict);
    }

    [Theory]
    [InlineData("https://github.com/contoso/tool", ThreatVerdict.Unknown)]
    [InlineData("https://evil.example/tool", ThreatVerdict.Malicious)]
    public void ThreatFox_HostMatch_IsNotHeldAgainstASharedPlatform(string url, ThreatVerdict expected)
    {
        using var json = JsonDocument.Parse("""{"count":212,"malware_printable":["Lumma"]}""");

        Assert.Equal(expected, CyberbroVerdicts.Read("threatfox", url, json.RootElement).Verdict);
    }

    [Theory]
    [InlineData("""[{"observable":"a.example","virustotal":null,"rdap_whois":{"registrar":"x"}}]""", ThreatVerdict.Unknown)]
    [InlineData("""[{"observable":"a.example","virustotal":{"detection_ratio":"0/94","total_malicious":0}}]""", ThreatVerdict.Benign)]
    [InlineData("[null]", ThreatVerdict.Unknown)]
    [InlineData("""{"error":"Analysis not found."}""", ThreatVerdict.Unknown)]
    public void Report_IsBenignOnlyWhenAnEngineThatCanTellSaidSo(string results, ThreatVerdict expected) =>
        Assert.Equal(expected, Parse(results).Verdict);

    [Fact]
    public void OneEngineKnowingManyIndicators_IsOneEngine()
    {
        var report = Parse(string.Concat("[", string.Join(',', Enumerable.Range(1, 5).Select(i =>
            """{"observable":"bad#.example","threatfox":{"count":1,"malware_printable":["Lumma"]}}""".Replace("#", $"{i}"))), "]"));

        Assert.Equal(1, report.MaliciousEngineCount);
        Assert.Equal(5, report.SubmittedIndicators.Count);
    }

    [Fact]
    public void RepeatedLookup_DoesNotAddUpAndKeepsEarlierAnswers()
    {
        var first = Parse("""[{"observable":"a.example","threatfox":{"count":1},"virustotal":{"detection_ratio":"0/94","total_malicious":0}}]""");
        var second = Parse("""[{"observable":"A.example","threatfox":{"count":2},"virustotal":null}]""");

        var merged = CyberbroAnalysisReport.Merge(CyberbroAnalysisReport.Merge(first, second), second)!;

        Assert.Equal(1, merged.MaliciousEngineCount);
        Assert.Equal(
            [("threatfox", ThreatVerdict.Malicious), ("virustotal", ThreatVerdict.Benign)],
            merged.EngineResults.Select(r => (r.EngineName, r.Verdict)).Order());
        Assert.Empty(merged.UnansweredEngines);
    }

    /// <summary>Until Cyberbro has stored an analysis, it calls it complete, with no results or as unknown.</summary>
    [Fact]
    public async Task AnalysisThatIsNotStoredYet_IsNotMistakenForAnEmptyResult()
    {
        var polls = 0;
        var report = await LookUpAsync(path => (path, ++polls) switch
        {
            ("/api/is_analysis_complete/a1", <= 4) => """{"complete":true}""",
            ("/api/results/a1", 2) => null,
            ("/api/results/a1", 4) => "[]",
            ("/api/is_analysis_complete/a1", 5) => """{"complete":false}""",
            ("/api/is_analysis_complete/a1", _) => """{"complete":true}""",
            _ => """[{"observable":"a.example.com","threatfox":{"count":1,"malware_printable":["Lumma"]}}]"""
        }, emptyResultGraceMs: 8000);

        Assert.Equal((true, ThreatVerdict.Malicious), (report.Completed, report.Verdict));
    }

    [Fact]
    public async Task ConnectionLostWhileWaiting_DoesNotLoseTheLookup()
    {
        var polls = 0;
        var report = await LookUpAsync(path => ++polls is 1 or 3
            ? throw new HttpRequestException("connection reset")
            : path.StartsWith("/api/results", StringComparison.Ordinal) ? """[{"observable":"a.example.com"}]""" : """{"complete":true}""");

        Assert.True(report.Completed, report.ErrorMessage);
    }

    [Fact]
    public async Task AnalysisThatStaysEmpty_IsReportedAsAFailure()
    {
        var report = await LookUpAsync(path => path.StartsWith("/api/results", StringComparison.Ordinal) ? "[]" : """{"complete":true}""");

        Assert.False(report.Completed);
        Assert.Contains("without a result", report.ErrorMessage);
    }

    /// <summary>
    /// Cyberbro finds the indicators in a text on its own. It ends a URL at a question mark, passes over a domain that is
    /// a part of a URL, and finds only the first half of a shortened IPv6 address.
    /// </summary>
    [Fact]
    public async Task EveryIndicator_GetsTheAnswerToItsOwnQuestion()
    {
        const string text = """
            https://login.sign-in.example.net/a?user=ana@contoso.com&next=1 and https://login.sign-in.example.net/a?b=2 and 2001:db9::7 and 45.13.7.9
            http://192.168.7.7/share http://intranet/x https://files.corp/plan fileserver.local ana@contoso.com https://login.sign-in.example.net/#ana@contoso.com
            """;
        var submitted = new Dictionary<string, string>();
        var client = new CyberbroClient(
            new Upstream(request =>
            {
                var path = request.RequestUri!.AbsolutePath;
                if (request.Method == HttpMethod.Post)
                {
                    using var body = JsonDocument.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
                    lock (submitted)
                    {
                        var id = $"a{submitted.Count}";
                        submitted[id] = body.RootElement.GetProperty("text").GetString()!;
                        return $$"""{"analysis_id":"{{id}}"}""";
                    }
                }

                return path.StartsWith("/api/results/", StringComparison.Ordinal)
                    ? $"[{string.Join(',', LikeCyberbro(submitted[path["/api/results/".Length..]]).Select(value => value == "login.sign-in.example.net"
                        ? $$$"""{"observable":"{{{value}}}","virustotal":{"detection_ratio":"14/94","total_malicious":14}}"""
                        : $$"""{"observable":"{{value}}","virustotal":null}"""))}]"
                    : """{"complete":true}""";
            }),
            new IocExtractor(),
            Options.Create(new CyberbroOptions { BaseUrl = "http://cyberbro.test", PollIntervalMs = 100, TimeoutSeconds = 10 }),
            NullLogger<CyberbroClient>.Instance);

        var report = await client.AnalyzeAsync(text);

        Assert.True(report.Completed, report.ErrorMessage);
        Assert.Equal((ThreatVerdict.Malicious, 0), (report.Verdict, report.SkippedIndicatorCount));
        Assert.All(
            ["https://login.sign-in.example.net/a?user=ana@contoso.com&next=1", "https://login.sign-in.example.net/a?b=2", "login.sign-in.example.net", "2001:db9::7", "45.13.7.9"],
            indicator => Assert.Contains(indicator, report.SubmittedIndicators));
        Assert.Contains(report.EngineResults, r => r is { Indicator: "login.sign-in.example.net", Verdict: ThreatVerdict.Malicious });

        Assert.Contains(report.EngineResults, r => r.Indicator.EndsWith("?b=2", StringComparison.Ordinal) && r.Summary.EndsWith("(asked without the part from the first ? or # on)", StringComparison.Ordinal));
        Assert.Contains(report.EngineResults, r => r.Indicator == "45.13.7.9" && !r.Summary.Contains("asked without", StringComparison.Ordinal));

        // The engines are strangers. They learn nothing about the network, and not who got the email.
        var sent = string.Join('\n', submitted.Values);
        Assert.All(["192.168.7.7/share", "intranet", "files.corp", "fileserver", "user=", "2001:db9::", "ana@"], secret => Assert.DoesNotContain(secret, sent));
    }

    /// <summary>Two short links that differ only in capitals, and an address that is asked about twice.</summary>
    [Theory]
    [InlineData("https://bit.ly/3AbCdEf and https://bit.ly/3aBcDeF", "https://bit.ly/3aBcDeF", "https://bit.ly/3aBcDeF")]
    [InlineData("http://45.13.7.9/x and 45.13.7.9", "45.13.7.9", "45.13.7.9")]
    public async Task MaliciousAnswer_IsNotLostBehindAnother(string text, string malicious, string indicator)
    {
        var submitted = new Dictionary<string, string>();
        var client = new CyberbroClient(
            new Upstream(request =>
            {
                var path = request.RequestUri!.AbsolutePath;
                lock (submitted)
                {
                    if (request.Method == HttpMethod.Post)
                    {
                        using var body = JsonDocument.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
                        submitted[$"a{submitted.Count}"] = body.RootElement.GetProperty("text").GetString()!;
                        return $$"""{"analysis_id":"a{{submitted.Count - 1}}"}""";
                    }

                    if (!path.StartsWith("/api/results/", StringComparison.Ordinal))
                    {
                        return """{"complete":true}""";
                    }

                    // An engine can fail for an address in one analysis and answer in the other
                    var id = path["/api/results/".Length..];
                    var isLast = id == $"a{submitted.Count - 1}";
                    return $"[{string.Join(',', LikeCyberbro(submitted[id]).Select(value => value == malicious && isLast
                        ? $$$"""{"observable":"{{{value}}}","virustotal":{"detection_ratio":"14/94","total_malicious":14}}"""
                        : value == malicious ? $$"""{"observable":"{{value}}","virustotal":null}"""
                        : $$$"""{"observable":"{{{value}}}","virustotal":{"detection_ratio":"0/94","total_malicious":0}}"""))}]";
                }
            }),
            new IocExtractor(),
            Options.Create(new CyberbroOptions { BaseUrl = "http://cyberbro.test", PollIntervalMs = 100, TimeoutSeconds = 10 }),
            NullLogger<CyberbroClient>.Instance);

        var report = await client.AnalyzeAsync(text);

        Assert.Equal(ThreatVerdict.Malicious, report.Verdict);
        Assert.Equal(indicator, Assert.Single(report.EngineResults, r => r.Verdict == ThreatVerdict.Malicious).Indicator);
    }

    [Theory]
    [InlineData("https://a.example.com/x", "HTTPS://A.EXAMPLE.COM/x", true)]
    [InlineData("https://a.example.com/x", "https://a.example.com/X", false)]
    [InlineData("https://a.example.com?x", "https://a.example.com?X", false)]
    [InlineData("A.example.com", "a.EXAMPLE.com", true)]
    [InlineData("https://a.example.com", "https://A.example.com", true)]
    public void CapitalsMatterOnlyBehindTheHost(string one, string other, bool areEqual)
    {
        Assert.Equal(areEqual, IndicatorComparer.Instance.Equals(one, other));
        Assert.Equal(areEqual ? 1 : 2, IndicatorLimits.Merge([[new(IocType.Url, one, one)], [new(IocType.Url, other, other)]]).Count);
        Assert.Equal(areEqual ? 1 : 2, new[] { one, other }.Distinct(IndicatorComparer.Instance).Count());
    }

    [Fact]
    public async Task IndicatorWithoutAnswer_CountsAsNotLookedUp()
    {
        var report = await LookUpAsync(path => path.StartsWith("/api/results", StringComparison.Ordinal)
            ? """[{"observable":"other.example.com","virustotal":{"detection_ratio":"0/94","total_malicious":0}}]"""
            : """{"complete":true}""");

        Assert.Equal((ThreatVerdict.Unknown, 1), (report.Verdict, report.SkippedIndicatorCount));
    }

    /// <summary>The expressions of Cyberbro (utils/utils.py) as of December 2026.</summary>
    private static IEnumerable<string> LikeCyberbro(string text)
    {
        var urls = Regex.Matches(text, @"\bhttps?://[^\s/$.?#].[^\s<>""'?,;\]\[}{]*").Select(m => m.Value).ToList();
        return urls
            .Concat(Regex.Matches(text, @"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b").Select(m => m.Value))
            .Concat(Regex.Matches(text, @"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b").Select(m => m.Value).Where(name => !string.Join(' ', urls).Contains(name)))
            .Concat(Regex.Matches(text, @"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:").Select(m => m.Value))
            .Distinct();
    }

    /// <param name="answer">Answers a request after the submission, or null for "not found".</param>
    /// <param name="emptyResultGraceMs">How long an empty result is not believed. Short where the test waits for the end of it.</param>
    private static Task<CyberbroAnalysisReport> LookUpAsync(Func<string, string?> answer, int emptyResultGraceMs = 300) =>
        new CyberbroClient(
            new Upstream(request => request.Method == HttpMethod.Post ? """{"analysis_id":"a1"}""" : answer(request.RequestUri!.AbsolutePath)),
            new IocExtractor(),
            Options.Create(new CyberbroOptions { BaseUrl = "http://cyberbro.test", PollIntervalMs = 100, TimeoutSeconds = 10 }),
            NullLogger<CyberbroClient>.Instance)
        { EmptyResultGrace = TimeSpan.FromMilliseconds(emptyResultGraceMs) }.AnalyzeAsync("a.example.com");

    private sealed class Upstream(Func<HttpRequestMessage, string?> answer) : HttpMessageHandler, IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(answer(request) is { } json
                ? new HttpResponseMessage { Content = new StringContent(json, Encoding.UTF8, "application/json") }
                : new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent("""{"error":"Analysis not found."}""") });
    }

    private static CyberbroAnalysisReport Parse(string results)
    {
        using var json = JsonDocument.Parse(results);
        return CyberbroClient.ParseResultsDocument("a", json.RootElement);
    }
}
