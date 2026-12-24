using System.Text.Json;
using NineLives.Core.Models;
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

    private static CyberbroAnalysisReport Parse(string results)
    {
        using var json = JsonDocument.Parse(results);
        return CyberbroClient.ParseResultsDocument("a", json.RootElement);
    }
}
