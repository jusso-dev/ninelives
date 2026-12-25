using System.Globalization;
using System.Text.Json;
using NineLives.Core.Models;
using NineLives.Core.Services;

namespace NineLives.Orchestrator.Cyberbro;

/// <summary>
/// Reads what each engine says about an indicator. One malicious engine is enough to call a case malicious, and engines
/// give the same words different meanings: "reports" counts abuse reports for one and the sources asked for another. So
/// each engine has its own rule, taken from the Cyberbro version pinned in docker-compose.yml. An engine without a rule
/// is shown to the analyst but has no say in the verdict.
/// </summary>
internal static class CyberbroVerdicts
{
    public static (ThreatVerdict Verdict, string Summary) Read(string engine, string indicator, JsonElement result) => engine switch
    {
        _ when result.ValueKind != JsonValueKind.Object => (ThreatVerdict.Unknown, result.ToString()),
        "virustotal" => VirusTotal(result),
        "abuseipdb" => AbuseIpDb(result),
        "threatfox" => ThreatFox(result, indicator),
        "google_safe_browsing" => SafeBrowsing(result),
        "phishtank" => PhishTank(result),
        "mde" => Defender(result),
        "crowdstrike" => CrowdStrike(result),
        "rl_analyze" => ReversingLabs(result),
        "opencti" => OpenCti(result),
        "misp" => Listed(result, "matching attributes"),
        "alienvault" => AlienVault(result),
        "criminalip" => CriminalIp(result),
        "bad_asn" => BadAsn(result),
        "ipquery" or "ipapi" or "vpndetection" or "webscout" => AddressReputation(result),
        _ => (ThreatVerdict.Unknown, Describe(result))
    };

    private static (ThreatVerdict, string) VirusTotal(JsonElement result)
    {
        var ratio = Text(result, "detection_ratio");
        var malicious = Number(result, "total_malicious") ?? 0;
        var verdict = malicious switch
        {
            // One or two of about 90 vendors is most often a mistake by those vendors
            >= 3 => ThreatVerdict.Malicious,
            > 0 => ThreatVerdict.Suspicious,
            _ => ratio.EndsWith("/0", StringComparison.Ordinal) ? ThreatVerdict.Unknown : ThreatVerdict.Benign
        };
        return (verdict, $"{(ratio.Length > 0 ? ratio : malicious.ToString(CultureInfo.InvariantCulture))} vendors flagged it");
    }

    private static (ThreatVerdict, string) AbuseIpDb(JsonElement result)
    {
        var score = Number(result, "risk_score") ?? 0;
        var whitelisted = Flag(result, "is_whitelisted");
        // The number of reports is not evidence by itself. Public resolvers have hundreds of them and a score of 0.
        var verdict = score switch
        {
            _ when whitelisted => ThreatVerdict.Benign,
            >= 75 => ThreatVerdict.Malicious,
            >= 25 => ThreatVerdict.Suspicious,
            > 0 => ThreatVerdict.Unknown,
            _ => ThreatVerdict.Benign
        };
        return (verdict, $"Abuse confidence {score}%, {Number(result, "reports") ?? 0} reports{(whitelisted ? ", whitelisted" : string.Empty)}");
    }

    private static (ThreatVerdict, string) ThreatFox(JsonElement result, string indicator)
    {
        var count = Number(result, "count") ?? 0;
        if (count == 0)
        {
            return (ThreatVerdict.Benign, "Not listed");
        }

        var summary = $"{count} entries: {Join(result, "malware_printable")}";
        var host = Uri.TryCreate(indicator, UriKind.Absolute, out var uri) ? uri.SafeHost() : indicator;
        // Cyberbro looks up only the host of a URL, so any malware ever hosted on GitHub matches every GitHub link.
        return WellKnownDomains.IsUsedByMany(host)
            ? (ThreatVerdict.Unknown, $"{summary}. They concern the whole of {host}, which is a shared platform.")
            : (ThreatVerdict.Malicious, summary);
    }

    private static (ThreatVerdict, string) SafeBrowsing(JsonElement result) =>
        string.Equals(Text(result, "threat_found"), "Threat found", StringComparison.OrdinalIgnoreCase)
            ? (ThreatVerdict.Malicious, $"Threat found: {Join(result, "threat_types")}")
            : (ThreatVerdict.Benign, "No threat found");

    private static (ThreatVerdict, string) PhishTank(JsonElement result)
    {
        if (!Flag(result, "in_database"))
        {
            return (ThreatVerdict.Benign, "Not listed");
        }

        if (!Flag(result, "verified"))
        {
            return (ThreatVerdict.Suspicious, "Reported as phishing, not verified yet");
        }

        return Flag(result, "valid")
            ? (ThreatVerdict.Malicious, "Verified phishing page")
            : (ThreatVerdict.Unknown, "Reported, but voted not to be phishing or already offline");
    }

    private static (ThreatVerdict, string) Defender(JsonElement result)
    {
        var type = Text(result, "determinationType");
        var verdict = type.ToLowerInvariant() switch
        {
            "malware" => ThreatVerdict.Malicious,
            "pua" => ThreatVerdict.Suspicious,
            "clean" => ThreatVerdict.Benign,
            _ => ThreatVerdict.Unknown
        };
        var seen = $"Seen on {Text(result, "orgPrevalence", "an unknown number of")} devices in your organisation";
        return (verdict, verdict == ThreatVerdict.Unknown ? seen : $"{type} {Text(result, "determinationValue")}. {seen}");
    }

    private static (ThreatVerdict, string) CrowdStrike(JsonElement result)
    {
        if (!Flag(result, "indicator_found"))
        {
            return (ThreatVerdict.Unknown, "Not listed");
        }

        var confidence = Text(result, "malicious_confidence");
        var verdict = confidence.ToLowerInvariant() switch
        {
            "high" => ThreatVerdict.Malicious,
            "medium" or "low" => ThreatVerdict.Suspicious,
            _ => ThreatVerdict.Unknown
        };
        return (verdict, $"Malicious confidence {(confidence.Length > 0 ? confidence : "not stated")}. Families: {Join(result, "malware_families")}. Actors: {Join(result, "actors")}");
    }

    private static (ThreatVerdict, string) ReversingLabs(JsonElement result)
    {
        var verdict = Text(result, "report_color").ToLowerInvariant() switch
        {
            "red" => ThreatVerdict.Malicious,
            "yellow" => ThreatVerdict.Suspicious,
            "green" => ThreatVerdict.Benign,
            _ => ThreatVerdict.Unknown
        };
        var hits = Number(result, "malicious") ?? Number(result, "scanners") ?? 0;
        return (verdict, $"{hits} of {Number(result, "reports") ?? 0} sources flagged it");
    }

    private static (ThreatVerdict, string) OpenCti(JsonElement result)
    {
        var name = Text(result, "latest_indicator_name");
        if (Number(result, "x_opencti_score") is not { } score || Flag(result, "revoked"))
        {
            return (ThreatVerdict.Unknown, $"{Number(result, "global_count") ?? 0} related objects, no active indicator");
        }

        // 50 is what OpenCTI gives an indicator that nobody scored
        var verdict = score >= 75 ? ThreatVerdict.Malicious : score >= 50 ? ThreatVerdict.Suspicious : ThreatVerdict.Unknown;
        return (verdict, $"Indicator {name} has a score of {score}");
    }

    private static (ThreatVerdict, string) AlienVault(JsonElement result)
    {
        var families = Join(result, "malware_families");
        var adversaries = Join(result, "adversary");
        // Anyone can publish a pulse, and pulses also list the genuine sites that a campaign imitated
        return families == None && adversaries == None
            ? (ThreatVerdict.Unknown, $"Named in {Number(result, "count") ?? 0} pulses")
            : (ThreatVerdict.Suspicious, $"Families: {families}. Adversaries: {adversaries}");
    }

    private static (ThreatVerdict, string) CriminalIp(JsonElement result)
    {
        if (!result.TryGetProperty("score", out var score) || score.ValueKind != JsonValueKind.Object)
        {
            return (ThreatVerdict.Unknown, "No score");
        }

        var (inbound, outbound) = (Text(score, "inbound", "none"), Text(score, "outbound", "none"));
        bool Either(string level) => string.Equals(inbound, level, StringComparison.OrdinalIgnoreCase) || string.Equals(outbound, level, StringComparison.OrdinalIgnoreCase);
        var verdict = Either("Critical") ? ThreatVerdict.Malicious
            : Either("Dangerous") ? ThreatVerdict.Suspicious
            : Either("Moderate") ? ThreatVerdict.Unknown
            : Either("Safe") || Either("Low") ? ThreatVerdict.Benign
            : ThreatVerdict.Unknown;
        return (verdict, $"Inbound {inbound}, outbound {outbound}");
    }

    /// <summary>A statement about a whole network, which also has ordinary customers.</summary>
    private static (ThreatVerdict, string) BadAsn(JsonElement result)
    {
        var status = Text(result, "status");
        return (status == "malicious" ? ThreatVerdict.Suspicious : ThreatVerdict.Unknown, $"Network is {status.Replace('_', ' ')}. {Text(result, "details")}".TrimEnd());
    }

    private static (ThreatVerdict, string) AddressReputation(JsonElement result)
    {
        var tor = Flag(result, "is_tor");
        var proxy = Flag(result, "is_proxy");
        var abuser = Flag(result, "is_abuser");
        var traits = new[] { (tor, "Tor"), (proxy, "proxy"), (Flag(result, "is_vpn"), "VPN"), (abuser, "known for abuse") }
            .Where(t => t.Item1).Select(t => t.Item2).ToList();
        var verdict = tor || proxy || abuser || Number(result, "risk_score") >= 75 ? ThreatVerdict.Suspicious : ThreatVerdict.Unknown;
        return (verdict, traits.Count > 0 ? string.Join(", ", traits) : Describe(result));
    }

    /// <summary>Somebody recorded the indicator, which may also be as context for something else.</summary>
    private static (ThreatVerdict, string) Listed(JsonElement result, string what)
    {
        var count = Number(result, "count") ?? 0;
        return (count > 0 ? ThreatVerdict.Suspicious : ThreatVerdict.Unknown, $"{count} {what}");
    }

    private const string None = "none";

    private static string Describe(JsonElement result)
    {
        var facts = result.EnumerateObject()
            .Select(p => (p.Name, Value: p.Value.ValueKind == JsonValueKind.Array ? Join(result, p.Name) : p.Value.ValueKind is JsonValueKind.Null or JsonValueKind.Object ? None : p.Value.ToString()))
            .Where(p => p.Value is not (None or ""))
            .Take(4)
            .Select(p => $"{p.Name}={p.Value}")
            .ToList();
        return facts.Count > 0 ? string.Join("; ", facts) : "No details";
    }

    private static string Text(JsonElement result, string name, string otherwise = "") =>
        result.TryGetProperty(name, out var value) && value.ValueKind is JsonValueKind.String or JsonValueKind.Number ? value.ToString() : otherwise;

    private static long? Number(JsonElement result, string name) =>
        result.TryGetProperty(name, out var value) &&
        double.TryParse(value.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var number) &&
        Math.Abs(number) < long.MaxValue
            ? (long)number
            : null;

    private static bool Flag(JsonElement result, string name) =>
        result.TryGetProperty(name, out var value) &&
        (value.ValueKind == JsonValueKind.True || value is { ValueKind: JsonValueKind.String } && value.GetString() is "true" or "True" or "y" or "yes");

    private static string Join(JsonElement result, string name)
    {
        if (!result.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.Array)
        {
            return None;
        }

        var items = value.EnumerateArray().Select(i => i.ToString()).Where(i => i.Length > 0).ToList();
        return items.Count > 0 ? string.Join(", ", items.Take(5)) : None;
    }
}
