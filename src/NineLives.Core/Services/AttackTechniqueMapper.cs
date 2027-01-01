using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// Maps static-analysis rules and phishing verdicts to MITRE ATT&amp;CK techniques. Only evidence that identifies a
/// technique is mapped; tactics are omitted because MITRE has been regrouping them between releases.
/// </summary>
public static class AttackTechniqueMapper
{
    private static readonly Dictionary<string, (string Id, string Name)[]> RuleTechniques = new(StringComparer.Ordinal)
    {
        ["NL-YARA-001"] = [("T1059.001", "PowerShell")],
        ["NL-YARA-002"] = [("T1218", "System Binary Proxy Execution")],
        ["NL-YARA-003"] = [("T1204.002", "Malicious File"), ("T1059.005", "Visual Basic")],
        ["NL-YARA-004"] = [("T1003.001", "LSASS Memory")],
        ["NL-YARA-005"] = [("T1071.001", "Web Protocols")],
        ["NL-YARA-006"] = [("T1490", "Inhibit System Recovery")],
        ["NL-YARA-007"] = [("T1027.006", "HTML Smuggling")],
        ["NL-YARA-008"] = [("T1055", "Process Injection")],
        ["NL-YARA-009"] = [("T1059", "Command and Scripting Interpreter")],
        ["NL-YARA-010"] = [("T1036.007", "Double File Extension")],
        ["NL-YARA-011"] = [("T1685", "Disable or Modify Tools")],
        ["NL-YARA-012"] = [("T1053.005", "Scheduled Task"), ("T1547.001", "Registry Run Keys / Startup Folder")],
        ["NL-YARA-013"] = [("T1204.002", "Malicious File")],
        ["NL-YARA-014"] = [("T1204.002", "Malicious File"), ("T1059.005", "Visual Basic")],
        ["NL-YARA-015"] = [("T1203", "Exploitation for Client Execution")],
        ["NL-YARA-016"] = [("T1221", "Template Injection")],
        ["NL-YARA-017"] = [("T1204.002", "Malicious File")],
        ["NL-YARA-018"] = [("T1204.002", "Malicious File")],
        ["NL-YARA-019"] = [("T1027.013", "Encrypted/Encoded File")],
        ["NL-YARA-020"] = [("T1559.002", "Dynamic Data Exchange"), ("T1204.002", "Malicious File")],
        ["NL-YARA-021"] = [("T1027.017", "SVG Smuggling")],
        ["NL-YARA-022"] = [("T1187", "Forced Authentication"), ("T1204.002", "Malicious File")],
        ["NL-YARA-023"] = [("T1204.002", "Malicious File"), ("T1059", "Command and Scripting Interpreter")],
        ["NL-YARA-024"] = [("T1204.002", "Malicious File"), ("T1021.001", "Remote Desktop Protocol")],
        ["NL-YARA-025"] = [("T1112", "Modify Registry"), ("T1204.002", "Malicious File")],
        ["NL-YARA-026"] = [("T1204.001", "Malicious Link")],
        ["NL-YARA-027"] = [("T1059", "Command and Scripting Interpreter"), ("T1105", "Ingress Tool Transfer")],
        ["NL-YARA-028"] = [("T1204.002", "Malicious File")],
        ["NL-YARA-029"] = [("T1204.002", "Malicious File")],
        ["NL-MAIL-001"] = [("T1684.002", "Email Spoofing")],
        ["NL-MAIL-002"] = [("T1684.001", "Impersonation")],
        ["NL-MAIL-003"] = [("T1566.002", "Spearphishing Link")],
        ["NL-MAIL-005"] = [("T1566.001", "Spearphishing Attachment"), ("T1204.002", "Malicious File")],
        ["NL-MAIL-006"] = [("T1566.001", "Spearphishing Attachment"), ("T1204.002", "Malicious File")],
        ["NL-MAIL-007"] = [("T1566.002", "Spearphishing Link")],
        ["NL-MAIL-008"] = [("T1187", "Forced Authentication")],
        ["NL-MAIL-009"] = [("T1187", "Forced Authentication"), ("T1566.002", "Spearphishing Link")],
        ["NL-MAIL-010"] = [("T1598", "Phishing for Information")],
        ["NL-MAIL-011"] = [("T1528", "Steal Application Access Token"), ("T1566.002", "Spearphishing Link")],
        ["NL-MAIL-012"] = [("T1528", "Steal Application Access Token"), ("T1566.002", "Spearphishing Link")],
        ["NL-MAIL-013"] = [("T1566.004", "Spearphishing Voice")],
        ["NL-MAIL-014"] = [("T1657", "Financial Theft")],
        ["NL-MAIL-015"] = [("T1566.001", "Spearphishing Attachment")],
        ["NL-MAIL-016"] = [("T1566.002", "Spearphishing Link")],
        ["NL-MAIL-017"] = [("T1036.002", "Right-to-Left Override")]
    };

    public static IReadOnlyList<AttackTechnique> Map(
        IReadOnlyList<PhishingInspectionResult> inspections,
        IReadOnlyList<StaticArtifactAnalysisResult> artifacts)
    {
        var techniques = new SortedDictionary<string, (string Name, List<string> Evidence)>(StringComparer.Ordinal);

        void Add(string id, string name, string evidence)
        {
            if (!techniques.TryGetValue(id, out var entry))
            {
                techniques[id] = entry = (name, []);
            }

            if (!entry.Evidence.Contains(evidence, StringComparer.Ordinal))
            {
                entry.Evidence.Add(evidence);
            }
        }

        foreach (var inspection in inspections)
        {
            if (inspection.Verdict is ThreatVerdict.Malicious or ThreatVerdict.Suspicious)
            {
                Add("T1566.002", "Spearphishing Link", $"{inspection.Verdict} URL (risk {RiskScores.Display(inspection.RiskScore, inspection.Verdict)})");
            }

            if (inspection.Findings.Any(f => f.Contains(PageInspector.ClickFix, StringComparison.Ordinal)))
            {
                Add("T1204.004", "Malicious Copy and Paste", inspection.FinalUrl ?? inspection.OriginalUrl);
            }

            if (inspection.Findings.Any(f => f.Contains(PageInspector.AdversaryInTheMiddle, StringComparison.Ordinal)))
            {
                Add("T1557", "Adversary-in-the-Middle", inspection.FinalUrl ?? inspection.OriginalUrl);
            }
        }

        foreach (var artifact in artifacts)
        {
            foreach (var rule in artifact.MatchedRules)
            {
                // The same commands in another language
                if (rule.RuleId == "NL-YARA-003" && artifact.DetectedFileType == "JavaScript File")
                {
                    Add("T1204.002", "Malicious File", $"{artifact.FileName}: {rule.RuleId} {rule.RuleName}");
                    Add("T1059.007", "JavaScript", $"{artifact.FileName}: {rule.RuleId} {rule.RuleName}");
                    continue;
                }

                foreach (var (id, name) in RuleTechniques.GetValueOrDefault(rule.RuleId, []))
                {
                    Add(id, name, $"{artifact.FileName}: {rule.RuleName}");
                }
            }

            // A file in an archive that nobody received by email was not necessarily sent to anyone
            if (artifact is { ContainedIn: not null, Email: null, Verdict: ThreatVerdict.Malicious or ThreatVerdict.Suspicious } && artifacts.Any(a => a.Email is not null))
            {
                var isLinked = artifact.ContainedIn.StartsWith("http", StringComparison.OrdinalIgnoreCase);
                Add(isLinked ? "T1566.002" : "T1566.001", isLinked ? "Spearphishing Link" : "Spearphishing Attachment", $"{artifact.FileName} in {artifact.ContainedIn}");
            }

            if (artifact.Findings.Any(f => f.StartsWith("File extension masquerading", StringComparison.Ordinal)))
            {
                Add("T1036.008", "Masquerade File Type", $"{artifact.FileName}: contents are {artifact.DetectedFileType}");
            }
        }

        return techniques.Select(t => new AttackTechnique(t.Key, t.Value.Name, t.Value.Evidence)).ToList();
    }
}
