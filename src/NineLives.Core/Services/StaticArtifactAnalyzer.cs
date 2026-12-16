using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

public sealed partial class StaticArtifactAnalyzer : IStaticArtifactAnalyzer
{
    private const double HighEntropyThreshold = 7.2;
    private const int MaxCarvedTextLength = 512 * 1024; // 512 KiB carved text cap for bounded latency
    private const int MaxBytesToCarve = 4 * 1024 * 1024; // Scan first 4 MiB for printable strings

    private readonly IIocExtractor _iocExtractor;
    private readonly IReadOnlyList<StaticYaraRule> _rules;

    public StaticArtifactAnalyzer(IIocExtractor iocExtractor)
        : this(iocExtractor, BuiltInRules)
    {
    }

    internal StaticArtifactAnalyzer(IIocExtractor iocExtractor, IReadOnlyList<StaticYaraRule> rules)
    {
        _iocExtractor = iocExtractor ?? throw new ArgumentNullException(nameof(iocExtractor));
        _rules = rules ?? throw new ArgumentNullException(nameof(rules));
    }

    public StaticArtifactAnalysisResult Analyze(string fileName, ReadOnlySpan<byte> content)
    {
        var safeFileName = string.IsNullOrWhiteSpace(fileName) ? "unknown.bin" : fileName.Trim();
        var analyzedAt = DateTimeOffset.UtcNow;

        var sha256 = Convert.ToHexStringLower(SHA256.HashData(content));
        var sha1 = Convert.ToHexStringLower(SHA1.HashData(content));
        var md5 = Convert.ToHexStringLower(MD5.HashData(content));

        var detectedType = DetectFileType(safeFileName, content);
        var entropy = Math.Round(ComputeShannonEntropy(content), 4);
        var isHighEntropy = entropy >= HighEntropyThreshold;

        var carvedText = CarvePrintableStrings(content);
        var carvedIocs = _iocExtractor.Extract(carvedText);

        var matchedRules = new List<YaraRuleMatch>();
        var findings = new List<string>();
        var riskScore = 0;

        // Evaluate built-in YARA-style rule pack
        foreach (var rule in _rules)
        {
            var matchedIndicators = EvaluateRule(rule, safeFileName, carvedText);
            if (matchedIndicators.Count > 0)
            {
                matchedRules.Add(new YaraRuleMatch(
                    rule.RuleId,
                    rule.RuleName,
                    rule.Severity,
                    rule.Description,
                    matchedIndicators));

                riskScore += rule.Severity switch
                {
                    "Critical" => 35,
                    "High" => 25,
                    "Medium" => 15,
                    _ => 5
                };

                findings.Add($"[{rule.Severity}] Rule {rule.RuleId} ({rule.RuleName}) matched: {string.Join(", ", matchedIndicators)}.");
            }
        }

        // High entropy finding (packed, obfuscated, or encrypted payload)
        if (isHighEntropy)
        {
            riskScore += 15;
            findings.Add($"High Shannon entropy ({entropy:F2} bits/byte >= {HighEntropyThreshold:F1}) indicates packed, compressed, or encrypted content.");
        }

        // File extension vs magic-byte masquerading detection
        if (IsExtensionMasquerading(safeFileName, detectedType))
        {
            riskScore += 25;
            findings.Add($"File extension masquerading detected: '{safeFileName}' has magic bytes matching '{detectedType}'.");
        }

        // Carved network IOCs (URLs or IP addresses embedded in artifacts)
        var networkIocCount = carvedIocs.Count(i => i.Type is IocType.Url or IocType.IpAddress);
        if (networkIocCount > 0)
        {
            riskScore += 10;
            findings.Add($"Carved {networkIocCount} embedded network indicator(s) (URL/IP) from artifact strings.");
        }

        riskScore = Math.Clamp(riskScore, 0, 100);
        var verdict = riskScore switch
        {
            >= 60 => ThreatVerdict.Malicious,
            >= 25 => ThreatVerdict.Suspicious,
            _ => ThreatVerdict.Benign
        };

        return new StaticArtifactAnalysisResult(
            FileName: safeFileName,
            SizeBytes: content.Length,
            Sha256: sha256,
            Sha1: sha1,
            Md5: md5,
            DetectedFileType: detectedType,
            ShannonEntropy: entropy,
            IsHighEntropy: isHighEntropy,
            MatchedRules: matchedRules,
            CarvedIocs: carvedIocs,
            Findings: findings,
            RiskScore: riskScore,
            Verdict: verdict,
            AnalyzedAtUtc: analyzedAt);
    }

    private static double ComputeShannonEntropy(ReadOnlySpan<byte> content)
    {
        if (content.IsEmpty)
        {
            return 0.0;
        }

        Span<int> counts = stackalloc int[256];
        foreach (var b in content)
        {
            counts[b]++;
        }

        double entropy = 0.0;
        double length = content.Length;
        for (var i = 0; i < 256; i++)
        {
            var count = counts[i];
            if (count == 0)
            {
                continue;
            }

            var p = count / length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    private static string DetectFileType(string fileName, ReadOnlySpan<byte> content)
    {
        if (content.IsEmpty)
        {
            return "Empty";
        }

        // Windows PE / MZ (4D 5A)
        if (content.Length >= 2 && content[0] == 0x4D && content[1] == 0x5A)
        {
            if (content.Length >= 64)
            {
                var peOffset = BitConverter.ToInt32(content[60..64]);
                if (peOffset > 0 && peOffset <= content.Length - 4 &&
                    content[peOffset] == 0x50 && content[peOffset + 1] == 0x45 &&
                    content[peOffset + 2] == 0x00 && content[peOffset + 3] == 0x00)
                {
                    return "Windows PE Executable (MZ/PE)";
                }
            }

            return "Windows MZ Executable";
        }

        // Linux ELF (7F 45 4C 46)
        if (content.Length >= 4 &&
            content[0] == 0x7F && content[1] == 0x45 && content[2] == 0x4C && content[3] == 0x46)
        {
            return "Linux ELF Executable";
        }

        // macOS Mach-O / Universal Binary
        if (content.Length >= 4 &&
            ((content[0] == 0xFE && content[1] == 0xED && content[2] == 0xFA && (content[3] == 0xCE || content[3] == 0xCF)) ||
             ((content[0] == 0xCE || content[0] == 0xCF) && content[1] == 0xFA && content[2] == 0xED && content[3] == 0xFE) ||
             (content[0] == 0xCA && content[1] == 0xFE && content[2] == 0xBA && content[3] == 0xBE)))
        {
            return "macOS Mach-O Executable";
        }

        // PDF (%PDF)
        if (content.Length >= 4 &&
            content[0] == 0x25 && content[1] == 0x50 && content[2] == 0x44 && content[3] == 0x46)
        {
            return "PDF Document";
        }

        // Windows Shortcut LNK (4C 00 00 00 01 14 02 00)
        if (content.Length >= 8 &&
            content[0] == 0x4C && content[1] == 0x00 && content[2] == 0x00 && content[3] == 0x00 &&
            content[4] == 0x01 && content[5] == 0x14 && content[6] == 0x02 && content[7] == 0x00)
        {
            return "Windows Shortcut (LNK)";
        }

        // OLE2 Compound Document / MSI (D0 CF 11 E0)
        if (content.Length >= 4 &&
            content[0] == 0xD0 && content[1] == 0xCF && content[2] == 0x11 && content[3] == 0xE0)
        {
            return "OLE2 Compound Document / MSI";
        }

        // ZIP / Office Open XML (PK..)
        if (content.Length >= 4 &&
            content[0] == 0x50 && content[1] == 0x4B &&
            ((content[2] == 0x03 && content[3] == 0x04) ||
             (content[2] == 0x05 && content[3] == 0x06) ||
             (content[2] == 0x07 && content[3] == 0x08)))
        {
            var probeLen = Math.Min(content.Length, 4096);
            var probe = Encoding.Latin1.GetString(content[..probeLen]);
            if (probe.Contains("[Content_Types].xml", StringComparison.OrdinalIgnoreCase) ||
                probe.Contains("word/", StringComparison.OrdinalIgnoreCase) ||
                probe.Contains("xl/", StringComparison.OrdinalIgnoreCase) ||
                probe.Contains("ppt/", StringComparison.OrdinalIgnoreCase))
            {
                return "Office Open XML Document (OOXML)";
            }

            return "ZIP Archive";
        }

        // GZIP (1F 8B)
        if (content.Length >= 2 && content[0] == 0x1F && content[1] == 0x8B)
        {
            return "GZIP Archive";
        }

        // RAR (52 61 72 21 1A 07)
        if (content.Length >= 6 &&
            content[0] == 0x52 && content[1] == 0x61 && content[2] == 0x72 &&
            content[3] == 0x21 && content[4] == 0x1A && content[5] == 0x07)
        {
            return "RAR Archive";
        }

        // 7-Zip (37 7A BC AF 27 1C)
        if (content.Length >= 6 &&
            content[0] == 0x37 && content[1] == 0x7A && content[2] == 0xBC &&
            content[3] == 0xAF && content[4] == 0x27 && content[5] == 0x1C)
        {
            return "7-Zip Archive";
        }

        // Text / HTML / Script heuristics
        if (IsPredominantlyText(content))
        {
            var sampleLen = Math.Min(content.Length, 8192);
            var text = Encoding.UTF8.GetString(content[..sampleLen]);
            var ext = Path.GetExtension(fileName);

            if (text.Contains("<!doctype html", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("<html", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("<script", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".html", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".htm", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".hta", StringComparison.OrdinalIgnoreCase))
            {
                return "HTML / Script Document";
            }

            if (ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".psm1", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("Invoke-Expression", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("-EncodedCommand", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("New-Object", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("powershell", StringComparison.OrdinalIgnoreCase))
            {
                return "PowerShell Script";
            }

            if (ext.Equals(".bat", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("@echo off", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("setlocal", StringComparison.OrdinalIgnoreCase))
            {
                return "Windows Batch Script";
            }

            if (ext.Equals(".vbs", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".vbe", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("WScript.Shell", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("CreateObject(", StringComparison.OrdinalIgnoreCase))
            {
                return "VBScript";
            }

            if (text.StartsWith("#!/bin/sh", StringComparison.Ordinal) ||
                text.StartsWith("#!/bin/bash", StringComparison.Ordinal) ||
                text.StartsWith("#!/usr/bin/env", StringComparison.Ordinal))
            {
                return "POSIX Shell Script";
            }

            return "Plain Text";
        }

        return "Unknown Binary";
    }

    private static bool IsPredominantlyText(ReadOnlySpan<byte> content)
    {
        var probeLen = Math.Min(content.Length, 4096);
        var printable = 0;

        for (var i = 0; i < probeLen; i++)
        {
            var b = content[i];
            if (b == 0x00)
            {
                return false;
            }

            if (b is >= 0x20 and <= 0x7E or (byte)'\r' or (byte)'\n' or (byte)'\t' or >= 0x80)
            {
                printable++;
            }
        }

        return printable >= probeLen * 0.85;
    }

    private static bool IsExtensionMasquerading(string fileName, string detectedType)
    {
        var ext = Path.GetExtension(fileName);
        if (string.IsNullOrEmpty(ext))
        {
            return false;
        }

        var claimsBenignDocOrMedia =
            ext.Equals(".pdf", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".doc", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".docx", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".xls", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".xlsx", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".txt", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".jpg", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".jpeg", StringComparison.OrdinalIgnoreCase) ||
            ext.Equals(".png", StringComparison.OrdinalIgnoreCase);

        if (!claimsBenignDocOrMedia)
        {
            return false;
        }

        return detectedType.Contains("Executable", StringComparison.OrdinalIgnoreCase) ||
               detectedType.Contains("Shortcut (LNK)", StringComparison.OrdinalIgnoreCase) ||
               detectedType.Contains("PowerShell", StringComparison.OrdinalIgnoreCase) ||
               detectedType.Contains("Batch", StringComparison.OrdinalIgnoreCase) ||
               detectedType.Contains("VBScript", StringComparison.OrdinalIgnoreCase) ||
               detectedType.Contains("HTML", StringComparison.OrdinalIgnoreCase);
    }

    private static string CarvePrintableStrings(ReadOnlySpan<byte> content)
    {
        if (content.IsEmpty)
        {
            return string.Empty;
        }

        var slice = content.Length > MaxBytesToCarve ? content[..MaxBytesToCarve] : content;
        var sb = new StringBuilder(Math.Min(slice.Length, 65536));

        // 1. Carve ASCII printable sequences (min length 4)
        var runStart = -1;
        for (var i = 0; i < slice.Length && sb.Length < MaxCarvedTextLength; i++)
        {
            var b = slice[i];
            var isPrintable = b is >= 0x20 and <= 0x7E or (byte)'\t' or (byte)'\r' or (byte)'\n';
            if (isPrintable)
            {
                if (runStart < 0)
                {
                    runStart = i;
                }
            }
            else if (runStart >= 0)
            {
                if (i - runStart >= 4)
                {
                    AppendAsciiRun(sb, slice[runStart..i]);
                    sb.Append('\n');
                }

                runStart = -1;
            }
        }

        if (runStart >= 0 && slice.Length - runStart >= 4 && sb.Length < MaxCarvedTextLength)
        {
            AppendAsciiRun(sb, slice[runStart..]);
            sb.Append('\n');
        }

        // 2. Carve UTF-16LE printable sequences (min length 4 chars)
        var utf16Buf = new StringBuilder(128);
        for (var i = 0; i + 1 < slice.Length && sb.Length < MaxCarvedTextLength; i += 2)
        {
            var lo = slice[i];
            var hi = slice[i + 1];
            if (hi == 0x00 && lo is >= 0x20 and <= 0x7E)
            {
                utf16Buf.Append((char)lo);
            }
            else
            {
                if (utf16Buf.Length >= 4)
                {
                    var remaining = MaxCarvedTextLength - sb.Length;
                    if (remaining > 0)
                    {
                        sb.Append(utf16Buf.ToString(0, Math.Min(utf16Buf.Length, remaining)));
                        sb.Append('\n');
                    }
                }

                utf16Buf.Clear();
            }
        }

        if (utf16Buf.Length >= 4 && sb.Length < MaxCarvedTextLength)
        {
            var remaining = MaxCarvedTextLength - sb.Length;
            sb.Append(utf16Buf.ToString(0, Math.Min(utf16Buf.Length, remaining)));
            sb.Append('\n');
        }

        return sb.ToString();
    }

    private static void AppendAsciiRun(StringBuilder sb, ReadOnlySpan<byte> run)
    {
        var remaining = MaxCarvedTextLength - sb.Length;
        if (remaining <= 0)
        {
            return;
        }

        var count = Math.Min(run.Length, remaining);
        for (var i = 0; i < count; i++)
        {
            sb.Append((char)run[i]);
        }
    }

    private static List<string> EvaluateRule(StaticYaraRule rule, string fileName, string carvedText)
    {
        var matches = new List<string>();

        if (rule.MatchAgainstFileNameOnly)
        {
            if (rule.RegexPattern is not null)
            {
                var regexMatch = rule.RegexPattern.Match(fileName);
                if (regexMatch.Success)
                {
                    matches.Add(regexMatch.Value);
                }
            }

            return matches;
        }

        if (rule.RegexPattern is not null)
        {
            var regexMatch = rule.RegexPattern.Match(carvedText);
            if (regexMatch.Success)
            {
                matches.Add(regexMatch.Value);
            }
        }

        foreach (var indicator in rule.Indicators)
        {
            if (carvedText.Contains(indicator, StringComparison.OrdinalIgnoreCase))
            {
                matches.Add(indicator);
            }
        }

        return matches.Count >= rule.MinimumMatches ? matches : [];
    }

    internal sealed record StaticYaraRule(
        string RuleId,
        string RuleName,
        string Severity,
        string Description,
        string[] Indicators,
        int MinimumMatches = 1,
        Regex? RegexPattern = null,
        bool MatchAgainstFileNameOnly = false);

    private static readonly IReadOnlyList<StaticYaraRule> BuiltInRules =
    [
        new StaticYaraRule(
            "NL-YARA-001",
            "PowerShell_Encoded_Or_DownloadCradle",
            "High",
            "Detects obfuscated PowerShell execution flags or in-memory download cradles.",
            [
                "-EncodedCommand", "-enc ", "DownloadString", "DownloadFile",
                "Invoke-Expression", "Invoke-WebRequest", "IEX(", "IEX (",
                "FromBase64String", "-ep bypass", "-ExecutionPolicy Bypass",
                "Net.WebClient", "-w hidden"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-002",
            "LOLBin_Proxy_Execution",
            "High",
            "Detects Living-off-the-Land binaries commonly abused for payload staging and execution.",
            [
                "mshta.exe", "mshta ", "certutil.exe", "certutil ",
                "bitsadmin.exe", "bitsadmin ", "rundll32.exe", "rundll32 ",
                "regsvr32 /s /n /u", "wmic process call create"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-003",
            "Office_VBA_Macro_AutoExecution",
            "High",
            "Detects Office VBA macro auto-execution hooks and script host invocation.",
            [
                "AutoOpen", "Auto_Open", "Document_Open", "Workbook_Open",
                "AutoExec", "WScript.Shell", "CreateObject(\"WScript"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-004",
            "Credential_Stealer_LSASS_Mimikatz",
            "Critical",
            "Detects credential harvesting tools and LSASS memory dumping patterns.",
            [
                "mimikatz", "sekurlsa", "logonpasswords", "lsass.exe",
                "comsvcs.dll", "MiniDump", "ntds.dit", "procdump"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-005",
            "C2_Framework_CobaltStrike_Meterpreter",
            "Critical",
            "Detects Cobalt Strike Beacon and Metasploit Meterpreter artifacts.",
            [
                "ReflectiveLoader", "beacon.dll", "beacon.x64.dll",
                "meterpreter", "metasploit", "metsrv", "spawnto_x64"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-006",
            "Ransomware_Recovery_Inhibition",
            "Critical",
            "Detects volume shadow copy deletion and Windows recovery inhibition commands.",
            [
                "vssadmin delete shadows", "vssadmin.exe delete shadows",
                "wbadmin delete catalog", "wmic shadowcopy delete",
                "bcdedit /set", "recoveryenabled no"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-007",
            "HTML_Smuggling_Dropper",
            "High",
            "Detects client-side HTML smuggling using Base64 decoding and Blob object URLs.",
            [
                "atob(", "Blob(", "createObjectURL", "msSaveOrOpenBlob", "Uint8Array"
            ],
            MinimumMatches: 2),

        new StaticYaraRule(
            "NL-YARA-008",
            "PE_Process_Injection_APIs",
            "High",
            "Detects Win32 API sequences associated with remote process injection or hollowing.",
            [
                "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext"
            ],
            MinimumMatches: 2),

        new StaticYaraRule(
            "NL-YARA-009",
            "Reverse_Shell_Payload",
            "Critical",
            "Detects interactive reverse shell command patterns.",
            [
                "/dev/tcp/", "nc -e ", "ncat -e ", "bash -i >&",
                "mkfifo /tmp/", "System.Net.Sockets.TCPClient", "socat exec:"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-010",
            "Double_Extension_Lure_Filename",
            "High",
            "Detects deceptive double-extension filenames disguising executables or shortcuts as documents.",
            [],
            MinimumMatches: 1,
            RegexPattern: DoubleExtensionRegex(),
            MatchAgainstFileNameOnly: true),

        new StaticYaraRule(
            "NL-YARA-011",
            "Defense_Evasion_AMSI_ETW_Tampering",
            "Critical",
            "Detects AMSI bypasses, ETW patching, or Microsoft Defender tampering.",
            [
                "AmsiScanBuffer", "amsiInitFailed", "EtwEventWrite",
                "DisableRealtimeMonitoring", "Set-MpPreference", "Add-MpPreference"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-012",
            "Persistence_ScheduledTask_Or_RunKey",
            "Medium",
            "Detects Windows persistence via scheduled tasks or Registry Run keys.",
            [
                "schtasks /create", "CurrentVersion\\Run", "New-ScheduledTask",
                "CurrentVersion\\RunOnce"
            ],
            MinimumMatches: 1)
    ];

    [GeneratedRegex(@"\.(?:pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png)\.(?:exe|scr|bat|cmd|ps1|vbs|vbe|js|jse|lnk|hta|msi|com|pif|iso|img)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DoubleExtensionRegex();
}
