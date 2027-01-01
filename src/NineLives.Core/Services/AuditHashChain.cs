using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

public sealed class AuditHashChain : IAuditHashChain
{
    private static readonly string Genesis = new('0', 64);

    public string GenesisHash => Genesis;

    public string ComputeEntryHash(
        long sequenceId,
        string entryId,
        DateTimeOffset timestampUtc,
        string actor,
        string actorRole,
        string authMethod,
        string sourceIp,
        string action,
        string resourceType,
        string resourceId,
        string outcome,
        string detailsJson,
        string previousHash)
    {
        var sb = new StringBuilder(512);
        sb.Append(sequenceId.ToString(CultureInfo.InvariantCulture)).Append('|');
        AppendCanonicalField(sb, entryId);
        sb.Append('|');
        sb.Append(CanonicalTime(timestampUtc)).Append('|');
        AppendCanonicalField(sb, actor);
        sb.Append('|');
        AppendCanonicalField(sb, actorRole);
        sb.Append('|');
        AppendCanonicalField(sb, authMethod);
        sb.Append('|');
        AppendCanonicalField(sb, sourceIp);
        sb.Append('|');
        AppendCanonicalField(sb, action);
        sb.Append('|');
        AppendCanonicalField(sb, resourceType);
        sb.Append('|');
        AppendCanonicalField(sb, resourceId);
        sb.Append('|');
        AppendCanonicalField(sb, outcome);
        sb.Append('|');
        AppendCanonicalField(sb, detailsJson);
        sb.Append('|');
        AppendCanonicalField(sb, previousHash);

        var payloadBytes = Encoding.UTF8.GetBytes(sb.ToString());
        var hashBytes = SHA256.HashData(payloadBytes);
        return Convert.ToHexStringLower(hashBytes);
    }

    public AuditVerificationResult VerifyChain(IReadOnlyList<AuditEntry> orderedEntries, AuditChainPosition? after = null)
    {
        ArgumentNullException.ThrowIfNull(orderedEntries);

        var verifiedAt = DateTimeOffset.UtcNow;
        var startsAfter = after?.SequenceId ?? 0;
        var totalEntries = startsAfter + orderedEntries.Count;
        var expectedPreviousHash = after?.EntryHash ?? GenesisHash;

        for (var i = 0; i < orderedEntries.Count; i++)
        {
            var entry = orderedEntries[i];
            var expectedSequenceId = startsAfter + i + 1L;

            if (entry.SequenceId != expectedSequenceId)
            {
                return new AuditVerificationResult(
                    IsValid: false,
                    TotalEntries: totalEntries,
                    FirstBrokenSequenceId: entry.SequenceId,
                    FailureReason: $"Sequence continuity broken: expected {expectedSequenceId}, found {entry.SequenceId}.",
                    VerifiedAtUtc: verifiedAt);
            }

            if (!FixedTimeEqualsHex(entry.PreviousHash, expectedPreviousHash))
            {
                return new AuditVerificationResult(
                    IsValid: false,
                    TotalEntries: totalEntries,
                    FirstBrokenSequenceId: entry.SequenceId,
                    FailureReason: $"PreviousHash continuity mismatch at sequence {entry.SequenceId}.",
                    VerifiedAtUtc: verifiedAt);
            }

            if (!IsUnchanged(entry))
            {
                return new AuditVerificationResult(
                    IsValid: false,
                    TotalEntries: totalEntries,
                    FirstBrokenSequenceId: entry.SequenceId,
                    FailureReason: $"EntryHash integrity failure at sequence {entry.SequenceId}.",
                    VerifiedAtUtc: verifiedAt);
            }

            expectedPreviousHash = entry.EntryHash;
        }

        return new AuditVerificationResult(
            IsValid: true,
            TotalEntries: totalEntries,
            FirstBrokenSequenceId: null,
            FailureReason: null,
            VerifiedAtUtc: verifiedAt);
    }

    public bool IsUnchanged(AuditEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return FixedTimeEqualsHex(entry.EntryHash, ComputeEntryHash(
            entry.SequenceId,
            entry.EntryId,
            entry.TimestampUtc,
            entry.Actor,
            entry.ActorRole,
            entry.AuthMethod,
            entry.SourceIp,
            entry.Action,
            entry.ResourceType,
            entry.ResourceId,
            entry.Outcome,
            entry.DetailsJson,
            entry.PreviousHash));
    }

    public string FormatAsCef(AuditEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);

        var actionHeader = EscapeCefHeader(entry.Action);
        var severity = MapCefSeverity(entry.Action, entry.Outcome);

        var sb = new StringBuilder(512);
        sb.Append("CEF:0|NineLives|CyberSOAR|1.0|");
        sb.Append(actionHeader).Append('|');
        sb.Append(actionHeader).Append('|');
        sb.Append(severity.ToString(CultureInfo.InvariantCulture)).Append('|');

        sb.Append("rt=").Append(entry.TimestampUtc.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture));
        sb.Append(" externalId=").Append(EscapeCefExtension(entry.EntryId));
        sb.Append(" suser=").Append(EscapeCefExtension(entry.Actor));
        if (!string.IsNullOrEmpty(entry.ActorRole))
        {
            sb.Append(" spriv=").Append(EscapeCefExtension(entry.ActorRole));
        }
        if (!string.IsNullOrEmpty(entry.SourceIp))
        {
            sb.Append(" src=").Append(EscapeCefExtension(entry.SourceIp));
        }
        sb.Append(" outcome=").Append(EscapeCefExtension(entry.Outcome));
        sb.Append(" cs1=").Append(EscapeCefExtension(entry.ResourceType)).Append(" cs1Label=ResourceType");
        sb.Append(" cs2=").Append(EscapeCefExtension(entry.ResourceId)).Append(" cs2Label=ResourceId");
        if (!string.IsNullOrEmpty(entry.AuthMethod))
        {
            sb.Append(" cs3=").Append(EscapeCefExtension(entry.AuthMethod)).Append(" cs3Label=AuthMethod");
        }
        sb.Append(" cs4=").Append(EscapeCefExtension(entry.EntryHash)).Append(" cs4Label=EntryHash");
        sb.Append(" cn1=").Append(entry.SequenceId.ToString(CultureInfo.InvariantCulture)).Append(" cn1Label=SequenceId");

        // Without these two, nobody could compute the hash of the entry from this export
        sb.Append(" cs5=").Append(EscapeCefExtension(entry.PreviousHash)).Append(" cs5Label=PreviousHash");
        sb.Append(" cs6=").Append(CanonicalTime(entry.TimestampUtc)).Append(" cs6Label=TimestampUtc");

        if (!string.IsNullOrEmpty(entry.DetailsJson))
        {
            sb.Append(" msg=").Append(EscapeCefExtension(entry.DetailsJson));
        }

        return sb.ToString();
    }

    private static string CanonicalTime(DateTimeOffset time) => time.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    private static void AppendCanonicalField(StringBuilder sb, string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return;
        }

        foreach (var ch in value)
        {
            switch (ch)
            {
                case '\\':
                    sb.Append(@"\\");
                    break;
                case '|':
                    sb.Append(@"\|");
                    break;
                default:
                    sb.Append(ch);
                    break;
            }
        }
    }

    private static bool FixedTimeEqualsHex(string? actual, string expected)
    {
        if (string.IsNullOrEmpty(actual))
        {
            return false;
        }

        var actualBytes = Encoding.UTF8.GetBytes(actual.ToLowerInvariant());
        var expectedBytes = Encoding.UTF8.GetBytes(expected.ToLowerInvariant());

        return actualBytes.Length == expectedBytes.Length &&
               CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
    }

    private static int MapCefSeverity(string? action, string? outcome)
    {
        if (!string.IsNullOrEmpty(outcome) &&
            (outcome.Contains("Denied", StringComparison.OrdinalIgnoreCase) ||
             outcome.Contains("Blocked", StringComparison.OrdinalIgnoreCase) ||
             outcome.Contains("Fail", StringComparison.OrdinalIgnoreCase) ||
             outcome.Contains("Error", StringComparison.OrdinalIgnoreCase) ||
             outcome.Contains("Unauthorized", StringComparison.OrdinalIgnoreCase) ||
             outcome.Contains("Tamper", StringComparison.OrdinalIgnoreCase)))
        {
            return 8;
        }

        if (!string.IsNullOrEmpty(action) &&
            (action.Contains("Burn", StringComparison.OrdinalIgnoreCase) ||
             action.Contains("Launch", StringComparison.OrdinalIgnoreCase) ||
             action.Contains("Detonat", StringComparison.OrdinalIgnoreCase) ||
             action.Contains("Delete", StringComparison.OrdinalIgnoreCase) ||
             action.Contains("Sentinel", StringComparison.OrdinalIgnoreCase) ||
             action.Contains("Auth", StringComparison.OrdinalIgnoreCase)))
        {
            return 5;
        }

        return 3;
    }

    private static string EscapeCefHeader(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "Unknown";
        }

        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
        {
            switch (ch)
            {
                case '\\':
                    sb.Append(@"\\");
                    break;
                case '|':
                    sb.Append(@"\|");
                    break;
                case '\r':
                case '\n':
                    sb.Append(' ');
                    break;
                default:
                    sb.Append(ch);
                    break;
            }
        }

        return sb.ToString();
    }

    private static string EscapeCefExtension(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
        {
            switch (ch)
            {
                case '\\':
                    sb.Append(@"\\");
                    break;
                case '=':
                    sb.Append(@"\=");
                    break;
                case '\r':
                    sb.Append(@"\r");
                    break;
                case '\n':
                    sb.Append(@"\n");
                    break;
                default:
                    sb.Append(ch);
                    break;
            }
        }

        return sb.ToString();
    }
}
