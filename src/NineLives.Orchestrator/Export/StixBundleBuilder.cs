using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Sentinel;

namespace NineLives.Orchestrator.Export;

/// <summary>
/// Exports a case as a STIX 2.1 bundle for Sentinel threat intelligence, MISP, OpenCTI or any TAXII workflow.
/// Object IDs are derived from content, so exporting a case again updates objects instead of duplicating them.
/// </summary>
public static class StixBundleBuilder
{
    // Fixed namespace for NineLives name-based (version 5) UUIDs.
    private static readonly Guid Namespace = new("6f1d2c1e-6a0f-4a53-9c57-5d0c8f0b9e21");
    private static readonly string IdentityId = ObjectId("identity", "ninelives");

    // What is the same in every bundle needs the same dates in each. STIX allows only one "created" for an ID.
    private const string Always = "2026-01-01T00:00:00.000Z";

    public static byte[] Build(InvestigationCase investigationCase, IIndicatorPolicy indicatorPolicy)
    {
        var created = Timestamp(investigationCase.CreatedAtUtc);
        var modified = Timestamp(investigationCase.UpdatedAtUtc);
        var references = new List<string>();
        var isNamed = investigationCase.Resolution is { HasNamedIndicators: true };

        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            json.WriteStartObject();
            json.WriteString("type", "bundle");
            json.WriteString("id", ObjectId("bundle", investigationCase.CaseId + modified));
            json.WriteStartArray("objects");

            StartObject(json, "identity", IdentityId, Always, Always, createdBy: false);
            json.WriteString("name", "NineLives");
            json.WriteString("identity_class", "system");
            json.WriteEndObject();

            foreach (var ioc in SentLink.AsSent(indicatorPolicy.SelectPublishable(investigationCase)))
            {
                if (SentinelSoarClient.BuildStixPattern(ioc) is { } pattern)
                {
                    var id = ObjectId("indicator", investigationCase.CaseId + pattern);
                    references.Add(id);
                    StartObject(json, "indicator", id, created, modified);
                    json.WriteString("name", $"{ioc.Type}: {ioc.DefangedValue}");
                    json.WriteString("description", isNamed ? $"Named as malicious by {(investigationCase.Resolution!.IsByAPerson ? "an analyst" : "a script")} in NineLives case {investigationCase.CaseId}." : $"Observed in NineLives case {investigationCase.CaseId}. Verdict {investigationCase.Verdict}.");
                    json.WriteString("pattern", pattern);
                    json.WriteString("pattern_type", "stix");
                    json.WriteString("valid_from", created);

                    // Sites and addresses change hands, and without an end other tools keep an indicator for good
                    json.WriteString("valid_until", Timestamp(investigationCase.UpdatedAtUtc + SentinelSyncState.IndicatorLifetime));
                    json.WriteNumber("confidence", isNamed && investigationCase.Resolution!.IsByAPerson ? SentinelSoarClient.ConfirmedByAPerson : Math.Clamp(investigationCase.RiskScore, 0, 100));
                    WriteStrings(json, "indicator_types", ["malicious-activity"]);
                    json.WriteEndObject();
                }
            }

            foreach (var technique in investigationCase.AttackTechniques)
            {
                var id = ObjectId("attack-pattern", technique.Id);
                references.Add(id);
                StartObject(json, "attack-pattern", id, Always, Always);
                json.WriteString("name", technique.Name);
                json.WriteStartArray("external_references");
                json.WriteStartObject();
                json.WriteString("source_name", "mitre-attack");
                json.WriteString("external_id", technique.Id);
                json.WriteString("url", $"https://attack.mitre.org/techniques/{technique.Id.Replace('.', '/')}");
                json.WriteEndObject();
                json.WriteEndArray();
                json.WriteEndObject();
            }

            StartObject(json, "report", ObjectId("report", investigationCase.CaseId), created, modified);
            json.WriteString("name", $"{investigationCase.CaseId}: {investigationCase.Title}");
            json.WriteString(
                "description",
                $"Verdict {investigationCase.Verdict}, risk {RiskScores.Display(investigationCase.RiskScore, investigationCase.Verdict)}, source {investigationCase.Source}.");
            json.WriteString("published", modified);
            WriteStrings(json, "report_types", ["threat-report"]);
            WriteStrings(json, "object_refs", references.Count > 0 ? references : [IdentityId]);
            json.WriteEndObject();

            json.WriteEndArray();
            json.WriteEndObject();
        }

        return buffer.ToArray();
    }

    private static void StartObject(
        Utf8JsonWriter json,
        string type,
        string id,
        string created,
        string modified,
        bool createdBy = true)
    {
        json.WriteStartObject();
        json.WriteString("type", type);
        json.WriteString("spec_version", "2.1");
        json.WriteString("id", id);
        if (createdBy)
        {
            json.WriteString("created_by_ref", IdentityId);
        }

        json.WriteString("created", created);
        json.WriteString("modified", modified);
    }

    private static void WriteStrings(Utf8JsonWriter json, string name, IEnumerable<string> values)
    {
        json.WriteStartArray(name);
        foreach (var value in values)
        {
            json.WriteStringValue(value);
        }

        json.WriteEndArray();
    }

    private static string Timestamp(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    /// <summary>RFC 9562 version 5 UUID over the object type and name.</summary>
    private static string ObjectId(string type, string name)
    {
        var hash = SHA1.HashData([.. Namespace.ToByteArray(bigEndian: true), .. Encoding.UTF8.GetBytes($"{type}:{name}")]);
        hash[6] = (byte)((hash[6] & 0x0F) | 0x50);
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80);
        return $"{type}--{new Guid(hash.AsSpan(0, 16), bigEndian: true)}";
    }
}
