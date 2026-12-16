using System.Text.Json;
using System.Text.Json.Serialization;
using NineLives.Core.Models;

namespace NineLives.Core.Serialization;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(ExtractedIoc))]
[JsonSerializable(typeof(List<ExtractedIoc>))]
[JsonSerializable(typeof(IReadOnlyList<ExtractedIoc>))]
[JsonSerializable(typeof(SsrfValidationResult))]
[JsonSerializable(typeof(PhishingInspectionResult))]
[JsonSerializable(typeof(List<PhishingInspectionResult>))]
[JsonSerializable(typeof(YaraRuleMatch))]
[JsonSerializable(typeof(StaticArtifactAnalysisResult))]
[JsonSerializable(typeof(List<StaticArtifactAnalysisResult>))]
[JsonSerializable(typeof(CyberbroEngineResult))]
[JsonSerializable(typeof(CyberbroAnalysisReport))]
[JsonSerializable(typeof(DetonationChamber))]
[JsonSerializable(typeof(List<DetonationChamber>))]
[JsonSerializable(typeof(IReadOnlyList<DetonationChamber>))]
[JsonSerializable(typeof(InvestigationCase))]
[JsonSerializable(typeof(List<InvestigationCase>))]
[JsonSerializable(typeof(IReadOnlyList<InvestigationCase>))]
[JsonSerializable(typeof(AuditEntry))]
[JsonSerializable(typeof(List<AuditEntry>))]
[JsonSerializable(typeof(IReadOnlyList<AuditEntry>))]
[JsonSerializable(typeof(AuditVerificationResult))]
[JsonSerializable(typeof(AuthenticatedPrincipal))]
[JsonSerializable(typeof(CreateCaseRequest))]
[JsonSerializable(typeof(LaunchChamberRequest))]
[JsonSerializable(typeof(BurnChamberRequest))]
[JsonSerializable(typeof(InspectUrlRequest))]
[JsonSerializable(typeof(EnrichIocsRequest))]
[JsonSerializable(typeof(AnalyzeSampleRequest))]
[JsonSerializable(typeof(SentinelEntityDto))]
[JsonSerializable(typeof(SentinelIncidentWebhookPayload))]
[JsonSerializable(typeof(SentinelWriteBackResult))]
[JsonSerializable(typeof(SentinelIngestResponse))]
[JsonSerializable(typeof(ChamberAccessTokenResponse))]
[JsonSerializable(typeof(AuditQueryResponse))]
[JsonSerializable(typeof(HealthStatusResponse))]
[JsonSerializable(typeof(SamlStatusResponse))]
[JsonSerializable(typeof(RbacRoleDefinition))]
[JsonSerializable(typeof(IReadOnlyList<RbacRoleDefinition>))]
[JsonSerializable(typeof(List<RbacRoleDefinition>))]
[JsonSerializable(typeof(RbacMeResponse))]
[JsonSerializable(typeof(RbacMatrixResponse))]
[JsonSerializable(typeof(IReadOnlyList<string>))]
[JsonSerializable(typeof(DevLoginRequest))]
[JsonSerializable(typeof(ErrorResponse))]
[JsonSerializable(typeof(SamlAssertionValidationResult))]
[JsonSerializable(typeof(SamlAuthnRequestResult))]
[JsonSerializable(typeof(IReadOnlyDictionary<string, string>))]
[JsonSerializable(typeof(Dictionary<string, string>))]
[JsonSerializable(typeof(Dictionary<string, JsonElement>))]
[JsonSerializable(typeof(JsonElement))]
public partial class NineLivesJsonContext : JsonSerializerContext
{
}
