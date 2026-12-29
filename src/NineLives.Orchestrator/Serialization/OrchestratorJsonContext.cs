using System.Text.Json;
using System.Text.Json.Serialization;
using NineLives.Core.Models;

namespace NineLives.Orchestrator.Serialization;

// ============================================================================
// Docker Engine API v1.47 Wire DTOs
// ============================================================================

public sealed class DockerEmptyObject;

public sealed class DockerPortBinding
{
    [JsonPropertyName("HostIp")]
    public string HostIp { get; set; } = "0.0.0.0";

    [JsonPropertyName("HostPort")]
    public string HostPort { get; set; } = string.Empty;
}

public sealed class DockerHostConfig
{
    [JsonPropertyName("CapDrop")]
    public List<string> CapDrop { get; set; } = [];

    [JsonPropertyName("CapAdd")]
    public List<string>? CapAdd { get; set; }

    [JsonPropertyName("SecurityOpt")]
    public List<string> SecurityOpt { get; set; } = [];

    [JsonPropertyName("Memory")]
    public long Memory { get; set; }

    [JsonPropertyName("MemorySwap")]
    public long MemorySwap { get; set; }

    [JsonPropertyName("NanoCpus")]
    public long NanoCpus { get; set; }

    [JsonPropertyName("PidsLimit")]
    public long PidsLimit { get; set; }

    [JsonPropertyName("ShmSize")]
    public long ShmSize { get; set; }

    [JsonPropertyName("AutoRemove")]
    public bool AutoRemove { get; set; }

    [JsonPropertyName("ReadonlyRootfs")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool ReadonlyRootfs { get; set; }

    [JsonPropertyName("NetworkMode")]
    public string NetworkMode { get; set; } = string.Empty;

    [JsonPropertyName("Dns")]
    public List<string>? Dns { get; set; }

    [JsonPropertyName("PortBindings")]
    public Dictionary<string, List<DockerPortBinding>> PortBindings { get; set; } = [];
}

public sealed class DockerCreateContainerRequest
{
    [JsonPropertyName("Image")]
    public string Image { get; set; } = string.Empty;

    [JsonPropertyName("Env")]
    public List<string> Env { get; set; } = [];

    [JsonPropertyName("Cmd")]
    public List<string>? Cmd { get; set; }

    [JsonPropertyName("Labels")]
    public Dictionary<string, string> Labels { get; set; } = [];

    [JsonPropertyName("ExposedPorts")]
    public Dictionary<string, DockerEmptyObject> ExposedPorts { get; set; } = [];

    [JsonPropertyName("HostConfig")]
    public DockerHostConfig HostConfig { get; set; } = new();
}

public sealed class DockerCreateContainerResponse
{
    [JsonPropertyName("Id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("Warnings")]
    public List<string>? Warnings { get; set; }
}

public sealed class DockerInspectContainerResponse
{
    [JsonPropertyName("Id")]
    public string? Id { get; set; }

    [JsonPropertyName("Name")]
    public string? Name { get; set; }

    [JsonPropertyName("State")]
    public DockerContainerState? State { get; set; }

    [JsonPropertyName("NetworkSettings")]
    public DockerNetworkSettings? NetworkSettings { get; set; }

    [JsonPropertyName("Config")]
    public DockerContainerConfig? Config { get; set; }
}

public sealed class DockerContainerConfig
{
    [JsonPropertyName("Env")]
    public List<string>? Env { get; set; }
}

public sealed class DockerContainerSummary
{
    [JsonPropertyName("Id")]
    public string? Id { get; set; }

    [JsonPropertyName("Labels")]
    public Dictionary<string, string>? Labels { get; set; }
}

public sealed class DockerContainerState
{
    [JsonPropertyName("Status")]
    public string? Status { get; set; }

    [JsonPropertyName("Running")]
    public bool Running { get; set; }
}

public sealed class DockerNetworkSettings
{
    [JsonPropertyName("IPAddress")]
    public string? IPAddress { get; set; }

    [JsonPropertyName("Networks")]
    public Dictionary<string, DockerEndpointSettings>? Networks { get; set; }
}

public sealed class DockerEndpointSettings
{
    [JsonPropertyName("IPAddress")]
    public string? IPAddress { get; set; }
}

public sealed class DockerWaitContainerResponse
{
    [JsonPropertyName("StatusCode")]
    public int StatusCode { get; set; }
}

public sealed class DockerInspectNetworkResponse
{
    [JsonPropertyName("Id")]
    public string? Id { get; set; }

    [JsonPropertyName("Name")]
    public string? Name { get; set; }

    [JsonPropertyName("Internal")]
    public bool Internal { get; set; }

    [JsonPropertyName("Options")]
    public Dictionary<string, string>? Options { get; set; }

    [JsonPropertyName("IPAM")]
    public DockerNetworkIpam? Ipam { get; set; }
}

public sealed class DockerNetworkIpam
{
    [JsonPropertyName("Config")]
    public List<DockerNetworkIpamConfig>? Config { get; set; }
}

public sealed class DockerNetworkIpamConfig
{
    [JsonPropertyName("Subnet")]
    public string? Subnet { get; set; }

    [JsonPropertyName("Gateway")]
    public string? Gateway { get; set; }
}

// ============================================================================
// Kasm Workspaces Community Edition Developer API Wire DTOs
// ============================================================================

public sealed class KasmAuthRequest
{
    [JsonPropertyName("api_key")]
    public string ApiKey { get; set; } = string.Empty;

    [JsonPropertyName("api_key_secret")]
    public string ApiKeySecret { get; set; } = string.Empty;
}

public sealed class KasmGetImagesResponse
{
    [JsonPropertyName("images")]
    public List<KasmImageDto>? Images { get; set; }

    [JsonPropertyName("error_message")]
    public string? ErrorMessage { get; set; }
}

public sealed class KasmImageDto
{
    [JsonPropertyName("image_id")]
    public string? ImageId { get; set; }

    [JsonPropertyName("friendly_name")]
    public string? FriendlyName { get; set; }

    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; } = true;

    [JsonPropertyName("available")]
    public bool Available { get; set; } = true;
}

public sealed class KasmRequestSessionPayload
{
    [JsonPropertyName("api_key")]
    public string ApiKey { get; set; } = string.Empty;

    [JsonPropertyName("api_key_secret")]
    public string ApiKeySecret { get; set; } = string.Empty;

    [JsonPropertyName("image_id")]
    public string ImageId { get; set; } = string.Empty;

    [JsonPropertyName("user_id")]
    public string? UserId { get; set; }

    [JsonPropertyName("enable_sharing")]
    public bool EnableSharing { get; set; }

    /// <summary>
    /// A workspace can keep the profile of a user from one session to the next, and all chambers can run as the same user.
    /// What a hostile page leaves in a browser must not be there for the next investigation.
    /// </summary>
    [JsonPropertyName("persistent_profile_mode")]
    public string PersistentProfileMode { get; } = "Disabled";

    [JsonPropertyName("kasm_url")]
    public string? KasmUrl { get; set; }

    [JsonPropertyName("environment")]
    public Dictionary<string, string>? Environment { get; set; }
}

public sealed class KasmRequestSessionResponse
{
    [JsonPropertyName("kasm_id")]
    public string? KasmId { get; set; }

    [JsonPropertyName("user_id")]
    public string? UserId { get; set; }

    [JsonPropertyName("session_token")]
    public string? SessionToken { get; set; }

    [JsonPropertyName("kasm_url")]
    public string? KasmUrl { get; set; }

    [JsonPropertyName("operational_status")]
    public string? OperationalStatus { get; set; }

    [JsonPropertyName("error_message")]
    public string? ErrorMessage { get; set; }
}

public sealed class KasmStatusRequest
{
    [JsonPropertyName("api_key")]
    public string ApiKey { get; set; } = string.Empty;

    [JsonPropertyName("api_key_secret")]
    public string ApiKeySecret { get; set; } = string.Empty;

    [JsonPropertyName("kasm_id")]
    public string KasmId { get; set; } = string.Empty;

    [JsonPropertyName("user_id")]
    public string? UserId { get; set; }
}

public sealed class KasmStatusResponse
{
    [JsonPropertyName("kasm_url")]
    public string? KasmUrl { get; set; }

    [JsonPropertyName("operational_status")]
    public string? OperationalStatus { get; set; }

    [JsonPropertyName("kasm")]
    public KasmSessionDetails? Kasm { get; set; }

    [JsonPropertyName("error_message")]
    public string? ErrorMessage { get; set; }
}

public sealed class KasmSessionDetails
{
    [JsonPropertyName("kasm_id")]
    public string? KasmId { get; set; }

    [JsonPropertyName("operational_status")]
    public string? OperationalStatus { get; set; }

    [JsonPropertyName("hostname")]
    public string? Hostname { get; set; }

    [JsonPropertyName("port")]
    public int? Port { get; set; }
}

public sealed class KasmGetSessionsResponse
{
    [JsonPropertyName("kasms")]
    public List<KasmSessionDetails>? Kasms { get; set; }

    [JsonPropertyName("error_message")]
    public string? ErrorMessage { get; set; }
}

public sealed class KasmDestroyRequest
{
    [JsonPropertyName("api_key")]
    public string ApiKey { get; set; } = string.Empty;

    [JsonPropertyName("api_key_secret")]
    public string ApiKeySecret { get; set; } = string.Empty;

    [JsonPropertyName("kasm_id")]
    public string KasmId { get; set; } = string.Empty;

    [JsonPropertyName("user_id")]
    public string? UserId { get; set; }

    [JsonPropertyName("force")]
    public bool Force { get; set; } = true;
}

public sealed class KasmKeepAliveRequest
{
    [JsonPropertyName("api_key")]
    public string ApiKey { get; set; } = string.Empty;

    [JsonPropertyName("api_key_secret")]
    public string ApiKeySecret { get; set; } = string.Empty;

    [JsonPropertyName("kasm_id")]
    public string KasmId { get; set; } = string.Empty;
}

public sealed class KasmKeepAliveResponse
{
    /// <summary>The user has used up what the group allows, so the time was not extended.</summary>
    [JsonPropertyName("usage_reached")]
    public bool UsageReached { get; set; }

    [JsonPropertyName("error_message")]
    public string? ErrorMessage { get; set; }
}

public sealed class KasmDestroyResponse
{
    [JsonPropertyName("error_message")]
    public string? ErrorMessage { get; set; }
}

// ============================================================================
// Cyberbro CTI API Wire DTOs
// ============================================================================

public sealed class CyberbroAnalyzeRequest
{
    [JsonPropertyName("text")]
    public string Text { get; set; } = string.Empty;

    [JsonPropertyName("engines")]
    public List<string> Engines { get; set; } = [];
}

public sealed class CyberbroAnalyzeResponse
{
    [JsonPropertyName("analysis_id")]
    public string? AnalysisId { get; set; }

    [JsonPropertyName("link")]
    public string? Link { get; set; }
}

public sealed class CyberbroStatusResponse
{
    [JsonPropertyName("complete")]
    public bool Complete { get; set; }

    [JsonPropertyName("status")]
    public string? Status { get; set; }
}

// ============================================================================
// Azure Entra ID & IMDS OAuth2 Token DTO
// ============================================================================

public sealed class AzureOAuthTokenResponse
{
    [JsonPropertyName("access_token")]
    public string? AccessToken { get; set; }

    [JsonPropertyName("token_type")]
    public string? TokenType { get; set; }

    /// <summary>
    /// IMDS may return expires_in as a JSON string ("86399") while Entra ID returns a JSON number (3599).
    /// </summary>
    [JsonPropertyName("expires_in")]
    public JsonElement? ExpiresIn { get; set; }

    [JsonPropertyName("expires_on")]
    public JsonElement? ExpiresOn { get; set; }
}

// ============================================================================
// Microsoft Sentinel Incident Comment & STIX 2.1 Indicator Wire DTOs
// ============================================================================

public sealed class SentinelCommentRequest
{
    [JsonPropertyName("properties")]
    public SentinelCommentProperties Properties { get; set; } = new();
}

public sealed class SentinelCommentProperties
{
    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;
}

public sealed class SentinelThreatIndicatorRequest
{
    [JsonPropertyName("kind")]
    public string Kind { get; set; } = "indicator";

    [JsonPropertyName("properties")]
    public SentinelThreatIndicatorProperties Properties { get; set; } = new();
}

public sealed class SentinelThreatIndicatorProperties
{
    [JsonPropertyName("displayName")]
    public string DisplayName { get; set; } = string.Empty;

    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    [JsonPropertyName("pattern")]
    public string Pattern { get; set; } = string.Empty;

    [JsonPropertyName("patternType")]
    public string PatternType { get; set; } = string.Empty;

    [JsonPropertyName("patternVersion")]
    public string PatternVersion { get; set; } = "2.1";

    [JsonPropertyName("source")]
    public string Source { get; set; } = "NineLives-SOAR";

    [JsonPropertyName("confidence")]
    public int Confidence { get; set; }

    [JsonPropertyName("threatTypes")]
    public List<string> ThreatTypes { get; set; } = [];

    [JsonPropertyName("labels")]
    public List<string> Labels { get; set; } = [];

    [JsonPropertyName("threatIntelligenceTags")]
    public List<string> ThreatIntelligenceTags { get; set; } = [];

    [JsonPropertyName("validFrom")]
    public string ValidFrom { get; set; } = string.Empty;

    [JsonPropertyName("validUntil")]
    public string ValidUntil { get; set; } = string.Empty;

    [JsonPropertyName("revoked")]
    public bool Revoked { get; set; }
}

// ============================================================================
// Microsoft Graph advanced hunting & Defender for Endpoint indicator Wire DTOs
// ============================================================================

public sealed class GraphHuntingQueryRequest
{
    [JsonPropertyName("Query")]
    public string Query { get; set; } = string.Empty;

    [JsonPropertyName("Timespan")]
    public string Timespan { get; set; } = string.Empty;
}

/// <summary>POST /security/collaboration/analyzedEmails/remediate</summary>
public sealed class GraphRemediateRequest
{
    [JsonPropertyName("displayName")]
    public string DisplayName { get; set; } = string.Empty;

    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    [JsonPropertyName("severity")]
    public string Severity { get; set; } = string.Empty;

    [JsonPropertyName("action")]
    public string Action { get; set; } = string.Empty;

    [JsonPropertyName("remediateSendersCopy")]
    public bool RemediateSendersCopy { get; set; }

    [JsonPropertyName("analyzedEmails")]
    public List<GraphAnalyzedEmail> AnalyzedEmails { get; set; } = [];
}

public sealed class GraphAnalyzedEmail
{
    [JsonPropertyName("networkMessageId")]
    public string NetworkMessageId { get; set; } = string.Empty;

    [JsonPropertyName("recipientEmailAddress")]
    public string RecipientEmailAddress { get; set; } = string.Empty;
}

public sealed class DefenderIndicatorRequest
{
    [JsonPropertyName("indicatorValue")]
    public string IndicatorValue { get; set; } = string.Empty;

    [JsonPropertyName("indicatorType")]
    public string IndicatorType { get; set; } = string.Empty;

    [JsonPropertyName("action")]
    public string Action { get; set; } = string.Empty;

    [JsonPropertyName("title")]
    public string Title { get; set; } = string.Empty;

    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    [JsonPropertyName("severity")]
    public string Severity { get; set; } = string.Empty;

    [JsonPropertyName("expirationTime")]
    public DateTimeOffset ExpirationTime { get; set; }

    [JsonPropertyName("generateAlert")]
    public bool GenerateAlert { get; set; }
}

// ============================================================================
// Azure Monitor Logs Ingestion API (DCR) Audit Record Wire DTO
// ============================================================================

public sealed class SentinelDcrAuditRecord
{
    [JsonPropertyName("TimeGenerated")]
    public DateTimeOffset TimeGenerated { get; set; }

    /// <summary>The data collection rule sets TimeGenerated from this column, so without it Azure records the upload time.</summary>
    [JsonPropertyName("TimestampUtc")]
    public DateTimeOffset TimestampUtc { get; set; }

    [JsonPropertyName("SequenceId")]
    public long SequenceId { get; set; }

    [JsonPropertyName("EntryId")]
    public string EntryId { get; set; } = string.Empty;

    [JsonPropertyName("Actor")]
    public string Actor { get; set; } = string.Empty;

    [JsonPropertyName("ActorRole")]
    public string ActorRole { get; set; } = string.Empty;

    [JsonPropertyName("AuthMethod")]
    public string AuthMethod { get; set; } = string.Empty;

    [JsonPropertyName("SourceIp")]
    public string SourceIp { get; set; } = string.Empty;

    [JsonPropertyName("Action")]
    public string Action { get; set; } = string.Empty;

    [JsonPropertyName("ResourceType")]
    public string ResourceType { get; set; } = string.Empty;

    [JsonPropertyName("ResourceId")]
    public string ResourceId { get; set; } = string.Empty;

    [JsonPropertyName("Outcome")]
    public string Outcome { get; set; } = string.Empty;

    [JsonPropertyName("DetailsJson")]
    public string DetailsJson { get; set; } = string.Empty;

    [JsonPropertyName("PreviousHash")]
    public string PreviousHash { get; set; } = string.Empty;

    [JsonPropertyName("EntryHash")]
    public string EntryHash { get; set; } = string.Empty;
}

// ============================================================================
// Source-Generated AOT JsonSerializerContext
// ============================================================================

[JsonSourceGenerationOptions(
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(GraphHuntingQueryRequest))]
[JsonSerializable(typeof(DefenderIndicatorRequest))]
[JsonSerializable(typeof(GraphRemediateRequest))]
[JsonSerializable(typeof(List<string>))]
[JsonSerializable(typeof(DockerEmptyObject))]
[JsonSerializable(typeof(DockerPortBinding))]
[JsonSerializable(typeof(DockerHostConfig))]
[JsonSerializable(typeof(DockerCreateContainerRequest))]
[JsonSerializable(typeof(DockerCreateContainerResponse))]
[JsonSerializable(typeof(DockerInspectContainerResponse))]
[JsonSerializable(typeof(DockerContainerState))]
[JsonSerializable(typeof(DockerNetworkSettings))]
[JsonSerializable(typeof(DockerEndpointSettings))]
[JsonSerializable(typeof(DockerWaitContainerResponse))]
[JsonSerializable(typeof(DockerInspectNetworkResponse))]
[JsonSerializable(typeof(List<DockerInspectNetworkResponse>))]
[JsonSerializable(typeof(DockerNetworkIpam))]
[JsonSerializable(typeof(DockerNetworkIpamConfig))]
[JsonSerializable(typeof(KasmAuthRequest))]
[JsonSerializable(typeof(KasmGetImagesResponse))]
[JsonSerializable(typeof(KasmImageDto))]
[JsonSerializable(typeof(List<KasmImageDto>))]
[JsonSerializable(typeof(KasmRequestSessionPayload))]
[JsonSerializable(typeof(KasmRequestSessionResponse))]
[JsonSerializable(typeof(KasmStatusRequest))]
[JsonSerializable(typeof(KasmStatusResponse))]
[JsonSerializable(typeof(KasmSessionDetails))]
[JsonSerializable(typeof(KasmGetSessionsResponse))]
[JsonSerializable(typeof(DockerContainerConfig))]
[JsonSerializable(typeof(List<DockerContainerSummary>))]
[JsonSerializable(typeof(KasmDestroyRequest))]
[JsonSerializable(typeof(KasmDestroyResponse))]
[JsonSerializable(typeof(KasmKeepAliveRequest))]
[JsonSerializable(typeof(KasmKeepAliveResponse))]
[JsonSerializable(typeof(CyberbroAnalyzeRequest))]
[JsonSerializable(typeof(CyberbroAnalyzeResponse))]
[JsonSerializable(typeof(CyberbroStatusResponse))]
[JsonSerializable(typeof(AzureOAuthTokenResponse))]
[JsonSerializable(typeof(SentinelCommentRequest))]
[JsonSerializable(typeof(SentinelCommentProperties))]
[JsonSerializable(typeof(SentinelThreatIndicatorRequest))]
[JsonSerializable(typeof(SentinelThreatIndicatorProperties))]
[JsonSerializable(typeof(SentinelDcrAuditRecord))]
[JsonSerializable(typeof(SignedInSession))]
[JsonSerializable(typeof(Dictionary<string, string>))]
public partial class OrchestratorJsonContext : JsonSerializerContext;
