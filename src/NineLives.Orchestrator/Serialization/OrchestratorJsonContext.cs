using System.Text.Json;
using System.Text.Json.Serialization;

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
    public string PatternType { get; set; } = "stix";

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

    [JsonPropertyName("validFrom")]
    public string ValidFrom { get; set; } = string.Empty;

    [JsonPropertyName("validUntil")]
    public string ValidUntil { get; set; } = string.Empty;

    [JsonPropertyName("revoked")]
    public bool Revoked { get; set; }
}

// ============================================================================
// Azure Monitor Logs Ingestion API (DCR) Audit Record Wire DTO
// ============================================================================

public sealed class SentinelDcrAuditRecord
{
    [JsonPropertyName("TimeGenerated")]
    public DateTimeOffset TimeGenerated { get; set; }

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
[JsonSerializable(typeof(DockerEmptyObject))]
[JsonSerializable(typeof(DockerPortBinding))]
[JsonSerializable(typeof(DockerHostConfig))]
[JsonSerializable(typeof(DockerCreateContainerRequest))]
[JsonSerializable(typeof(DockerCreateContainerResponse))]
[JsonSerializable(typeof(DockerInspectContainerResponse))]
[JsonSerializable(typeof(DockerContainerState))]
[JsonSerializable(typeof(DockerNetworkSettings))]
[JsonSerializable(typeof(DockerEndpointSettings))]
[JsonSerializable(typeof(CyberbroAnalyzeRequest))]
[JsonSerializable(typeof(CyberbroAnalyzeResponse))]
[JsonSerializable(typeof(CyberbroStatusResponse))]
[JsonSerializable(typeof(AzureOAuthTokenResponse))]
[JsonSerializable(typeof(SentinelCommentRequest))]
[JsonSerializable(typeof(SentinelCommentProperties))]
[JsonSerializable(typeof(SentinelThreatIndicatorRequest))]
[JsonSerializable(typeof(SentinelThreatIndicatorProperties))]
[JsonSerializable(typeof(SentinelDcrAuditRecord))]
[JsonSerializable(typeof(List<SentinelDcrAuditRecord>))]
[JsonSerializable(typeof(Dictionary<string, string>))]
public partial class OrchestratorJsonContext : JsonSerializerContext;
