using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;

namespace NineLives.Api;

/// <summary>All settings at once, for the pages that describe the service as a whole.</summary>
public sealed class SettingsInForce(
    IOptions<NineLivesSecurityOptions> security,
    IOptions<Saml2Options> saml,
    IOptions<SentinelOptions> sentinel,
    IOptions<DefenderOptions> defender,
    IOptions<KasmOptions> kasm,
    IOptions<NekoOptions> neko,
    IOptions<CyberbroOptions> cyberbro,
    IOptions<NotificationOptions> notifications,
    IOptions<StorageOptions> storage)
{
    public NineLivesSecurityOptions Security => security.Value;
    public Saml2Options Saml => saml.Value;
    public SentinelOptions Sentinel => sentinel.Value;
    public DefenderOptions Defender => defender.Value;
    public KasmOptions Kasm => kasm.Value;
    public NekoOptions Neko => neko.Value;
    public CyberbroOptions Cyberbro => cyberbro.Value;
    public NotificationOptions Notifications => notifications.Value;
    public StorageOptions Storage => storage.Value;
}
