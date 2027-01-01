using System.Runtime.CompilerServices;
using System.Text.Json;
using Microsoft.Extensions.Options;
using NineLives.Api;
using NineLives.Api.Endpoints;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator;
using NineLives.Orchestrator.Azure;
using NineLives.Orchestrator.Connections;
using NineLives.Orchestrator.Cyberbro;
using NineLives.Orchestrator.Defender;
using NineLives.Orchestrator.Kasm;
using NineLives.Orchestrator.Neko;
using NineLives.Orchestrator.Notifications;
using NineLives.Orchestrator.Persistence;
using NineLives.Orchestrator.Sentinel;
using NineLives.Orchestrator.Workflow;
using NineLives.Security.Auth;
using NineLives.Security.Configuration;
using NineLives.Security.Logging;
using NineLives.Security.Middleware;
using NineLives.Security.Saml;

// All expressions are meant to be fast on any input. Should one not be, it must not hold a processor for good.
AppContext.SetData("REGEX_DEFAULT_MATCH_TIMEOUT", TimeSpan.FromSeconds(10));

HttpClient.DefaultProxy = new OutboundProxy(HttpClient.DefaultProxy);

// Container health probe: the chiseled image has no shell or curl, so the binary checks itself.
if (args is ["--healthcheck"])
{
    return await ContainerHealthProbe.RunAsync();
}

if (args is ["--backup" or "--restore", var databaseFile])
{
    return args[0] == "--backup"
        ? await DatabaseMaintenance.BackupAsync(databaseFile)
        : await DatabaseMaintenance.RestoreAsync(databaseFile);
}

var builder = WebApplication.CreateSlimBuilder(args);

// Configure Kestrel security hardening
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.AddServerHeader = false;
    kestrel.Limits.MaxRequestBodySize = RequestBodyLimitMiddleware.AnonymousLimit; // Raised for each kind of caller
    kestrel.Limits.MaxRequestHeadersTotalSize = 32 * 1024;
    kestrel.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(60);
});

// Structured JSON logging (AOT-friendly)
builder.Logging.ClearProviders();
builder.Logging.AddJsonConsole(options =>
{
    options.IncludeScopes = true;
    options.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ";
    options.UseUtcTimestamp = true;
    options.JsonWriterOptions = new JsonWriterOptions { Indented = false };
});

// Source-generated JSON serialization for Minimal APIs (zero reflection)
builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.TypeInfoResolverChain.Insert(0, NineLivesJsonContext.Default);
});

// Surface malformed requests to ExceptionHandlingMiddleware so callers get an ErrorResponse instead of an empty 400
builder.Services.Configure<RouteHandlerOptions>(options => options.ThrowOnBadRequest = true);

// Strongly-typed configuration options (source-generated configuration binding)
builder.Services.Configure<NineLivesSecurityOptions>(
    builder.Configuration.GetSection(NineLivesSecurityOptions.SectionName));
builder.Services.Configure<Saml2Options>(
    builder.Configuration.GetSection(Saml2Options.SectionName));
builder.Services.Configure<NekoOptions>(
    builder.Configuration.GetSection(NekoOptions.SectionName));
builder.Services.Configure<KasmOptions>(
    builder.Configuration.GetSection(KasmOptions.SectionName));
builder.Services.Configure<CyberbroOptions>(
    builder.Configuration.GetSection(CyberbroOptions.SectionName));
builder.Services.Configure<SentinelOptions>(
    builder.Configuration.GetSection(SentinelOptions.SectionName));
builder.Services.Configure<DefenderOptions>(
    builder.Configuration.GetSection(DefenderOptions.SectionName));
builder.Services.Configure<NotificationOptions>(
    builder.Configuration.GetSection(NotificationOptions.SectionName));
builder.Services.Configure<StorageOptions>(
    builder.Configuration.GetSection(StorageOptions.SectionName));

// Entries for a list are added to its defaults, so these could be extended but not narrowed. An operator who names the
// services that may see an indicator, or the proxies to believe, means exactly these.
builder.Services.PostConfigure<CyberbroOptions>(options =>
    options.DefaultEngines = ConfiguredList($"{CyberbroOptions.SectionName}:{nameof(options.DefaultEngines)}") ?? options.DefaultEngines);
builder.Services.PostConfigure<NineLivesSecurityOptions>(options =>
    options.TrustedProxyCidrs = ConfiguredList($"{NineLivesSecurityOptions.SectionName}:{nameof(options.TrustedProxyCidrs)}") ?? options.TrustedProxyCidrs);

// Null when the list is not in the configuration. One that is there without entries means none.
List<string>? ConfiguredList(string key)
{
    var section = builder.Configuration.GetSection(key);
    var entries = section.GetChildren().Select(entry => entry.Value).OfType<string>().Where(value => value.Length > 0).ToList();
    return entries.Count > 0 || section.Value is { Length: 0 } ? entries : null;
}

// Named HTTP clients for external/internal integrations
builder.Services.AddHttpClient("kasm", (sp, client) =>
{
    var opts = sp.GetRequiredService<IOptions<KasmOptions>>().Value;
    if (Uri.TryCreate(opts.BaseUrl, UriKind.Absolute, out var baseUri))
    {
        client.BaseAddress = new Uri(baseUri.AbsoluteUri.TrimEnd('/') + "/");
    }

    client.Timeout = TimeSpan.FromSeconds(45);
    client.DefaultRequestHeaders.UserAgent.ParseAdd("NineLives-SOAR/1.0");
}).AddHttpMessageHandler(sp => new ConnectionMonitorHandler(sp.GetRequiredService<ConnectionMonitor>(), ConnectionMonitor.Kasm));

builder.Services.AddHttpClient("docker", (sp, client) =>
{
    var opts = sp.GetRequiredService<IOptions<NekoOptions>>().Value;
    if (Uri.TryCreate(opts.DockerApiBaseUrl, UriKind.Absolute, out var baseUri))
    {
        client.BaseAddress = baseUri;
    }

    client.Timeout = TimeSpan.FromSeconds(30);
    client.DefaultRequestHeaders.UserAgent.ParseAdd("NineLives-SOAR/1.0");
}).AddHttpMessageHandler(sp => new ConnectionMonitorHandler(sp.GetRequiredService<ConnectionMonitor>(), ConnectionMonitor.Docker));

builder.Services.AddHttpClient("cyberbro", (sp, client) =>
{
    var opts = sp.GetRequiredService<IOptions<CyberbroOptions>>().Value;
    if (Uri.TryCreate(opts.BaseUrl, UriKind.Absolute, out var baseUri))
    {
        client.BaseAddress = baseUri;
    }

    client.Timeout = TimeSpan.FromSeconds(Math.Clamp(opts.TimeoutSeconds + 10, 15, 180));
    client.DefaultRequestHeaders.UserAgent.ParseAdd("NineLives-SOAR/1.0");
}).AddHttpMessageHandler(sp => new ConnectionMonitorHandler(sp.GetRequiredService<ConnectionMonitor>(), ConnectionMonitor.Cyberbro));

builder.Services.AddHttpClient("cyberbro-proxy", (sp, client) =>
{
    var opts = sp.GetRequiredService<IOptions<CyberbroOptions>>().Value;
    if (Uri.TryCreate(opts.BaseUrl, UriKind.Absolute, out var baseUri))
    {
        client.BaseAddress = baseUri;
    }

    client.Timeout = TimeSpan.FromSeconds(45);
    client.DefaultRequestHeaders.UserAgent.ParseAdd("NineLives-SOAR/1.0");
}).AddHttpMessageHandler(sp => new ConnectionMonitorHandler(sp.GetRequiredService<ConnectionMonitor>(), ConnectionMonitor.Cyberbro)).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    AutomaticDecompression = System.Net.DecompressionMethods.None
});

builder.Services.AddHttpClient("sentinel", client =>
{
    client.Timeout = TimeSpan.FromSeconds(30);
    client.DefaultRequestHeaders.UserAgent.ParseAdd("NineLives-SOAR/1.0");
}).AddHttpMessageHandler(sp => new ConnectionMonitorHandler(sp.GetRequiredService<ConnectionMonitor>(), ConnectionMonitor.Sentinel));

builder.Services.AddHttpClient("defender", client =>
{
    client.Timeout = TimeSpan.FromSeconds(30);
    client.DefaultRequestHeaders.UserAgent.ParseAdd("NineLives-SOAR/1.0");
}).AddHttpMessageHandler(sp => new ConnectionMonitorHandler(sp.GetRequiredService<ConnectionMonitor>(), ConnectionMonitor.Defender)).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    // Graph can answer the removal of an email with the address of a page for people, which says nothing about success
    AllowAutoRedirect = false
});

builder.Services.AddHttpClient(CaseNotificationService.ClientName, client =>
{
    client.Timeout = TimeSpan.FromSeconds(30);
    client.DefaultRequestHeaders.UserAgent.ParseAdd("NineLives-SOAR/1.0");
}).AddHttpMessageHandler(sp => new ConnectionMonitorHandler(sp.GetRequiredService<ConnectionMonitor>(), ConnectionMonitor.Teams) { IsEveryRefusalAFailure = true })
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false })
    .RemoveAllLoggers(); // The address is a secret

// Core analysis & cryptography services
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<IIocExtractor, IocExtractor>();
builder.Services.AddSingleton<ISsrfGuard>(services => new SsrfGuard(services.GetRequiredService<IOptions<NineLivesSecurityOptions>>().Value.AllowedOutboundWebPorts));
builder.Services.AddSingleton<IIndicatorPolicy, IndicatorPolicy>();
builder.Services.AddSingleton<IPhishingInspector>(services => new PhishingInspector(
    services.GetRequiredService<ISsrfGuard>(), services.GetRequiredService<IStaticArtifactAnalyzer>(), services.GetRequiredService<IOptions<DefenderOptions>>().Value.ProtectedDomains));
builder.Services.AddSingleton<IStaticArtifactAnalyzer>(services =>
{
    var logger = services.GetRequiredService<ILogger<StaticArtifactAnalyzer>>();
    return new StaticArtifactAnalyzer(services.GetRequiredService<IIocExtractor>(), ex => SecurityLogMessages.FileAnalysisFailed(logger, ex), services.GetRequiredService<IOptions<DefenderOptions>>().Value.ProtectedDomains);
});
builder.Services.AddSingleton<IAuditHashChain, AuditHashChain>();

// Enterprise security & Native AOT SAML 2.0 services
builder.Services.AddSingleton<ISaml2ServiceProvider, Saml2ServiceProvider>();
builder.Services.AddSingleton<ISessionTokenService, SessionTokenService>();
builder.Services.AddSingleton(_ => new AuditFloodGuard());
builder.Services.AddSingleton(services => new KeyUse(services.GetRequiredService<TimeProvider>()));
builder.Services.AddSingleton<ISentinelHmacValidator, SentinelHmacValidator>();

// Orchestrator, persistence & SOAR services (Kasm Workspaces CE primary backend; legacy Docker/Neko optional)
builder.Services.AddSingleton<SqliteAuditAndCaseStore>();
builder.Services.AddSingleton<IAuditAndCaseStore>(sp => sp.GetRequiredService<SqliteAuditAndCaseStore>());
builder.Services.AddSingleton<ISessionRevocationStore>(sp => sp.GetRequiredService<SqliteAuditAndCaseStore>());
builder.Services.AddSingleton<KasmChamberOrchestrator>();
builder.Services.AddSingleton<NekoChamberOrchestrator>();
builder.Services.AddSingleton<NekoFirewallChecker>();
builder.Services.AddSingleton<INekoChamberOrchestrator>(sp =>
{
    ChamberOrchestrator kasm = sp.GetRequiredService<KasmChamberOrchestrator>();
    ChamberOrchestrator neko = sp.GetRequiredService<NekoChamberOrchestrator>();
    var store = sp.GetRequiredService<IAuditAndCaseStore>();
    return sp.GetRequiredService<IOptions<KasmOptions>>().Value.Enabled ? new ChamberOrchestrators(kasm, neko, store) : new ChamberOrchestrators(neko, kasm, store);
});
builder.Services.AddSingleton<ICyberbroClient, CyberbroClient>();
builder.Services.AddSingleton<AzureTokenProvider>();
builder.Services.AddSingleton<ConnectionMonitor>();
builder.Services.AddSingleton<ConnectionChecker>();
builder.Services.AddHostedService<ConnectionWatchService>();
builder.Services.AddSingleton<CaseNotificationService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<CaseNotificationService>());
builder.Services.AddSingleton<StartupWarnings>();
builder.Services.AddSingleton<SettingsInForce>();
builder.Services.AddSingleton<ISentinelSoarClient, SentinelSoarClient>();
builder.Services.AddSingleton<IDefenderClient, DefenderClient>();
builder.Services.AddSingleton<IDetonationWorkflowService, DetonationWorkflowService>();
builder.Services.AddHostedService<ChamberReaperService>();
builder.Services.AddHostedService<CaseRetentionService>();
builder.Services.AddHostedService<LedgerWatchService>();
builder.Services.AddSingleton<AuditShippingService>();
builder.Services.AddSingleton<IAuditShipper>(sp => sp.GetRequiredService<AuditShippingService>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<AuditShippingService>());

var app = builder.Build();

if (!ConfigurationIsSafe(app))
{
    // Disposing flushes the console logger; without it the process exits before the reason is written.
    await app.DisposeAsync();
    return 1;
}

// Initialize tamper-evident SQLite WAL store before serving requests
var store = app.Services.GetRequiredService<IAuditAndCaseStore>();
try
{
    await store.InitializeAsync();
    if (store is SqliteAuditAndCaseStore { LastEmergencySignInAtStart: { } lastUse })
    {
        app.Services.GetRequiredService<StartupWarnings>().SetCheckWarning("emergency",
            $"Emergency sign-in by {lastUse}. Check the ledger, end access and rotate credentials.");
    }
    var security = app.Services.GetRequiredService<IOptions<NineLivesSecurityOptions>>().Value;
    if (!security.EmergencyAccessEnabled && !string.IsNullOrWhiteSpace(security.EmergencyAccount))
    {
        // A later activation must never bring an earlier emergency session back to life.
        await app.Services.GetRequiredService<ISessionRevocationStore>()
            .RecordSessionsEndedAsync(security.EmergencyAccount, DateTimeOffset.UtcNow);
    }
    await store.AppendAuditAsync(new LedgerEntry(new AuditActor("system", "System", "Startup", "127.0.0.1"), "platform.startup", "Service", "ninelives-api", "Success", app.Services.GetRequiredService<SettingsInForce>().DescribeForLedger()));
}
catch (Microsoft.Data.Sqlite.SqliteException ex) when (StorageHealth.Describe(ex.SqliteErrorCode) is { } problem)
{
    StorageProblems.LogUnusableDatabase(app.Services.GetRequiredService<ILoggerFactory>(), app.Services.GetRequiredService<IOptions<StorageOptions>>().Value, problem, isPermission: ex.SqliteErrorCode is 8 or 14);
    await app.DisposeAsync();
    return 1;
}

// Security-first middleware pipeline
app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseMiddleware<ExceptionHandlingMiddleware>();
app.Use(StorageProblems.TranslateAsync);
app.UseMiddleware<NineLivesAuthMiddleware>();
app.UseMiddleware<CsrfOriginValidationMiddleware>();
app.UseMiddleware<SlidingWindowRateLimiterMiddleware>();
app.UseMiddleware<RequestBodyLimitMiddleware>();
app.Use(NineLivesEndpoints.EnforcePermissionsAsync);
app.Use(KnownParameters.CheckAsync);

// Serve embedded SOC Analyst Command Console static files
app.UseDefaultFiles();
// Console URLs have no version in their name. Revalidate them after upgrades and rollbacks.
app.UseStaticFiles(new StaticFileOptions
{
    OnPrepareResponse = file => file.Context.Response.Headers.CacheControl = "no-cache"
});

// Map all NineLives API, SAML 2.0, Sentinel SOAR, Detonation, and Audit endpoints
app.MapNineLivesEndpoints();

await CheckNekoFirewallAtStartupAsync(app);

await app.RunAsync();
return 0;

static async Task CheckNekoFirewallAtStartupAsync(WebApplication app)
{
    var checker = app.Services.GetRequiredService<NekoFirewallChecker>();
    var warnings = app.Services.GetRequiredService<StartupWarnings>();
    // Publish every completed probe directly so client disconnects or out-of-order HTTP responses cannot lose or overwrite newer results.
    checker.ProbeCompleted += (sequence, warning) => warnings.SetCheckWarning(StartupWarnings.NekoFirewallKey, warning, sequence);
    if (!checker.IsApplicable)
    {
        return;
    }

    string? warning;
    using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(12));
    try
    {
        warning = await checker.CheckAsync(limit.Token);
    }
    catch (OperationCanceledException)
    {
        warning = $"NineLives could not check the host firewall rules for Neko chambers before start-up finished. Confirm the INPUT and DOCKER-USER iptables rules in {NekoFirewallChecker.DocsAnchor}, then run Check Connections.";
        warnings.SetCheckWarning(StartupWarnings.NekoFirewallKey, warning);
    }

    if (warning is not null)
    {
        SecurityLogMessages.ConfigurationWarning(app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("NineLives.Startup"), warning);
    }
}

static bool ConfigurationIsSafe(WebApplication app)
{
    var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("NineLives.Startup");
    var findings = StartupConfigurationValidator.Validate(
        app.Services.GetRequiredService<IOptions<NineLivesSecurityOptions>>().Value,
        app.Services.GetRequiredService<IOptions<Saml2Options>>().Value,
        app.Services.GetRequiredService<IOptions<KasmOptions>>().Value,
        app.Services.GetRequiredService<IOptions<SentinelOptions>>().Value,
        app.Services.GetRequiredService<IOptions<DefenderOptions>>().Value,
        app.Services.GetRequiredService<IOptions<NotificationOptions>>().Value,
        app.Services.GetRequiredService<IOptions<NekoOptions>>().Value);

    var (_, outboundProxyWarning) = OutboundProxy.InspectEnvironment();
    string[] warnings = [.. findings.Warnings, .. UnknownSettings.Find(app.Configuration), .. outboundProxyWarning is null ? [] : new[] { outboundProxyWarning }];
    app.Services.GetRequiredService<StartupWarnings>().All = [.. warnings, .. app.Environment.IsProduction() ? [] : findings.Errors];
    foreach (var warning in warnings)
    {
        SecurityLogMessages.ConfigurationWarning(logger, warning);
    }

    foreach (var error in findings.Errors)
    {
        if (app.Environment.IsProduction())
        {
            SecurityLogMessages.UnsafeConfiguration(logger, error);
        }
        else
        {
            SecurityLogMessages.ConfigurationWarning(logger, error);
        }
    }

    return findings.Errors.Count == 0 || !app.Environment.IsProduction();
}

public partial class Program;
