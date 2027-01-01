using System.Buffers.Text;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;
using NineLives.Orchestrator.Azure;
using NineLives.Orchestrator.Kasm;

namespace NineLives.Orchestrator.Connections;

/// <summary>
/// Tries each connection that is switched on, for an administrator who has just set it up. Everything here only reads:
/// nothing is searched, blocked, launched or looked up.
/// </summary>
public sealed class ConnectionChecker(
    IHttpClientFactory clients,
    AzureTokenProvider tokens,
    KasmChamberOrchestrator kasm,
    IOptions<SentinelOptions> sentinelOptions,
    IOptions<DefenderOptions> defenderOptions,
    IOptions<KasmOptions> kasmOptions,
    IOptions<CyberbroOptions> cyberbroOptions,
    ConnectionMonitor? monitor = null)
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    /// <param name="only">The connections to try, or null for all that are switched on.</param>
    public async Task<IReadOnlyList<ConnectionCheck>> CheckAsync(CancellationToken ct, IReadOnlyCollection<string>? only = null)
    {
        // The token of Entra ID is only good for something when a service takes it
        bool IsWanted(string name) => only is null || only.Contains(name) || (name is ConnectionMonitor.Sentinel or ConnectionMonitor.Defender && only.Contains(ConnectionMonitor.Entra));
        var checks = new List<Task<ConnectionCheck>>();
        if (sentinelOptions.Value.Enabled && IsWanted(ConnectionMonitor.Sentinel))
        {
            checks.Add(RunAsync(ConnectionMonitor.Sentinel, CheckSentinelAsync, ct));
        }

        if (defenderOptions.Value.Enabled && IsWanted(ConnectionMonitor.Defender))
        {
            checks.Add(RunAsync(ConnectionMonitor.Defender, CheckDefenderAsync, ct));
        }

        if (kasmOptions.Value is { Enabled: true, DryRunMode: false } && IsWanted(ConnectionMonitor.Kasm))
        {
            checks.Add(RunAsync(ConnectionMonitor.Kasm, kasm.FindProblemAsync, ct));
        }

        if (cyberbroOptions.Value.Enabled && IsWanted(ConnectionMonitor.Cyberbro))
        {
            checks.Add(RunAsync(ConnectionMonitor.Cyberbro, CheckCyberbroAsync, ct));
        }

        var (proxyUri, proxyAuth, proxyWarning) = OutboundProxy.InspectEnvironmentForCheck();
        if ((proxyUri is not null || proxyWarning is not null) && IsWanted(ConnectionMonitor.OutboundProxy))
        {
            checks.Add(RunAsync(ConnectionMonitor.OutboundProxy, token => CheckOutboundProxyAsync(proxyUri, proxyAuth, proxyWarning, monitor, token), ct));
        }

        return await Task.WhenAll(checks).ConfigureAwait(false);
    }

    private async Task<ConnectionCheck> RunAsync(string name, Func<CancellationToken, Task<string?>> check, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(Patience);
        ConnectionCheck result;
        try
        {
            result = new ConnectionCheck(name, await check(limit.Token).ConfigureAwait(false));
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or UpstreamServiceException or JsonException || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            result = new ConnectionCheck(name, ex switch
            {
                OperationCanceledException => "No answer in time.",
                HttpRequestException => $"No connection: {ex.GetBaseException().Message}",
                _ => ex.Message
            });
        }

        monitor?.RecordCheck(result);
        return result;
    }

    private async Task<string?> CheckSentinelAsync(CancellationToken ct)
    {
        const string resource = "https://management.azure.com/";
        var options = sentinelOptions.Value;
        string[] missing = [.. new[] { ("SubscriptionId", options.SubscriptionId), ("ResourceGroupName", options.ResourceGroupName), ("WorkspaceName", options.WorkspaceName) }.Where(s => string.IsNullOrWhiteSpace(s.Item2)).Select(s => $"Sentinel:{s.Item1}")];
        var token = await tokens.GetTokenAsync(resource, ct).ConfigureAwait(false);
        if (missing.Length > 0)
        {
            return $"{string.Join(", ", missing)} {(missing.Length == 1 ? "is" : "are")} not set. Only incidents that name their workspace get an answer.";
        }

        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"{resource}subscriptions/{Uri.EscapeDataString(options.SubscriptionId)}/resourceGroups/{Uri.EscapeDataString(options.ResourceGroupName)}/providers/Microsoft.OperationalInsights/workspaces/{Uri.EscapeDataString(options.WorkspaceName)}/providers/Microsoft.SecurityInsights/incidents?api-version=2024-03-01&$top=1");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await clients.CreateClient("sentinel").SendAsync(request, ct).ConfigureAwait(false);
        return (int)response.StatusCode switch
        {
            < 300 => null,
            401 or 403 => $"Azure does not let NineLives into the workspace {options.WorkspaceName}. Assign the role Microsoft Sentinel Contributor.",
            404 => $"Azure knows no workspace {options.WorkspaceName} with Sentinel in the resource group {options.ResourceGroupName}.",
            var status => $"Azure answered HTTP {status}."
        };
    }

    /// <summary>The token itself lists what an administrator has consented to, so nothing has to be searched.</summary>
    private async Task<string?> CheckDefenderAsync(CancellationToken ct)
    {
        var missing = new List<string>();
        if (RolesOf(await tokens.GetTokenAsync("https://graph.microsoft.com/", ct).ConfigureAwait(false)) is { } graph)
        {
            missing.AddRange(graph.Contains("ThreatHunting.Read.All") ? [] : ["ThreatHunting.Read.All (Microsoft Graph) for searching"]);
            missing.AddRange(!defenderOptions.Value.AllowEmailRemoval || graph.Contains("SecurityAnalyzedMessage.ReadWrite.All") ? [] : ["SecurityAnalyzedMessage.ReadWrite.All (Microsoft Graph) for removing emails"]);
        }

        if (RolesOf(await tokens.GetTokenAsync("https://api.securitycenter.microsoft.com/", ct).ConfigureAwait(false)) is { } defender)
        {
            missing.AddRange(defender.Contains("Ti.ReadWrite.All") || defender.Contains("Ti.ReadWrite") ? [] : ["Ti.ReadWrite.All (WindowsDefenderATP) for blocking"]);
        }

        return missing.Count == 0 ? null : $"Not granted: {string.Join(", ", missing)}. After an administrator has granted it, a new token can take an hour.";
    }

    private async Task<string?> CheckCyberbroAsync(CancellationToken ct)
    {
        using var response = await clients.CreateClient("cyberbro").GetAsync("/", ct).ConfigureAwait(false);
        return response.IsSuccessStatusCode ? null : $"Cyberbro answered HTTP {(int)response.StatusCode}.";
    }

    internal static async Task<string?> CheckOutboundProxyAsync(Uri? proxyUri, string? basicAuthHeader, string? warning, ConnectionMonitor? monitor, CancellationToken ct)
    {
        var proxyHost = proxyUri is not null ? OutboundProxy.DisplayUrl(proxyUri) : "env";
        if (proxyUri is null)
        {
            if (warning is not null)
            {
                monitor?.Failed(ConnectionMonitor.OutboundProxy, proxyHost, warning, isOutage: false);
            }

            return warning;
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        using var tcp = new TcpClient();
        try
        {
            await tcp.ConnectAsync(proxyUri.IdnHost, proxyUri.Port, timeout.Token).ConfigureAwait(false);

            // Send a minimal proxy request to the RFC 2606 .invalid host over HTTP (or TLS for https:// proxies) so we
            // detect proxies that close immediately without an HTTP answer or refuse requests with HTTP 407 sign-in required.
            Stream transport = tcp.GetStream();
            System.Net.Security.SslStream? tls = null;
            try
            {
                if (proxyUri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                {
                    tls = new System.Net.Security.SslStream(transport, leaveInnerStreamOpen: false);
                    await tls.AuthenticateAsClientAsync(new System.Net.Security.SslClientAuthenticationOptions { TargetHost = proxyUri.IdnHost }, timeout.Token).ConfigureAwait(false);
                    transport = tls;
                }

                var authLine = basicAuthHeader is not null ? $"Proxy-Authorization: {basicAuthHeader}\r\n" : string.Empty;
                var probe = System.Text.Encoding.ASCII.GetBytes($"HEAD http://invalid.invalid/ HTTP/1.1\r\nHost: invalid.invalid\r\n{authLine}Connection: close\r\n\r\n");
                await transport.WriteAsync(probe, timeout.Token).ConfigureAwait(false);
                await transport.FlushAsync(timeout.Token).ConfigureAwait(false);

                var statusLine = await ReadStatusLineAsync(transport, timeout.Token).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(statusLine))
                {
                    var eofProblem = $"Outbound proxy {proxyHost} closed the connection without an HTTP response.";
                    monitor?.Failed(ConnectionMonitor.OutboundProxy, proxyHost, eofProblem, isOutage: true);
                    return eofProblem;
                }

                var parts = statusLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                var isValidHttpStatus = parts.Length >= 2
                    && parts[0].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase)
                    && parts[1].Length == 3
                    && parts[1].All(char.IsAsciiDigit);
                if (!isValidHttpStatus)
                {
                    var invalidProblem = $"Outbound proxy {proxyHost} did not return a valid HTTP response.";
                    monitor?.Failed(ConnectionMonitor.OutboundProxy, proxyHost, invalidProblem, isOutage: true);
                    return invalidProblem;
                }

                if (parts[1] == "407")
                {
                    var authProblem = $"Outbound proxy {proxyHost} requires sign-in (HTTP 407). Add credentials to OUTBOUND_PROXY_URL or allow NineLives without proxy authentication.";
                    monitor?.Failed(ConnectionMonitor.OutboundProxy, proxyHost, authProblem, isOutage: false);
                    return authProblem;
                }
            }
            finally
            {
                if (tls is not null)
                {
                    await tls.DisposeAsync().ConfigureAwait(false);
                }
                else
                {
                    await transport.DisposeAsync().ConfigureAwait(false);
                }
            }

            if (warning is not null)
            {
                monitor?.Failed(ConnectionMonitor.OutboundProxy, proxyHost, warning, isOutage: false);
                return warning;
            }

            monitor?.Succeeded(ConnectionMonitor.OutboundProxy, proxyHost);
            return null;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            var problem = $"Outbound proxy {proxyHost} did not answer within 5 seconds.";
            monitor?.Failed(ConnectionMonitor.OutboundProxy, proxyHost, problem, isOutage: true);
            return problem;
        }
        catch (Exception ex) when (ex is SocketException or IOException or System.Security.Authentication.AuthenticationException)
        {
            var problem = $"No connection to outbound proxy {proxyHost}: {ex.Message}";
            monitor?.Failed(ConnectionMonitor.OutboundProxy, proxyHost, problem, isOutage: true);
            return problem;
        }
    }

    private static async Task<string?> ReadStatusLineAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new byte[512];
        var total = 0;
        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
            var lf = Array.IndexOf(buffer, (byte)'\n', 0, total);
            if (lf >= 0)
            {
                return System.Text.Encoding.ASCII.GetString(buffer, 0, lf).TrimEnd('\r');
            }
        }

        // Only a newline-terminated HTTP status line proves a complete response; an early EOF after partial bytes is invalid.
        return total == 0 ? string.Empty : null;
    }

    /// <summary>Null when the token is not one that can be read, because then it says nothing.</summary>
    private static HashSet<string>? RolesOf(string token)
    {
        var parts = token.Split('.');
        if (parts.Length != 3)
        {
            return null;
        }

        try
        {
            using var claims = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]));
            return claims.RootElement.TryGetProperty("roles", out var roles) && roles.ValueKind == JsonValueKind.Array ? [.. roles.EnumerateArray().Select(r => r.GetString() ?? string.Empty)] : [];
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return null;
        }
    }
}
