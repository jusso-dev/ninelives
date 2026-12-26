using System.Diagnostics;
using System.Net;
using System.Text.Json;

namespace NineLives.Orchestrator.Connections;

/// <summary>Watches every request of one client. What a service refuses counts, but not that something does not exist in it.</summary>
public sealed class ConnectionMonitorHandler(ConnectionMonitor monitor, string name) : DelegatingHandler
{
    /// <summary>
    /// A time limit and somebody who does not want the answer any more look the same here: both cancel the request. Few
    /// people wait this long and then leave, and a service that lets them wait has a problem as well.
    /// </summary>
    internal TimeSpan Slow { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>For a service that is only ever given something, so that "not found" means that its address is wrong.</summary>
    public bool IsEveryRefusalAFailure { get; init; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // The client for Sentinel also gets the tokens, for Defender as well
        var isToken = request.RequestUri?.AbsolutePath.EndsWith("/oauth2/v2.0/token", StringComparison.Ordinal) == true || request.Headers.Contains("Metadata") || request.Headers.Contains("X-IDENTITY-HEADER");
        var connection = isToken ? ConnectionMonitor.Entra : name;
        var host = request.RequestUri?.Host ?? string.Empty;
        var started = Stopwatch.GetTimestamp();
        HttpResponseMessage response;
        try
        {
            response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            monitor.Failed(connection, host, $"No connection to {host}: {ex.GetBaseException().Message}", isOutage: true);
            throw;
        }
        catch (OperationCanceledException) when (Stopwatch.GetElapsedTime(started) >= Slow)
        {
            monitor.Failed(connection, host, $"{host} did not answer within {Stopwatch.GetElapsedTime(started).TotalSeconds:F0} seconds.", isOutage: true);
            throw;
        }

        if (response.IsSuccessStatusCode)
        {
            monitor.Succeeded(connection, host);
        }
        else if (isToken)
        {
            await response.Content.LoadIntoBufferAsync(cancellationToken).ConfigureAwait(false);
            monitor.Failed(connection, host, DescribeRefusedToken(await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false), response.StatusCode), isOutage: response.StatusCode >= HttpStatusCode.InternalServerError);
        }
        else if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.ProxyAuthenticationRequired or >= HttpStatusCode.InternalServerError)
        {
            monitor.Failed(connection, host, $"{host} answered HTTP {(int)response.StatusCode}{(response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden ? ", so a permission or key is missing or wrong" : string.Empty)}.", isOutage: response.StatusCode >= HttpStatusCode.InternalServerError);
        }
        else if (IsEveryRefusalAFailure)
        {
            monitor.Failed(connection, host, $"{host} answered HTTP {(int)response.StatusCode}.", isOutage: false);
        }
        else if (response.StatusCode is not HttpStatusCode.TooManyRequests)
        {
            monitor.Succeeded(connection, host);
        }

        return response;
    }

    /// <summary>"AADSTS7000222: The provided client secret keys for app '…' are expired." says more than the number.</summary>
    private static string DescribeRefusedToken(string body, HttpStatusCode status)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            if (document.RootElement.ValueKind == JsonValueKind.Object && document.RootElement.TryGetProperty("error_description", out var description) && description.GetString() is { Length: > 0 } text)
            {
                // The rest is the number of the request
                return text.Split(["\r", "\n", " Trace ID:"], 2, StringSplitOptions.None)[0].Trim();
            }
        }
        catch (JsonException)
        {
            // Somebody else has answered, for example a proxy
        }

        return $"No token, HTTP {(int)status}.";
    }
}
