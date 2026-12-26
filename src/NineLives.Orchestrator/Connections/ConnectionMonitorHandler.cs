using System.Net;
using System.Text.Json;

namespace NineLives.Orchestrator.Connections;

/// <summary>Watches every request of one client. What a service refuses counts, but not that something does not exist in it.</summary>
public sealed class ConnectionMonitorHandler(ConnectionMonitor monitor, string name) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // The client for Sentinel also gets the tokens, for Defender as well
        var isToken = request.RequestUri?.AbsolutePath.EndsWith("/oauth2/v2.0/token", StringComparison.Ordinal) == true || request.Headers.Contains("Metadata") || request.Headers.Contains("X-IDENTITY-HEADER");
        var connection = isToken ? ConnectionMonitor.Entra : name;
        HttpResponseMessage response;
        try
        {
            response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            monitor.Failed(connection, ex is HttpRequestException ? $"No connection to {request.RequestUri?.Host}: {ex.GetBaseException().Message}" : $"{request.RequestUri?.Host} did not answer in time.");
            throw;
        }

        if (response.IsSuccessStatusCode)
        {
            monitor.Succeeded(connection);
        }
        else if (isToken)
        {
            await response.Content.LoadIntoBufferAsync(cancellationToken).ConfigureAwait(false);
            monitor.Failed(connection, DescribeRefusedToken(await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false), response.StatusCode));
        }
        else if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.ProxyAuthenticationRequired or >= HttpStatusCode.InternalServerError)
        {
            monitor.Failed(connection, $"{request.RequestUri?.Host} answered HTTP {(int)response.StatusCode}{(response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden ? ", so a permission or key is missing or wrong" : string.Empty)}.");
        }
        else if (response.StatusCode is not HttpStatusCode.TooManyRequests)
        {
            monitor.Succeeded(connection);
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
