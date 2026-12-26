using System.Collections.Concurrent;
using System.Globalization;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Azure;

/// <summary>
/// Acquires and caches Entra ID access tokens for Azure Resource Manager, Azure Monitor, Microsoft Graph and
/// Defender for Endpoint, using the managed identity or app registration configured in <see cref="SentinelOptions"/>.
/// </summary>
public sealed class AzureTokenProvider : IDisposable
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly SentinelOptions _options;
    private readonly Func<string, string?> _environment;
    private readonly SemaphoreSlim _tokenLock = new(1, 1);
    private readonly ConcurrentDictionary<string, CachedAccessToken> _tokenCache = new(StringComparer.Ordinal);

    public AzureTokenProvider(IHttpClientFactory httpClientFactory, IOptions<SentinelOptions> options, Func<string, string?>? environment = null)
    {
        _environment = environment ?? Environment.GetEnvironmentVariable;
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
    }

    /// <param name="resource">Resource URI with a trailing slash, for example <c>https://graph.microsoft.com/</c>.</param>
    public async Task<string> GetTokenAsync(string resource, CancellationToken ct)
    {
        var scope = resource.TrimEnd('/') + "/.default";

        if (_tokenCache.TryGetValue(scope, out var existing) &&
            DateTimeOffset.UtcNow < existing.ExpiresAtUtc.AddMinutes(-5))
        {
            return existing.AccessToken;
        }

        await _tokenLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_tokenCache.TryGetValue(scope, out existing) &&
                DateTimeOffset.UtcNow < existing.ExpiresAtUtc.AddMinutes(-5))
            {
                return existing.AccessToken;
            }

            var client = _httpClientFactory.CreateClient("sentinel");
            AzureOAuthTokenResponse? tokenResponse;

            if (_options.UseManagedIdentity)
            {
                using var imdsRequest = BuildManagedIdentityRequest(resource);

                using var imdsResponse = await client.SendAsync(imdsRequest, ct).ConfigureAwait(false);
                if (!imdsResponse.IsSuccessStatusCode)
                {
                    var errBody = await imdsResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    throw new InvalidOperationException(
                        $"The managed identity got no token (HTTP {(int)imdsResponse.StatusCode}): {errBody}");
                }

                tokenResponse = await imdsResponse.Content.ReadFromJsonAsync(
                    OrchestratorJsonContext.Default.AzureOAuthTokenResponse,
                    ct).ConfigureAwait(false);
            }
            else
            {
                if (string.IsNullOrWhiteSpace(_options.TenantId) ||
                    string.IsNullOrWhiteSpace(_options.ClientId) ||
                    string.IsNullOrWhiteSpace(_options.ClientSecret))
                {
                    throw new InvalidOperationException(
                        "Sentinel Entra ID credentials (TenantId, ClientId, ClientSecret) are not configured.");
                }

                var tokenEndpoint =
                    $"https://login.microsoftonline.com/{Uri.EscapeDataString(_options.TenantId)}/oauth2/v2.0/token";

                using var formContent = new FormUrlEncodedContent(
                [
                    new KeyValuePair<string, string>("grant_type", "client_credentials"),
                    new KeyValuePair<string, string>("client_id", _options.ClientId),
                    new KeyValuePair<string, string>("client_secret", _options.ClientSecret),
                    new KeyValuePair<string, string>("scope", scope)
                ]);

                using var entraResponse = await client.PostAsync(tokenEndpoint, formContent, ct).ConfigureAwait(false);
                if (!entraResponse.IsSuccessStatusCode)
                {
                    var errBody = await entraResponse.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    throw new InvalidOperationException(
                        $"Entra ID OAuth2 token acquisition failed (HTTP {(int)entraResponse.StatusCode}): {errBody}");
                }

                tokenResponse = await entraResponse.Content.ReadFromJsonAsync(
                    OrchestratorJsonContext.Default.AzureOAuthTokenResponse,
                    ct).ConfigureAwait(false);
            }

            if (tokenResponse is null || string.IsNullOrWhiteSpace(tokenResponse.AccessToken))
            {
                throw new InvalidOperationException("Azure OAuth2 endpoint returned an empty access_token.");
            }

            var expiresAtUtc = ResolveTokenExpiry(tokenResponse);
            _tokenCache[scope] = new CachedAccessToken(tokenResponse.AccessToken, expiresAtUtc);
            return tokenResponse.AccessToken;
        }
        finally
        {
            _tokenLock.Release();
        }
    }

    /// <summary>A virtual machine asks an address of the network. Container Apps and App Service say where to ask, and expect a secret of their own.</summary>
    private HttpRequestMessage BuildManagedIdentityRequest(string resource)
    {
        // Empty stands for the identity of the machine itself. A template can have zeros there.
        var client = Guid.TryParse(_options.ClientId, out var id) && id == Guid.Empty || string.IsNullOrWhiteSpace(_options.ClientId) ? string.Empty : $"&client_id={Uri.EscapeDataString(_options.ClientId)}";
        var query = $"resource={Uri.EscapeDataString(resource)}{client}";
        if (_environment("IDENTITY_ENDPOINT") is { Length: > 0 } endpoint && _environment("IDENTITY_HEADER") is { Length: > 0 } secret)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, $"{endpoint}?api-version=2019-08-01&{query}");
            request.Headers.TryAddWithoutValidation("X-IDENTITY-HEADER", secret);
            return request;
        }

        var imds = new HttpRequestMessage(HttpMethod.Get, $"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&{query}");
        imds.Headers.TryAddWithoutValidation("Metadata", "true");
        return imds;
    }

    private static DateTimeOffset ResolveTokenExpiry(AzureOAuthTokenResponse token)
    {
        if (token.ExpiresIn is { } expiresInEl)
        {
            if (expiresInEl.ValueKind == JsonValueKind.Number && expiresInEl.TryGetInt64(out var seconds))
            {
                return DateTimeOffset.UtcNow.AddSeconds(seconds);
            }

            if (expiresInEl.ValueKind == JsonValueKind.String &&
                long.TryParse(expiresInEl.GetString(), CultureInfo.InvariantCulture, out var parsedSeconds))
            {
                return DateTimeOffset.UtcNow.AddSeconds(parsedSeconds);
            }
        }

        if (token.ExpiresOn is { } expiresOnEl)
        {
            if (expiresOnEl.ValueKind == JsonValueKind.Number && expiresOnEl.TryGetInt64(out var unixEpoch))
            {
                return DateTimeOffset.FromUnixTimeSeconds(unixEpoch);
            }

            if (expiresOnEl.ValueKind == JsonValueKind.String &&
                long.TryParse(expiresOnEl.GetString(), CultureInfo.InvariantCulture, out var parsedEpoch))
            {
                return DateTimeOffset.FromUnixTimeSeconds(parsedEpoch);
            }
        }

        return DateTimeOffset.UtcNow.AddMinutes(55);
    }

    public void Dispose()
    {
        _tokenLock.Dispose();
    }

    private sealed record CachedAccessToken(string AccessToken, DateTimeOffset ExpiresAtUtc);
}
