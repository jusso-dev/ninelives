namespace NineLives.Api;

/// <summary>
/// Backs <c>NineLives.Api --healthcheck</c>, used by the image HEALTHCHECK. Exit code 0 means healthy.
/// </summary>
internal static class ContainerHealthProbe
{
    public static async Task<int> RunAsync()
    {
        var urls = Environment.GetEnvironmentVariable("ASPNETCORE_URLS") ?? "http://+:8080";
        var port = BindingAddress.Parse(urls.Split(';')[0]).Port;

        try
        {
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(4) };
            using var response = await client.GetAsync($"http://127.0.0.1:{port}/healthz");
            return response.IsSuccessStatusCode ? 0 : 1;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            return 1;
        }
    }
}
