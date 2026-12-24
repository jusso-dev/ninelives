using System.Net;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Security.Middleware;
using Xunit;

namespace NineLives.Tests;

/// <summary>Bodies are read before permissions are checked, so their size and number must be limited for everyone.</summary>
public sealed class RequestBodyLimitTests(ProductionHardeningTests.ApiFactory factory) : IClassFixture<ProductionHardeningTests.ApiFactory>
{
    private const long Megabyte = 1024 * 1024;

    [Theory]
    [InlineData("/api/v1/cases", null, 2, HttpStatusCode.RequestEntityTooLarge)]
    [InlineData(RequestBodyLimitMiddleware.SampleUploadPath, null, 2, HttpStatusCode.RequestEntityTooLarge)]
    [InlineData("/saml/acs", null, 2, HttpStatusCode.RequestEntityTooLarge)]
    [InlineData(RequestBodyLimitMiddleware.SentinelIngestPath, null, 2, HttpStatusCode.Unauthorized)]
    [InlineData(RequestBodyLimitMiddleware.SentinelIngestPath, null, 9, HttpStatusCode.RequestEntityTooLarge)]
    [InlineData("/api/v1/cases", ProductionHardeningTests.SoarApiKey, 2, HttpStatusCode.BadRequest)]
    [InlineData("/api/v1/cases", ProductionHardeningTests.SoarApiKey, 9, HttpStatusCode.RequestEntityTooLarge)]
    public async Task Body_LargerThanTheCallerMaySend_IsRefused(string path, string? apiKey, int megabytes, HttpStatusCode expected)
    {
        using var client = factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new StringContent(new string(' ', (int)(megabytes * Megabyte)), Encoding.UTF8, "application/json")
        };
        if (apiKey is not null)
        {
            request.Headers.Add(NineLivesAuthKeys.ApiKeyHeaderName, apiKey);
        }

        using var response = await client.SendAsync(request);

        Assert.Equal(expected, response.StatusCode);
    }

    [Fact]
    public async Task Upload_OfTheLargestSample_IsAnalysed()
    {
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(NineLivesAuthKeys.ApiKeyHeaderName, ProductionHardeningTests.SoarApiKey);

        using var response = await client.PostAsJsonAsync(
            RequestBodyLimitMiddleware.SampleUploadPath,
            new AnalyzeSampleRequest("large.bin", Convert.ToBase64String(new byte[25 * Megabyte]), RunCyberbroHashLookup: false),
            NineLivesJsonContext.Default.AnalyzeSampleRequest);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(25 * Megabyte, (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!.SizeBytes);
    }

    [Theory]
    [InlineData("application/json", "{\"fileName\":", HttpStatusCode.BadRequest)]
    [InlineData("application/json", "null", HttpStatusCode.BadRequest)]
    [InlineData("application/json", "", HttpStatusCode.BadRequest)]
    [InlineData("text/plain", "hello", HttpStatusCode.UnsupportedMediaType)]
    public async Task Upload_ThatIsNotAJsonSample_SaysSo(string type, string body, HttpStatusCode expected)
    {
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(NineLivesAuthKeys.ApiKeyHeaderName, ProductionHardeningTests.SoarApiKey);

        using var response = await client.PostAsync(RequestBodyLimitMiddleware.SampleUploadPath, new StringContent(body, Encoding.UTF8, type));

        Assert.Equal(expected, response.StatusCode);
        Assert.Equal("InvalidRequest", (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse))!.Error);
    }

    [Fact]
    public async Task AnonymousBodies_BeyondTheirShareOfMemory_AreRefusedWithoutAffectingAnalysts()
    {
        var pending = new TaskCompletionSource();
        using var middleware = Middleware(_ => pending.Task);
        var held = Enumerable.Range(0, 8).Select(_ => middleware.InvokeAsync(Request(Megabyte))).ToList();

        var refused = Request(1024);
        await middleware.InvokeAsync(refused);
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, refused.Response.StatusCode);
        Assert.Equal("10", refused.Response.Headers.RetryAfter);

        var withoutBody = middleware.InvokeAsync(Request(0));
        var analyst = middleware.InvokeAsync(Request(Megabyte, NineLivesRoles.PlatformAdmin));
        Assert.All(held.Append(withoutBody).Append(analyst), task => Assert.False(task.IsCompleted));

        pending.SetResult();
        await Task.WhenAll([.. held, withoutBody, analyst]);
        var later = Request(1024);
        await middleware.InvokeAsync(later);
        Assert.Equal(StatusCodes.Status200OK, later.Response.StatusCode);
    }

    [Fact]
    public async Task Uploads_BeyondTheirShareOfMemory_WaitUntilAnEarlierOneIsAnalysed()
    {
        var started = new List<HttpContext>();
        var pending = new TaskCompletionSource();
        using var middleware = Middleware(context =>
        {
            started.Add(context);
            return pending.Task;
        });

        // The budget is as large as the largest sample here
        var first = middleware.InvokeAsync(Request(35 * Megabyte, NineLivesRoles.PlatformAdmin));
        var second = middleware.InvokeAsync(Request(35 * Megabyte, NineLivesRoles.PlatformAdmin));
        Assert.Single(started);
        var burn = middleware.InvokeAsync(Request(200, NineLivesRoles.PlatformAdmin));
        Assert.Equal(2, started.Count);

        RequestBodyLimitMiddleware.Release(started[0]);
        await Task.Yield();
        Assert.Equal(3, started.Count);

        pending.SetResult();
        await Task.WhenAll(first, second, burn);
    }

    private static RequestBodyLimitMiddleware Middleware(RequestDelegate next) => new(
        next,
        Options.Create(new NineLivesSecurityOptions()),
        NullLogger<RequestBodyLimitMiddleware>.Instance,
        availableMemory: 64 * Megabyte);

    private static DefaultHttpContext Request(long length, string? role = null)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Post;
        context.Request.Path = RequestBodyLimitMiddleware.SampleUploadPath;
        context.Request.ContentLength = length;
        if (role is not null)
        {
            var now = DateTimeOffset.UtcNow;
            context.Items[NineLivesAuthKeys.Principal] = new AuthenticatedPrincipal("a", "a", "a@example.com", [role], "Test", "s", now, now.AddHours(1));
        }

        return context;
    }
}
