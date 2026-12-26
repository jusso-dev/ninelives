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
            new AnalyzeSampleRequest("large.bin", new byte[25 * Megabyte], RunCyberbroHashLookup: false),
            NineLivesJsonContext.Default.AnalyzeSampleRequest);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(25 * Megabyte, (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!.SizeBytes);
    }

    [Theory]
    [InlineData("application/json", "{\"fileName\":", HttpStatusCode.BadRequest)]
    [InlineData("application/json", "null", HttpStatusCode.BadRequest)]
    [InlineData("application/json", "{\"fileName\":\"a\",\"contentBase64\":7}", HttpStatusCode.BadRequest)]
    [InlineData("application/json", "", HttpStatusCode.BadRequest)]
    [InlineData("text/plain", "hello", HttpStatusCode.UnsupportedMediaType)]
    public async Task Upload_ThatIsNotAJsonSample_SaysSo(string type, string body, HttpStatusCode expected)
    {
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(NineLivesAuthKeys.ApiKeyHeaderName, ProductionHardeningTests.SoarApiKey);

        using var response = await client.PostAsync(RequestBodyLimitMiddleware.SampleUploadPath, new StringContent(body, Encoding.UTF8, type));

        Assert.Equal(expected, response.StatusCode);
        Assert.Equal(body.Contains("contentBase64") ? "ValidationError" : "InvalidRequest", (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse))!.Error);
    }

    [Theory]
    [InlineData("aGVs\\r\\nbG8=", HttpStatusCode.OK)]
    [InlineData("aGVsbG8\\u003d", HttpStatusCode.OK)]
    [InlineData("this is not base64!", HttpStatusCode.BadRequest)]
    [InlineData("", HttpStatusCode.BadRequest)]
    public async Task Upload_AcceptsBase64InEveryUsualForm(string content, HttpStatusCode expected)
    {
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(NineLivesAuthKeys.ApiKeyHeaderName, ProductionHardeningTests.SoarApiKey);

        using var response = await client.PostAsync(RequestBodyLimitMiddleware.SampleUploadPath, new StringContent($"{{\"fileName\":\"a.txt\",\"contentBase64\":\"{content}\",\"runCyberbroHashLookup\":false}}", Encoding.UTF8, "application/json"));

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.OK)
        {
            Assert.Equal(5, (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!.SizeBytes);
        }
        else
        {
            Assert.Equal("ValidationError", (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ErrorResponse))!.Error);
        }
    }

    /// <summary>A playbook cannot encode a large email, and a script does not want to.</summary>
    [Theory]
    [InlineData("message/rfc822", "", "email.eml", HttpStatusCode.OK)]
    [InlineData("Message/RFC822", "", "email.eml", HttpStatusCode.OK)]
    [InlineData("message/rfc822; charset=utf-8", "?fileName=user-report.eml&runPhishingInspection=False", "user-report.eml", HttpStatusCode.OK)]
    [InlineData("application/octet-stream", "?fileName=plan.txt&runCyberbroHashLookup=false", "plan.txt", HttpStatusCode.OK)]
    [InlineData("text/plain; charset=utf-8", "?fileName=user-report.eml", "user-report.eml", HttpStatusCode.OK)]
    [InlineData("text/plain", "", null, HttpStatusCode.UnsupportedMediaType)]
    [InlineData("application/octet-stream", "", null, HttpStatusCode.BadRequest)]
    [InlineData("message/rfc822", "?runPhishingInspection=perhaps", null, HttpStatusCode.BadRequest)]
    [InlineData("message/rfc822", "?caseId=CASE-NONE", null, HttpStatusCode.NotFound)]
    public async Task Upload_CanBeTheFileItself(string type, string query, string? name, HttpStatusCode expected)
    {
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(NineLivesAuthKeys.ApiKeyHeaderName, ProductionHardeningTests.SoarApiKey);
        var email = "From: ana@contoso.example\r\nTo: bo@contoso.example\r\nSubject: Gr\u00FC\u00DFe\r\nMIME-Version: 1.0\r\n\r\nHello"u8.ToArray();
        using var content = new ByteArrayContent(email);
        content.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse(type);

        using var response = await client.PostAsync(RequestBodyLimitMiddleware.SampleUploadPath + query, content);

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.OK)
        {
            var result = (await response.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.StaticArtifactAnalysisResult))!;
            Assert.Equal((name, email.Length), (result.FileName, (int)result.SizeBytes));
        }
    }

    [Theory]
    [InlineData(0, HttpStatusCode.OK)]
    [InlineData(1, HttpStatusCode.RequestEntityTooLarge)]
    public async Task FileItself_HasTheSameLimitAsAnyOther(int more, HttpStatusCode expected)
    {
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(NineLivesAuthKeys.ApiKeyHeaderName, ProductionHardeningTests.SoarApiKey);
        using var content = new ByteArrayContent(new byte[(25 * Megabyte) + more]);
        content.Headers.ContentType = new("application/octet-stream");

        using var response = await client.PostAsync(RequestBodyLimitMiddleware.SampleUploadPath + "?fileName=a.bin&runCyberbroHashLookup=false", content);

        Assert.Equal(expected, response.StatusCode);
    }

    /// <summary>Encoders differ in how they write Base64 into JSON, and in what they do with nothing.</summary>
    [Theory]
    [InlineData("\"aGk+Pw==\"", "68693e3f")]
    [InlineData("\"aGk\\u002BPw==\"", "68693e3f")]
    [InlineData("\"aGk+\\r\\nPw==\"", "68693e3f")]
    [InlineData("\"aGk+ Pw==\"", "68693e3f")]
    [InlineData("\"\"", "")]
    [InlineData("\"aGk\"", null)]
    [InlineData("\"a*b=\"", null)]
    [InlineData("5", null)]
    public void ContentOfAnUpload_IsDecoded(string json, string? expected)
    {
        var type = NineLives.Core.Serialization.NineLivesJsonContext.Default.AnalyzeSampleRequest;
        var body = $"{{\"fileName\":\"a\",\"contentBase64\":{json}}}";

        if (expected is null)
        {
            Assert.Throws<System.Text.Json.JsonException>(() => System.Text.Json.JsonSerializer.Deserialize(body, type));
            return;
        }

        Assert.Equal(expected, Convert.ToHexStringLower(System.Text.Json.JsonSerializer.Deserialize(Encoding.UTF8.GetBytes(body), type)!.Content));
    }

    [Theory]
    [InlineData("utf-8", true)]
    [InlineData("utf-16", false)]
    [InlineData("utf-16", true)]
    [InlineData("\"utf-16\"", false)]
    public async Task Upload_IsReadInOtherCharacterSets(string charset, bool isMarked)
    {
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(NineLivesAuthKeys.ApiKeyHeaderName, ProductionHardeningTests.SoarApiKey);
        var encoding = Encoding.GetEncoding(charset.Trim('"'));
        using var content = new ByteArrayContent([.. isMarked ? encoding.GetPreamble() : [], .. encoding.GetBytes("{\"fileName\":\"a.txt\",\"contentBase64\":\"aGVsbG8=\",\"runCyberbroHashLookup\":false}")]);
        content.Headers.ContentType = new("application/json") { CharSet = charset };

        using var response = await client.PostAsync(RequestBodyLimitMiddleware.SampleUploadPath, content);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData(RequestBodyLimitMiddleware.SampleUploadPath, "utf-7")]
    [InlineData(RequestBodyLimitMiddleware.SampleUploadPath, "no-such-thing")]
    [InlineData(RequestBodyLimitMiddleware.SampleUploadPath, "utf-32")]
    [InlineData("/api/v1/cases", "utf-7")]
    [InlineData("/api/v1/cases", "no-such-thing")]
    [InlineData("/api/v1/inspect/url", "no-such-thing")]
    [InlineData("/saml/acs", "utf-7")]
    public async Task Body_InAnUnusableCharacterSet_IsNoServerError(string path, string charset)
    {
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(NineLivesAuthKeys.ApiKeyHeaderName, ProductionHardeningTests.SoarApiKey);
        using var content = new ByteArrayContent("{\"fileName\":"u8.ToArray());
        content.Headers.TryAddWithoutValidation("Content-Type", $"application/json; charset={charset}");

        using var response = await client.PostAsync(path, content);

        Assert.Equal(charset == "utf-32" ? HttpStatusCode.BadRequest : HttpStatusCode.UnsupportedMediaType, response.StatusCode);
    }

    [Fact]
    public async Task AnonymousBodies_BeyondTheirShareOfMemory_AreRefusedWithoutAffectingAnalysts()
    {
        var pending = new TaskCompletionSource();
        using var middleware = Middleware(_ => pending.Task);

        // One network fills its share, which is a quarter of the budget here
        var held = Enumerable.Range(0, 8).Select(_ => middleware.InvokeAsync(Request(Megabyte))).ToList();
        var refused = Request(1024);
        await middleware.InvokeAsync(refused);
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, refused.Response.StatusCode);
        Assert.Equal("10", refused.Response.Headers.RetryAfter);

        // Others can still sign in, until enough networks take part
        held.AddRange(Enumerable.Range(0, 24).Select(i => middleware.InvokeAsync(Request(Megabyte, address: $"198.51.100.{i % 3}"))));
        Assert.All(held, task => Assert.False(task.IsCompleted));
        var signIn = Request(1024, address: "192.0.2.1");
        await middleware.InvokeAsync(signIn);
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, signIn.Response.StatusCode);

        // Signed incidents do not depend on that
        var incident = middleware.InvokeAsync(Request(8 * Megabyte, address: "192.0.2.1", path: RequestBodyLimitMiddleware.SentinelIngestPath));
        Assert.False(incident.IsCompleted);

        var withoutBody = middleware.InvokeAsync(Request(0));
        var analyst = middleware.InvokeAsync(Request(Megabyte, NineLivesRoles.PlatformAdmin));
        Assert.All(held.Append(withoutBody).Append(analyst), task => Assert.False(task.IsCompleted));

        pending.SetResult();
        await Task.WhenAll([.. held, withoutBody, analyst, incident]);
        var later = Request(1024);
        await middleware.InvokeAsync(later);
        Assert.Equal(StatusCodes.Status200OK, later.Response.StatusCode);
    }

    [Fact]
    public async Task Uploads_BeyondTheirShareOfMemory_WaitUntilAnEarlierOneIsAnalysed()
    {
        var started = new List<HttpContext>();
        var pending = new TaskCompletionSource();
        using var middleware = Middleware(
            context =>
            {
                started.Add(context);
                return pending.Task;
            },
            availableMemory: 64 * Megabyte);

        // The budget is as large as the largest sample here
        var first = middleware.InvokeAsync(Request(35 * Megabyte, NineLivesRoles.PlatformAdmin));
        var second = middleware.InvokeAsync(Request(35 * Megabyte, NineLivesRoles.PlatformAdmin));
        Assert.Single(started);
        // Clients that do not declare a size are not held up either
        var burn = middleware.InvokeAsync(Request(null, NineLivesRoles.PlatformAdmin, path: "/api/v1/chambers/chm-1/burn"));
        Assert.Equal(2, started.Count);

        RequestBodyLimitMiddleware.Release(started[0]);
        await Task.Yield();
        Assert.Equal(3, started.Count);

        pending.SetResult();
        await Task.WhenAll(first, second, burn);
    }

    private static RequestBodyLimitMiddleware Middleware(RequestDelegate next, long availableMemory = 1024 * Megabyte) => new(
        next,
        Options.Create(new NineLivesSecurityOptions()),
        NullLogger<RequestBodyLimitMiddleware>.Instance,
        availableMemory);

    private static DefaultHttpContext Request(
        long? length, string? role = null, string address = "203.0.113.1", string path = RequestBodyLimitMiddleware.SampleUploadPath)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Post;
        context.Request.Path = path;
        context.Items[NineLivesAuthKeys.ClientIp] = address;
        context.Request.ContentLength = length;
        if (role is not null)
        {
            var now = DateTimeOffset.UtcNow;
            context.Items[NineLivesAuthKeys.Principal] = new AuthenticatedPrincipal("a", "a", "a@example.com", [role], "Test", "s", now, now.AddHours(1));
        }

        return context;
    }
}
