using System.Net;
using System.Net.Sockets;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>URL inspection and scoring, against a scripted web server and DNS.</summary>
public sealed class PhishingInspectorTests
{
    [Theory]
    [InlineData("https://github.com/login")]
    [InlineData("https://accounts.google.com/signin/oauth")]
    [InlineData("https://login.microsoftonline.com/common/oauth2")]
    [InlineData("https://contoso.sharepoint.com/sites/hr")]
    [InlineData("https://www.dhl.com/track")]
    [InlineData("https://central.example.org/")] // contains "entra"
    [InlineData("https://shop.example.org/purchase")] // contains "chase"
    [InlineData("https://pineapple.example.org/")] // contains "apple"
    [InlineData("https://intranet.example.org/central/login")]
    [InlineData("https://news.example.org/2026/microsoft-results")]
    [InlineData("https://müller.example.org/")]
    public async Task OrdinarySites_AreNotSuspicious(string url)
    {
        var result = await InspectAsync(url);

        Assert.True(result.Verdict is ThreatVerdict.Benign || (url.Contains('ü') && result.RiskScore <= 25), Describe(result));
    }

    [Theory]
    [InlineData("https://microsoft-login.sbs/verify", "microsoft")]
    [InlineData("https://securemicrosoftonline.top/signin", "microsoft")]
    [InlineData("https://paypal.com.account-check.cfd/login", "paypal")]
    [InlineData("https://chase-alerts.xyz/login", "chase")]
    [InlineData("https://dhl.parcel-fee.icu/pay/verify", "dhl")]
    [InlineData("https://micr0soft.com/login", "microsoft")]
    [InlineData("https://rnicrosoft.com/login", "microsoft")]
    [InlineData("https://paypa1.com/signin", "paypal")]
    [InlineData("https://xn--pple-43d.com/login", "apple")] // Cyrillic а
    [InlineData("https://xn--mcrosoft-c2a.com/login", "microsoft")] // í
    public async Task BrandImitations_AreMalicious(string url, string brand)
    {
        var result = await InspectAsync(url);

        Assert.True(result.Verdict == ThreatVerdict.Malicious, Describe(result));
        Assert.Contains(result.Findings, f => f.Contains($"'{brand}'"));
    }

    [Fact]
    public async Task UnresolvedHost_IsNotReportedAsAnAttackOnTheInternalNetwork()
    {
        var result = await InspectAsync("https://taken-down.example.org/", resolve: _ => throw new SocketException((int)SocketError.HostNotFound));

        Assert.Null(result.BlockedReason);
        Assert.Equal((ThreatVerdict.Unknown, 0), (result.Verdict, result.RiskScore));
        Assert.Contains("does not resolve", Assert.Single(result.Findings));
    }

    [Fact]
    public async Task HostThatResolvesInternally_IsBlockedEvenAfterARedirect()
    {
        IPAddress[] Resolve(string host) => [IPAddress.Parse(host == "internal.example.org" ? "10.0.0.5" : "93.184.216.34")];

        var direct = await InspectAsync("https://internal.example.org/", resolve: Resolve);
        var redirected = await InspectAsync("https://start.example.org/", _ => Redirect("https://internal.example.org/admin"), Resolve);

        Assert.All([direct, redirected], r => Assert.Contains("10.0.0.5", r.BlockedReason));
        Assert.All([direct, redirected], r => Assert.NotEqual(ThreatVerdict.Benign, r.Verdict));
        Assert.Equal(["https://start.example.org/"], redirected.RedirectChain);
    }

    [Fact]
    public async Task Redirects_AreFollowedRecordedAndScored()
    {
        var result = await InspectAsync("https://a.example.org/", request => request.RequestUri!.AbsoluteUri switch
        {
            "https://a.example.org/" => Redirect("https://b.example.org/next"),
            "https://b.example.org/next" => Redirect("/relative"),
            "https://b.example.org/relative" => Redirect("https://harvest.example.net/done"),
            _ => new HttpResponseMessage(HttpStatusCode.OK)
        });

        Assert.Equal(
            ["https://a.example.org/", "https://b.example.org/next", "https://b.example.org/relative", "https://harvest.example.net/done"],
            result.RedirectChain);
        Assert.Equal("https://harvest.example.net/done", result.FinalUrl);
        Assert.Contains(result.Findings, f => f.Contains("Cross-domain redirect"));
        Assert.Contains(result.Findings, f => f.Contains("Excessive redirect chain"));
    }

    [Fact]
    public async Task RedirectLoopsAndEndlessChains_End()
    {
        var hops = 0;
        var endless = await InspectAsync("https://a.example.org/0", _ => Redirect($"https://a.example.org/{++hops}"));
        var loop = await InspectAsync("https://a.example.org/", request => Redirect(request.RequestUri!.AbsolutePath == "/" ? "/x" : "/"));

        Assert.InRange(endless.RedirectChain.Count, 2, 10);
        Assert.Contains(endless.Findings, f => f.Contains("maximum allowed hops"));
        Assert.Contains(loop.Findings, f => f.Contains("Redirect loop"));
    }

    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("file:///etc/passwd")]
    [InlineData("ms-appinstaller:?source=https://evil.example.org/a.appx")]
    public async Task RedirectToAnotherScheme_IsBlocked(string location)
    {
        var result = await InspectAsync("https://start.example.org/", _ => Redirect(location));

        Assert.Contains("scheme", result.BlockedReason);
    }

    [Fact]
    public async Task SiteThatNeverAnswers_IsNotCalledBenign()
    {
        var result = await InspectAsync("https://quiet.example.org/", _ => throw new HttpRequestException("connection refused"));

        Assert.Equal((ThreatVerdict.Unknown, 0), (result.Verdict, result.HttpStatusCode));
        Assert.Contains("connection refused", Assert.Single(result.Findings));
    }

    private static string Describe(PhishingInspectionResult result) =>
        $"{result.Verdict} {result.RiskScore} {result.OriginalUrl}: {string.Join(" | ", result.Findings)}";

    private static HttpResponseMessage Redirect(string location)
    {
        var response = new HttpResponseMessage(HttpStatusCode.Found);
        response.Headers.TryAddWithoutValidation("Location", location);
        return response;
    }

    private static Task<PhishingInspectionResult> InspectAsync(
        string url,
        Func<HttpRequestMessage, HttpResponseMessage>? respond = null,
        Func<string, IPAddress[]>? resolve = null)
    {
        var guard = new SsrfGuard((host, _) => Task.FromResult((resolve ?? (_ => [IPAddress.Parse("93.184.216.34")]))(host)));
        return new PhishingInspector(guard, (_, _) => new Handler(respond ?? (_ => new HttpResponseMessage(HttpStatusCode.OK)))).InspectAsync(url);
    }

    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => Task.FromResult(respond(request));
    }
}
