using System.Net;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Security.Auth;
using NineLives.Security.Middleware;
using Xunit;

namespace NineLives.Tests;

/// <summary>Anyone can cause a refusal, so refusals must not be able to fill a ledger that is never emptied.</summary>
public sealed class AuditFloodGuardTests(ProductionHardeningTests.ApiFactory factory) : IClassFixture<ProductionHardeningTests.ApiFactory>
{
    [Fact]
    public void Flood_IsRecordedInPart_AndStartsAgainAfterAnHour()
    {
        var clock = new Clock();
        var guard = new AuditFloodGuard(clock);

        var recorded = Enumerable.Range(1, 1500).Where(_ => guard.ShouldRecord("a", "203.0.113.1", out var _)).Count();
        Assert.Equal(22, recorded);
        Assert.False(guard.ShouldRecord("a", "203.0.113.1", out var attempt));
        Assert.Equal(1501, attempt);

        Assert.True(guard.ShouldRecord("b", "203.0.113.1", out _));
        Assert.True(guard.ShouldRecord("a", "203.0.113.2", out _));
        clock.Now += TimeSpan.FromHours(1);
        Assert.True(guard.ShouldRecord("a", "203.0.113.1", out attempt));
        Assert.Equal(1, attempt);
    }

    [Fact]
    public void Flood_FromOneIpv6Network_CountsAsOne()
    {
        var guard = new AuditFloodGuard();
        var recorded = Enumerable.Range(1, 99).Count(i => guard.ShouldRecord("a", $"2001:db8:1:2::{i:x}", out _));

        Assert.Equal(20, recorded);
    }

    [Fact]
    public void Flood_FromMoreNetworksThanCanBeTracked_CountsAsOne()
    {
        var clock = new Clock();
        var guard = new AuditFloodGuard(clock);
        var recorded = Enumerable.Range(0, 30_000).Count(i => guard.ShouldRecord("a", $"10.{i >> 16}.{(i >> 8) & 255}.{i & 255}", out _));
        Assert.InRange(recorded, 10_000, 10_030);

        clock.Now += TimeSpan.FromHours(1);
        Assert.True(guard.ShouldRecord("a", "192.0.2.1", out var attempt));
        Assert.Equal(1, attempt);
    }

    [Fact]
    public async Task RefusedWebhooks_LeaveTheirNumberInTheLedger()
    {
        using var client = factory.CreateClient();
        for (var i = 0; i < 101; i++)
        {
            using var response = await client.PostAsync(RequestBodyLimitMiddleware.SentinelIngestPath, new StringContent("{}", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var (entries, total) = await store.SearchAuditAsync(new AuditQuery("sentinel.ingest.rejected"));
        Assert.Equal(21, total);
        Assert.Contains("This is number 100 from this source within an hour", entries[0].DetailsJson);
        Assert.DoesNotContain("This is number", entries[1].DetailsJson);
    }

    [Fact]
    public async Task SigningOut_WithoutASession_LeavesNoTrace()
    {
        using var client = factory.CreateClient(new() { AllowAutoRedirect = false });
        using var response = await client.GetAsync("/saml/slo");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        Assert.Equal(0, (await store.SearchAuditAsync(new AuditQuery("saml.slo.completed"))).TotalMatching);
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
