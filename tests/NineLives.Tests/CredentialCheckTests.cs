using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Security.Auth;
using NineLives.Security.Middleware;
using Xunit;

namespace NineLives.Tests;

/// <summary>Each check of a signed webhook, of a session and of a proxy by itself, on both sides of its limit.</summary>
public sealed class CredentialCheckTests
{
    private const string Secret = "a-secret-that-only-both-sides-know-0123456789";
    private static readonly DateTimeOffset Now = new(2026, 12, 27, 10, 0, 0, TimeSpan.Zero);
    private static readonly byte[] Body = """{"incidentId":"1"}"""u8.ToArray();

    [Theory]
    [InlineData(null, "Missing signature header")]
    [InlineData(" ", "Missing signature header")]
    [InlineData("{hex}", "does not begin with 'sha256='")]
    [InlineData("sha1={hex}", "does not begin with 'sha256='")]
    [InlineData("sha256=", "hex length is invalid")]
    [InlineData("sha256={hex}00", "hex length is invalid")]
    [InlineData("sha256=zz{end}", "hex payload is malformed")]
    [InlineData("sha256=00{end}", "does not belong to this body and time")]
    [InlineData("sha256={hex}", null)]
    [InlineData(" SHA256={HEX} ", null)]
    public void Webhook_IsRefusedForTheReasonInItsSignature(string? header, string? reason)
    {
        var validator = Validator();
        var time = Seconds(0);
        // Its first two digits are not 00 for this body, time and secret
        var hex = validator.ComputeSignature(Body, time)["sha256=".Length..];
        Assert.NotEqual("00", hex[..2]);
        header = header?.Replace("{hex}", hex, StringComparison.Ordinal).Replace("{HEX}", hex.ToUpperInvariant(), StringComparison.Ordinal).Replace("{end}", hex[2..], StringComparison.Ordinal);

        AssertProblem(reason, validator.FindProblem(Body, header, time));
    }

    [Theory]
    [InlineData(-300, null)]
    [InlineData(-301, "more than five minutes away")]
    [InlineData(300, null)]
    [InlineData(301, "more than five minutes away")]
    public void Webhook_IsGoodForFiveMinutes(int seconds, string? reason)
    {
        var validator = Validator();
        var time = Seconds(seconds);

        AssertProblem(reason, validator.FindProblem(Body, validator.ComputeSignature(Body, time), time));
    }

    [Theory]
    [InlineData("2026-12-27T10:00:00Z", null)]
    [InlineData("2026-12-27T21:00:00.1234567+11:00", null)]
    [InlineData("27.12.2026 10:00", "Invalid X-NineLives-Timestamp")]
    [InlineData("-1", "Invalid X-NineLives-Timestamp")]
    [InlineData("99999999999999", "Invalid X-NineLives-Timestamp")]
    [InlineData(null, "Missing X-NineLives-Timestamp")]
    [InlineData(" ", "Missing X-NineLives-Timestamp")]
    public void Webhook_NeedsATimeThatCanBeRead(string? time, string? reason)
    {
        var validator = Validator();

        AssertProblem(reason, validator.FindProblem(Body, validator.ComputeSignature(Body, time), time));
    }

    [Fact]
    public void Webhook_IsAcceptedOnceAndOnlyWithTheRightSecret()
    {
        var clock = new Clock();
        var validator = Validator(clock: clock);
        var time = Seconds(300);
        var signature = validator.ComputeSignature(Body, time);

        AssertProblem(null, validator.FindProblem(Body, signature, time));
        AssertProblem("has arrived before", validator.FindProblem(Body, signature.ToUpperInvariant(), $" {time} "));
        AssertProblem("does not belong to this body", validator.FindProblem([.. Body, 32], signature, time));
        AssertProblem("does not belong to this body", validator.FindProblem(Body, signature, Seconds(299)));
        AssertProblem("does not belong to this body", Validator("another-secret-0123456789-0123456789").FindProblem(Body, signature, time));

        // A signature with a time in the future is known for as long as it would be accepted
        clock.Time = Now.AddMinutes(9);
        AssertProblem("has arrived before", validator.FindProblem(Body, signature, time));

        foreach (var nothing in new[] { "", " " })
        {
            AssertProblem("is not configured", Validator(nothing).FindProblem(Body, signature, time));
            Assert.Throws<InvalidOperationException>(() => Validator(nothing).ComputeSignature(Body, time));
        }
    }

    [Fact]
    public void Session_EndsAtItsTimeAndIsOnlyGoodForItsKey()
    {
        var clock = new Clock();
        using var tokens = Tokens(clock: clock);
        using var other = Tokens(clock: clock);
        var token = tokens.IssueSessionToken(new("ana", "Ana", "ana@contoso.example", [NineLivesRoles.SocAnalyst], "SAML2", "sess-1", Now, Now.AddMinutes(30)));

        clock.Time = Now.AddMinutes(30).AddTicks(-1);
        Assert.Equal("ana", tokens.ValidateSessionToken($" {token} ")?.Subject);
        Assert.Null(other.ValidateSessionToken(token));
        clock.Time = Now.AddMinutes(30);
        Assert.Null(tokens.ValidateSessionToken(token));
    }

    [Fact]
    public void TokenOfAChamber_EndsAtItsTimeAndIsOnlyGoodForThisChamber()
    {
        var clock = new Clock();
        using var tokens = Tokens(clock: clock);
        var token = tokens.IssueChamberAccessToken("chm-1", "ana", Now.AddMinutes(5));

        clock.Time = Now.AddMinutes(5).AddTicks(-1);
        Assert.True(tokens.ValidateChamberAccessToken(token, "chm-1", out var person));
        Assert.Equal("ana", person);
        foreach (var chamber in new[] { "chm-2", "chm-", "chm-11", "CHM-1", "", " " })
        {
            Assert.False(tokens.ValidateChamberAccessToken(token, chamber, out person));
            Assert.Null(person);
        }

        clock.Time = Now.AddMinutes(5);
        Assert.False(tokens.ValidateChamberAccessToken(token, "chm-1", out person));
        Assert.Null(person);
    }

    [Fact]
    public void WhatIsNoToken_IsRefused()
    {
        using var tokens = Tokens();
        var good = Base64Url.DecodeFromChars(tokens.IssueSessionToken(new("ana", "Ana", "ana@contoso.example", [], "SAML2", "sess-1", Now, DateTimeOffset.MaxValue)));

        foreach (var token in new[] { "", " ", "not*a*token", "AAAA", Base64Url.EncodeToString(good.AsSpan(0, 28)), Base64Url.EncodeToString(good.AsSpan(0, good.Length - 1)), Base64Url.EncodeToString(new byte[200]) })
        {
            Assert.Null(tokens.ValidateSessionToken(token));
            Assert.False(tokens.ValidateChamberAccessToken(token, "chm-1", out _));
        }

        // Each byte counts: the number that is used once, the seal, and the content
        for (var i = 0; i < good.Length; i++)
        {
            var changed = good.ToArray();
            changed[i] ^= 1;
            Assert.Null(tokens.ValidateSessionToken(Base64Url.EncodeToString(changed)));
        }
    }

    [Theory]
    [InlineData("not*base64")]
    [InlineData("c2hvcnQ=")]
    [InlineData("MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMw==")]
    public void KeyOfTheWrongSize_IsNotUsed(string key) => Assert.Throws<InvalidOperationException>(() => Tokens(key));

    /// <summary>Whoever counts as a proxy can say from which address somebody comes, and that is what the ledger and the limits use.</summary>
    [Theory]
    [InlineData("10.1.2.3", "10.1.2.3", true)]
    [InlineData("10.1.2.4", "10.1.2.3", false)]
    [InlineData("10.1.2.3", " 10.1.2.0/24 ", true)]
    [InlineData("10.1.3.3", "10.1.2.0/24", false)]
    [InlineData("10.1.2.127", "10.1.2.0/25", true)]
    [InlineData("10.1.2.128", "10.1.2.0/25", false)]
    [InlineData("203.0.113.7", "0.0.0.0/0", true)]
    [InlineData("::ffff:10.1.2.3", "10.1.2.0/24", true)]
    [InlineData("10.1.2.3", "::ffff:10.1.2.0/120", true)]
    [InlineData("10.1.3.3", "::ffff:10.1.2.0/120", false)]
    [InlineData("2001:db8::1", "2001:db8::/32", true)]
    [InlineData("2001:db9::1", "2001:db8::/32", false)]
    [InlineData("2001:db8::1", "2001:db8::1", true)]
    [InlineData("2001:db8::2", "2001:db8::1", false)]
    [InlineData("10.1.2.3", "2001:db8::/0", false)]
    [InlineData("2001:db8::1", "0.0.0.0/0", false)]
    [InlineData("10.1.2.3", "10.1.2.0/33", false)]
    [InlineData("10.1.2.3", "10.1.2.0/-1", false)]
    [InlineData("10.1.2.3", "10.1.2.0/", false)]
    [InlineData("10.1.2.3", "10.1.2.0/x", false)]
    [InlineData("10.1.2.3", "proxy.example/8", false)]
    [InlineData("10.1.2.3", "", false)]
    [InlineData("10.1.2.3", null, false)]
    public void Proxy_IsTrustedOnlyInItsNetwork(string address, string? network, bool isTrusted)
    {
        Assert.Equal(isTrusted, NineLivesAuthMiddleware.IsTrustedProxy(IPAddress.Parse(address), [network!]));
        // One that cannot be read does not take the others with it
        Assert.True(NineLivesAuthMiddleware.IsTrustedProxy(IPAddress.Parse(address), [network!, address]));
        Assert.False(NineLivesAuthMiddleware.IsTrustedProxy(IPAddress.Parse(address), []));
        Assert.False(NineLivesAuthMiddleware.IsTrustedProxy(IPAddress.Parse(address), null));
    }

    /// <summary>A server that listens for both kinds of addresses gets the old ones in the notation of the new ones.</summary>
    [Theory]
    [InlineData("::ffff:203.0.113.7", null, "203.0.113.7")]
    [InlineData("::ffff:203.0.113.7", "198.51.100.1", "203.0.113.7")]
    [InlineData("::ffff:10.1.2.3", "::ffff:198.51.100.1", "198.51.100.1")]
    [InlineData("10.1.2.3", "not an address", "10.1.2.3")]
    [InlineData("10.1.2.3", "", "10.1.2.3")]
    public void AddressInTheLedger_HasOneNotation(string peer, string? forwardedFor, string expected)
    {
        var context = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse(peer);
        if (forwardedFor is not null)
        {
            context.Request.Headers["X-Forwarded-For"] = forwardedFor;
        }

        Assert.Equal(expected, NineLivesAuthMiddleware.ResolveClientIp(context, ["10.1.2.0/24"]));
    }

    private static void AssertProblem(string? expected, string? actual)
    {
        if (expected is null)
        {
            Assert.Null(actual);
        }
        else
        {
            Assert.Contains(expected, actual, StringComparison.Ordinal);
        }
    }

    private static string Seconds(int fromNow) => Now.AddSeconds(fromNow).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);

    private static SentinelHmacValidator Validator(string secret = Secret, Clock? clock = null) =>
        new(Options.Create(new SentinelOptions { WebhookHmacSecret = secret }), NullLogger<SentinelHmacValidator>.Instance, clock ?? new Clock());

    private static SessionTokenService Tokens(string? key = null, Clock? clock = null) =>
        new(Options.Create(new NineLivesSecurityOptions { SessionEncryptionKeyBase64 = key ?? Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) }), NullLogger<SessionTokenService>.Instance, clock ?? new Clock());

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Time { get; set; } = Now;

        public override DateTimeOffset GetUtcNow() => Time;
    }
}
