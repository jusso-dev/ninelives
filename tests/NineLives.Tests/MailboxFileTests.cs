using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>The same email is as dangerous in every file in which somebody has saved it.</summary>
public sealed class MailboxFileTests
{
    private const string Separator = "From service@paypal.com Mon Dec 28 09:00:00 2026\n";
    private const string Harmful = "Authentication-Results: mx.contoso.com; dmarc=fail header.from=paypal.com\nFrom: PayPal <service@paypal.com>\nTo: tom@contoso.com\nSubject: Your account is limited\nMIME-Version: 1.0\nContent-Type: text/html\n\n<a href=\"https://login.evil-shop.example/a\">https://www.paypal.com/</a>\n";
    private const string Harmless = "From: a@garden.example.org\nTo: tom@contoso.com\nSubject: Plan\nMIME-Version: 1.0\n\nHello Tom, the plan for Tuesday is ready.\n";
    private const string Settings = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>flags</key><integer>1</integer></dict></plist>\n";

    private static StaticArtifactAnalysisResult Read(string name, string text) => new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze(name, Encoding.UTF8.GetBytes(text));

    [Theory]
    [InlineData("a.eml", "")]
    [InlineData("a.eml", "\uFEFF")]
    [InlineData("a.eml", "\r\n\r\n")]
    [InlineData("a.eml", ">From service@paypal.com Mon Dec 28 09:00:00 2026\n")]
    [InlineData("a.mbox", Separator)]
    [InlineData("a", "\uFEFF" + Separator + ">" + Separator)]
    [InlineData("a.emlx", "268       \n")]
    public void WhatIsInFrontOfAnEmail_ChangesNothing(string name, string front)
    {
        var (plain, saved) = (Read("a.eml", Harmful), Read(name, front + Harmful));

        Assert.Equal(ThreatVerdict.Malicious, plain.Verdict);
        Assert.Equal((plain.Verdict, plain.RiskScore, "Your account is limited", plain.Email!.Authentication), (saved.Verdict, saved.RiskScore, saved.Email?.Subject, saved.Email?.Authentication));
    }

    /// <summary>Its length says where the email ends. When something else is there, somebody else has written that length.</summary>
    [Fact]
    public void SettingsOfAppleMail_AreNoPartOfTheEmail()
    {
        Assert.DoesNotContain("plist", Read("a.emlx", $"{Harmless.Length}\n{Harmless}{Settings}").Email!.Text, StringComparison.Ordinal);
        Assert.Contains("evil-shop", string.Join(' ', Read("a.emlx", $"{Harmful.IndexOf('<', StringComparison.Ordinal)}\n{Harmful}").CarvedIocs.Select(i => i.Value)), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("a.mbox")]
    [InlineData("a.eml")]
    [InlineData("Inbox")]
    public void EveryEmailOfAMailbox_IsAnalysed(string name)
    {
        var result = Read(name, $"{Separator}{Harmless}\n{Separator}{Harmful}\n{Separator}{Harmless}");

        Assert.Equal((ArchiveFiles.Mailbox, ThreatVerdict.Malicious), (result.DetectedFileType, result.Verdict));
        Assert.Equal(["Your account is limited", "Plan", "Plan"], result.Attachments!.Select(a => a.Email!.Subject));
        Assert.Equal("email-2.eml", result.Attachments![0].FileName);
        Assert.DoesNotContain(result.WithAttachments().SelectMany(a => a.CarvedIocs), i => i.Value == "tom@contoso.com");
    }

    /// <summary>Other long texts are read at both ends only. Here, each email is read as a whole, and there is an end to how many.</summary>
    [Fact]
    public void LongMailbox_IsReadCompletelyOrSaysWhatIsMissing()
    {
        var picture = $"{Harmless}{Convert.ToBase64String(new byte[1_000_000])}\n\n";
        var many = Read("a.mbox", string.Concat(Enumerable.Repeat($"{Separator}{Harmless}\n", AnalysisBudget.MaxFiles + 10)));

        Assert.DoesNotContain(Read("a.mbox", string.Concat(Enumerable.Repeat($"{Separator}{picture}", 5))).Findings, f => f.StartsWith("Only the first", StringComparison.Ordinal));
        Assert.Equal(ThreatVerdict.Unknown, many.Verdict);
        Assert.Contains(many.Findings, f => f.Contains("limits for one upload", StringComparison.Ordinal));
    }

    /// <summary>People write about time in their emails, and an email that begins with a header is no mailbox.</summary>
    [Theory]
    [InlineData(Separator + "From: a@garden.example.org\nTo: tom@contoso.com\nSubject: Plan\n\nHello\n\nFrom Monday on we are closed.\nPlease call us.\n")]
    [InlineData("From: a@garden.example.org\nTo: tom@contoso.com\nSubject: Plan\n\nHello\n\nFrom service@paypal.com Mon Dec 28 09:00:00 2026\nFrom: b@garden.example.org\n\nHello\n")]
    public void OrdinaryEmail_IsNoMailbox(string text) => Assert.Equal(("Email Message", "Plan"), (Read("a.eml", text).DetectedFileType, Read("a.eml", text).Email?.Subject));
}
