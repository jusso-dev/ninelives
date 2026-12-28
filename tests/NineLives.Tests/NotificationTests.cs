using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Connections;
using NineLives.Orchestrator.Notifications;
using NineLives.Orchestrator.Persistence;
using NineLives.Security.Configuration;
using Xunit;

namespace NineLives.Tests;

/// <summary>A dangerous email that a playbook brings in at night has to reach somebody, once, and without the sender's words doing harm.</summary>
public sealed class NotificationTests
{
    private const string Secret = "sig-0123456789-secret";
    private const string Address = $"https://workflows.test/workflows/{Secret}/run?sig={Secret}";
    private const string Playbook = "reported-phishing@automation.ninelives.local";

    [Fact]
    public async Task DangerousCaseFromAPlaybook_IsToldOnce()
    {
        await using var channel = new Channel();
        var id = await channel.AddAsync("Suspicious sign-in page", c => c with { Verdict = ThreatVerdict.Malicious, RiskScore = 95 });

        Assert.Equal(1, await channel.Service.TellAsync(CancellationToken.None));
        // Another service, as after a restart
        Assert.Equal(0, await channel.NewService().TellAsync(CancellationToken.None));

        var card = Assert.Single(channel.Messages);
        Assert.Equal(["Malicious, risk 95 of 100. Nobody has this case yet.", "Suspicious sign-in page"], TextsOf(card).Take(2));
        Assert.Contains($"\"url\":\"https://ninelives.contoso.example/cases/{id}\"", card, StringComparison.Ordinal);
        var entry = Assert.Single(await channel.EntriesAsync());
        Assert.Equal(("system:notifications", "notification.send", id, "Success"), (entry.Actor, entry.Action, entry.ResourceId, entry.Outcome));
    }

    /// <summary>Whoever uploads a file sees the result, and a case that somebody has needs nobody else.</summary>
    [Fact]
    public async Task CasesThatSomebodyKnowsOf_AreNotTold()
    {
        await using var channel = new Channel();
        await channel.AddAsync("by a person", c => c with { CreatedBy = "ana@contoso.example" });
        await channel.AddAsync("taken", c => c with { AssignedTo = "ana@contoso.example" });
        await channel.AddAsync("closed", c => c with { Status = CaseStatus.Closed });
        await channel.AddAsync("in progress", c => c with { Status = CaseStatus.InProgress });
        await channel.AddAsync("suspicious", c => c with { Verdict = ThreatVerdict.Suspicious });
        await channel.AddAsync("not checked yet", c => c with { TriagedAtUtc = null });
        await channel.AddAsync("from last week", c => c with { CreatedAtUtc = DateTimeOffset.UtcNow.AddDays(-7) });

        Assert.Equal(0, await channel.Service.TellAsync(CancellationToken.None));
        channel.Options.MinimumVerdict = ThreatVerdict.Suspicious;
        Assert.Equal(1, await channel.Service.TellAsync(CancellationToken.None));
        Assert.Contains("suspicious", TextsOf(Assert.Single(channel.Messages)));
    }

    /// <summary>"I have entered my password" matters whatever the email looks like, but only when a colleague says so.</summary>
    [Theory]
    [InlineData(true, "I have entered my password", ThreatVerdict.Unknown, 1)]
    [InlineData(false, "I have entered my password", ThreatVerdict.Unknown, 0)]
    [InlineData(true, null, ThreatVerdict.Unknown, 0)]
    [InlineData(true, "Is this real?", ThreatVerdict.Benign, 0)]
    public async Task WordsOfAColleague_AreTold(bool isConfirmed, string? message, ThreatVerdict verdict, int expected)
    {
        await using var channel = new Channel();
        await channel.AddAsync("Reported email: Your plan", c => c with { Verdict = verdict, Reporter = new CaseReporter("Bo <bo@contoso.example>", isConfirmed, message) });

        Assert.Equal(expected, await channel.Service.TellAsync(CancellationToken.None));
        Assert.All(channel.Messages, card => Assert.Contains("I have entered my password", TextsOf(card)));
    }

    [Fact]
    public async Task SameEmailFromFortyPeople_IsOneMessage()
    {
        await using var channel = new Channel();
        for (var i = 0; i < 40; i++)
        {
            await channel.AddAsync("Reported email: Your plan", c => c with { Reporter = new CaseReporter($"p{i} <p{i}@contoso.example>", true, null), ArtifactAnalyses = [EmailFrom("hr@evil.invalid")] });
        }

        Assert.Equal(1, await channel.Service.TellAsync(CancellationToken.None));
        Assert.Contains("in 39 more cases", TextsOf(channel.Messages[0]));

        await channel.AddAsync("Reported email: Your plan", c => c with { ArtifactAnalyses = [EmailFrom("hr@evil.invalid")] });
        Assert.Equal(0, await channel.Service.TellAsync(CancellationToken.None));

        // Several people write something with the same email, and each of them can have entered a password
        foreach (var (name, words) in new[] { ("Di", "Is this real?"), ("Ed", "I have entered my password") })
        {
            await channel.AddAsync("Reported email: Your plan", c => c with { Reporter = new CaseReporter($"{name} <{name}@contoso.example>", true, words), ArtifactAnalyses = [EmailFrom("hr@evil.invalid")] });
        }

        Assert.Equal(1, await channel.Service.TellAsync(CancellationToken.None));
        Assert.Subset(TextsOf(channel.Messages[1]).ToHashSet(), new HashSet<string> { "Is this real?", "I have entered my password" });
        Assert.Contains("Ed <Ed@contoso.example> wrote: ", channel.Messages[1].Replace("\\u003C", "<", StringComparison.Ordinal).Replace("\\u003E", ">", StringComparison.Ordinal), StringComparison.Ordinal);
    }

    /// <summary>A report that comes in every 50 minutes must not keep the channel silent for the whole day.</summary>
    [Fact]
    public async Task CampaignThatGoesOn_IsToldAgainAfterAnHour()
    {
        await using var channel = new Channel();
        channel.Clock.Offset = TimeSpan.FromHours(-20);
        for (var i = 0; i < 24; i++)
        {
            await channel.AddAsync("Reported email: Your plan", c => c with { ArtifactAnalyses = [EmailFrom("hr@evil.invalid")] });
            await channel.Service.TellAsync(CancellationToken.None);
            channel.Clock.Offset += TimeSpan.FromMinutes(50);
        }

        Assert.Equal(12, channel.Messages.Count);
    }

    /// <summary>The sender chooses the subject, and an email without one has the name of the file, which is the same in every report.</summary>
    [Fact]
    public async Task DifferentEmailsWithTheSameSubject_AreToldOneByOne()
    {
        await using var channel = new Channel();
        await channel.AddAsync("Reported email: user-report.eml", c => c with { ArtifactAnalyses = [EmailFrom("a@evil.invalid")] });
        Assert.Equal(1, await channel.Service.TellAsync(CancellationToken.None));

        await channel.AddAsync("Reported email: user-report.eml", c => c with { ArtifactAnalyses = [EmailFrom("b@evil.invalid")] });
        Assert.Equal(1, await channel.Service.TellAsync(CancellationToken.None));
    }

    /// <summary>"Not judged yet" would tell people to wait for something that does not come.</summary>
    [Fact]
    public async Task CaseThatCouldNotBeJudged_SaysWhatIsMissing()
    {
        await using var channel = new Channel();
        await channel.AddAsync("Reported email: Your plan", c => c with
        {
            Verdict = ThreatVerdict.Unknown,
            TriagedAtUtc = c.CreatedAtUtc,
            Reporter = new CaseReporter("Bo <bo@contoso.example>", true, "Is this real?"),
            ArtifactAnalyses = [EmailFrom("hr@evil.invalid") with { Findings = [$"The text is encrypted, so its content {AnalysisGap.Marker}."] }]
        });

        Assert.Equal(1, await channel.Service.TellAsync(CancellationToken.None));

        var texts = TextsOf(channel.Messages[0]);
        Assert.StartsWith("The checks could not decide", texts[0], StringComparison.Ordinal);
        Assert.Contains($"The text is encrypted, so its content {AnalysisGap.Marker}.", texts);
    }

    /// <summary>A link can turn out to be harmful later, and "Not judged yet" was not a warning.</summary>
    [Fact]
    public async Task CaseThatBecomesWorse_IsToldAgain()
    {
        await using var channel = new Channel();
        InvestigationCase Reported(InvestigationCase c, string? words) => c with { Verdict = ThreatVerdict.Unknown, Reporter = new CaseReporter("Bo <bo@contoso.example>", true, words), ArtifactAnalyses = [EmailFrom("hr@evil.invalid")] };
        var id = await channel.AddAsync("Reported email: Your plan", c => Reported(c, "Is this real?"));
        Assert.Equal(1, await channel.Service.TellAsync(CancellationToken.None));

        await channel.Store.UpdateCaseAsync(id, c => c with { Verdict = ThreatVerdict.Malicious });
        Assert.Equal(1, await channel.Service.TellAsync(CancellationToken.None));
        Assert.StartsWith("Malicious", TextsOf(channel.Messages[1])[0], StringComparison.Ordinal);

        await channel.AddAsync("Reported email: Your plan", c => Reported(c, null) with { Verdict = ThreatVerdict.Malicious });
        Assert.Equal(0, await channel.Service.TellAsync(CancellationToken.None));
    }

    /// <summary>Sentinel gives many incidents the same title, and they are about different people.</summary>
    [Fact]
    public async Task IncidentsWithTheSameTitle_AreToldOneByOneAndThenTogether()
    {
        await using var channel = new Channel();
        for (var i = 0; i < 12; i++)
        {
            await channel.AddAsync("A potentially malicious URL click was detected", c => c with { CreatedBy = Automation.SentinelWebhook, Source = "MicrosoftSentinel" });
        }

        Assert.Equal(6, await channel.Service.TellAsync(CancellationToken.None));
        Assert.Equal("7 more dangerous cases have come in, and nobody has them yet.", TextsOf(channel.Messages[5]).First());
        Assert.Equal(0, await channel.Service.TellAsync(CancellationToken.None));
    }

    /// <summary>Cases that are not told of, or were already, must not hide what a colleague has written.</summary>
    [Fact]
    public async Task WordsOfAColleagueBehindManyOtherCases_AreTold()
    {
        await using var channel = new Channel();
        for (var i = 0; i < 205; i++)
        {
            await channel.AddAsync($"{i}", c => i % 2 == 0 ? c with { Verdict = ThreatVerdict.Suspicious, RiskScore = 60 } : c with { RiskScore = 100, NotifiedAtUtc = DateTimeOffset.UtcNow, NotifiedVerdict = ThreatVerdict.Malicious });
        }

        await channel.AddAsync("Reported email: Your plan", c => c with { Verdict = ThreatVerdict.Suspicious, RiskScore = 40, Reporter = new CaseReporter("Bo <bo@contoso.example>", true, "I have entered my password") });

        Assert.Equal(1, await channel.Service.TellAsync(CancellationToken.None));
        Assert.Contains("I have entered my password", TextsOf(channel.Messages[0]));
    }

    /// <summary>Whoever can write to the mailbox for reports could otherwise bury a message below hundreds of others.</summary>
    [Fact]
    public async Task FloodOfDifferentEmails_IsAddedUpAndDoesNotHoldUpAColleague()
    {
        await using var channel = new Channel();
        channel.Clock.Offset = TimeSpan.FromHours(-2);
        for (var round = 0; round < 120; round++)
        {
            await channel.AddAsync($"Reported email: {round}", c => c with { ArtifactAnalyses = [EmailFrom($"a{round}@evil.invalid")] });
            if (round == 100)
            {
                await channel.AddAsync("Reported email: Your plan", c => c with { RiskScore = 1, Reporter = new CaseReporter("Bo <bo@contoso.example>", true, "I have entered my password") });
            }

            await channel.Service.TellAsync(CancellationToken.None);
            if (round == 100)
            {
                Assert.Contains(channel.Messages, m => TextsOf(m).Contains("I have entered my password"));
            }

            channel.Clock.Offset += TimeSpan.FromSeconds(30);
        }

        Assert.InRange(channel.Messages.Count, 21, 27);
        channel.Clock.Offset += TimeSpan.FromMinutes(10);
        await channel.Service.TellAsync(CancellationToken.None);
        Assert.Empty((await channel.Store.QueryCasesAsync(new CaseQuery { UntoldFrom = ThreatVerdict.Malicious })).Cases);
    }

    /// <summary>Teams would show a link in the name of NineLives, and people trust that.</summary>
    [Fact]
    public async Task WordsOfTheSender_AreOnlyText()
    {
        await using var channel = new Channel();
        await channel.AddAsync(
            "Reported email: [Sign in here](https://evil.sbs/a) <at>everyone</at> \u202Egnp.exe\r\n\"}],\"actions\":[] www.evil.sbs/b evil.sbs:8443 login.evil.sbs " + new string('x', 2000),
            c => c with { Reporter = new CaseReporter("Bo [x](https://evil.sbs) <bo@contoso.example>", true, "**Hi** ![a](https://evil.sbs/p.png)\n\n# Big") });

        await channel.Service.TellAsync(CancellationToken.None);

        var card = Assert.Single(channel.Messages);
        using var json = JsonDocument.Parse(card);
        var content = json.RootElement.GetProperty("attachments")[0].GetProperty("content");
        Assert.Equal("https://ninelives.contoso.example", new Uri(Assert.Single(content.GetProperty("actions").EnumerateArray()).GetProperty("url").GetString()!).GetLeftPart(UriPartial.Authority));
        Assert.All(content.GetProperty("body").EnumerateArray(), block => Assert.Equal("RichTextBlock", block.GetProperty("type").GetString()));
        Assert.All(TextsOf(card), text =>
        {
            Assert.DoesNotContain("https://evil", text, StringComparison.Ordinal);
            Assert.DoesNotContain("evil.sbs", text, StringComparison.Ordinal);
            Assert.DoesNotContain("](", text, StringComparison.Ordinal);
            Assert.DoesNotContain('\u202E', text);
            Assert.DoesNotContain('\n', text);
            Assert.InRange(text.Length, 1, 400);
        });
        Assert.InRange(card.Length, 1, 28 * 1024);
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound, "deleted or switched off")]
    [InlineData(HttpStatusCode.TooManyRequests, "Too many messages")]
    [InlineData(HttpStatusCode.BadGateway, "HTTP 502")]
    [InlineData(null, "No connection: Name does not resolve")]
    public async Task OutageOfTeams_DelaysAMessageAndHasOneEntry(HttpStatusCode? status, string expected)
    {
        await using var channel = new Channel();
        var id = await channel.AddAsync("a", c => c);
        await channel.AddAsync("b", c => c);
        channel.Answer = () => status is { } code ? new HttpResponseMessage(code) : throw new HttpRequestException("outer", new IOException("Name does not resolve"));
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(0, await channel.Service.TellAsync(CancellationToken.None));
        }

        var failure = Assert.Single(await channel.EntriesAsync());
        Assert.Equal("Failed", failure.Outcome);
        Assert.Contains(expected, failure.DetailsJson, StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, failure.DetailsJson, StringComparison.Ordinal);
        Assert.Null((await channel.Store.GetCaseAsync(id))!.NotifiedAtUtc);

        channel.Answer = () => new HttpResponseMessage(HttpStatusCode.Accepted);
        Assert.Equal(2, await channel.Service.TellAsync(CancellationToken.None));
    }

    [Fact]
    public async Task MessageThatTeamsRefuses_IsOneOfThoseThatAreOnlyCounted()
    {
        await using var channel = new Channel();
        await channel.AddAsync("bad", c => c with { RiskScore = 100 });
        await channel.AddAsync("good", c => c with { RiskScore = 80 });
        channel.Answer = () => new HttpResponseMessage(channel.Messages[^1].Contains("\"bad\"", StringComparison.Ordinal) ? HttpStatusCode.BadRequest : HttpStatusCode.Accepted);

        Assert.Equal(2, await channel.Service.TellAsync(CancellationToken.None));
        Assert.Equal(0, await channel.Service.TellAsync(CancellationToken.None));
        Assert.Equal("One more dangerous case has come in, and nobody has it yet.", TextsOf(channel.Messages[^1]).Single());
        Assert.Single(await channel.EntriesAsync(), e => e.Outcome == "Failed");
    }

    [Theory]
    [InlineData("", false)]
    [InlineData("http://workflows.test/a", false)]
    [InlineData("workflows.test/a", false)]
    [InlineData(Address, true)]
    public async Task Messages_GoOnlyToAnHttpsAddress(string address, bool expected)
    {
        await using var channel = new Channel(address);
        await channel.AddAsync("a", c => c);

        Assert.Equal(expected ? 1 : 0, await channel.Service.TellAsync(CancellationToken.None));
        Assert.Equal(expected, await channel.Service.SendTestAsync(TestActor.Named("ana@contoso.example"), CancellationToken.None) is null);
    }

    [Theory]
    [InlineData("", null)]
    [InlineData(Address, null)]
    [InlineData("http://workflows.test/a", "is no https address")]
    [InlineData("https://contoso.webhook.office.com/webhookb2/a", "Office 365 connector")]
    public void Start_WarnsAboutAnAddressThatCannotWork(string address, string? expected)
    {
        var findings = StartupConfigurationValidator.Validate(
            new NineLivesSecurityOptions(), new Saml2Options(), new KasmOptions(), new SentinelOptions { PublicPortalBaseUrl = "https://ninelives.contoso.example" }, new DefenderOptions(), new NotificationOptions { WebhookUrl = address });

        var found = findings.Warnings.Where(w => w.Contains("Notifications:", StringComparison.Ordinal)).ToList();
        Assert.Equal(expected is null ? 0 : 1, found.Count);
        Assert.All(found, w => Assert.Contains(expected!, w, StringComparison.Ordinal));
    }

    /// <summary>Also through the real host, whose log would have the address of every request.</summary>
    [Fact]
    public async Task TestMessage_IsForAdministratorsAndKeepsTheAddressSecret()
    {
        var log = new LogText();
        var (messages, status) = (new List<string>(), HttpStatusCode.Accepted);
        await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = "Data Source=:memory:",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Kasm:DryRunMode"] = "true",
                ["Cyberbro:Enabled"] = "false",
                ["Notifications:WebhookUrl"] = Address,
                ["Security:ApiKeys:0:Name"] = "admin",
                ["Security:ApiKeys:0:Secret"] = "nl_admin_key_0123456789abcdef",
                ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.PlatformAdmin,
                ["Security:ApiKeys:1:Name"] = "analyst",
                ["Security:ApiKeys:1:Secret"] = "nl_analyst_key_0123456789abcdef",
                ["Security:ApiKeys:1:Roles:0"] = NineLivesRoles.SocAnalyst
            }));
            builder.ConfigureLogging(logging => logging.AddProvider(log).SetMinimumLevel(LogLevel.Trace));
            builder.ConfigureServices(services => services.AddHttpClient(CaseNotificationService.ClientName).ConfigurePrimaryHttpMessageHandler(() => new Upstream(messages, () => new HttpResponseMessage(status))));
        });

        async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, string key)
        {
            using var request = new HttpRequestMessage(method, path);
            request.Headers.Add("X-Api-Key", key);
            return await factory.CreateClient().SendAsync(request);
        }

        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Post, "/api/v1/system/test-message", "nl_analyst_key_0123456789abcdef")).StatusCode);
        Assert.Empty(messages);
        var sent = await SendAsync(HttpMethod.Post, "/api/v1/system/test-message", "nl_admin_key_0123456789abcdef");
        Assert.Equal(new ConnectionCheck(ConnectionMonitor.Teams, null), await sent.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.ConnectionCheck));
        Assert.Equal(["This is a test. NineLives can write to this channel.", "admin@automation.ninelives.local"], TextsOf(Assert.Single(messages)));

        status = HttpStatusCode.NotFound;
        var refused = await (await SendAsync(HttpMethod.Post, "/api/v1/system/test-message", "nl_admin_key_0123456789abcdef")).Content.ReadAsStringAsync();
        Assert.Contains("HTTP 404", refused, StringComparison.Ordinal);
        var system = await (await SendAsync(HttpMethod.Get, "/api/v1/system", "nl_admin_key_0123456789abcdef")).Content.ReadAsStringAsync();
        Assert.Contains("workflows.test answered HTTP 404.", system, StringComparison.Ordinal);

        var ledger = string.Concat((await factory.Services.GetRequiredService<IAuditAndCaseStore>().GetAuditEntriesAsync(50)).Where(e => e.Action == "notification.test").Select(e => e.Outcome + e.DetailsJson));
        Assert.Contains("workflows.test", ledger, StringComparison.Ordinal);
        Assert.All(new[] { refused, system, ledger, log.ToString() }, text => Assert.DoesNotContain(Secret, text, StringComparison.Ordinal));
    }

    private static StaticArtifactAnalysisResult EmailFrom(string sender) =>
        new StaticArtifactAnalyzer(new IocExtractor()).Analyze("user-report.eml", "a"u8.ToArray()) with { Email = new EmailSummary(sender, null, "Your plan", "dmarc=fail") { Fingerprint = "the same text" } };

    private static List<string> TextsOf(string card)
    {
        using var json = JsonDocument.Parse(card);
        return [.. json.RootElement.GetProperty("attachments")[0].GetProperty("content").GetProperty("body").EnumerateArray().Select(b => b.GetProperty("inlines").EnumerateArray().Last().GetProperty("text").GetString()!)];
    }

    /// <summary>A database in memory and a channel that keeps what it gets.</summary>
    private sealed class Channel : IAsyncDisposable
    {
        private int _count;

        public Channel(string address = Address)
        {
            Options = new NotificationOptions { WebhookUrl = address };
            Service = NewService();
        }

        public NotificationOptions Options { get; }
        public Clock Clock { get; } = new();
        public List<string> Messages { get; } = [];
        public Func<HttpResponseMessage> Answer { get; set; } = () => new HttpResponseMessage(HttpStatusCode.Accepted);
        public CaseNotificationService Service { get; }
        public SqliteAuditAndCaseStore Store { get; } = new(
            Microsoft.Extensions.Options.Options.Create(new StorageOptions { SqliteConnectionString = "Data Source=:memory:", AuditLogExportPath = string.Empty }), new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance);

        public CaseNotificationService NewService() => new(
            Store, new Clients(() => new Upstream(Messages, () => Answer())), Microsoft.Extensions.Options.Options.Create(Options),
            Microsoft.Extensions.Options.Options.Create(new SentinelOptions { PublicPortalBaseUrl = "https://ninelives.contoso.example/" }), Clock, NullLogger<CaseNotificationService>.Instance);

        public async Task<string> AddAsync(string title, Func<InvestigationCase, InvestigationCase> change)
        {
            var now = Clock.GetUtcNow();
            var id = $"NL-TEST-{++_count:D4}";
            var stored = change(new InvestigationCase(
                id, title, "Upload", null, null, null, null, null, "High", CaseStatus.Open, Playbook, now, now, 90, ThreatVerdict.Malicious, string.Empty, [], [], [], null, [], TriagedAtUtc: now));
            await Store.SaveCaseAsync(stored);
            return id;
        }

        public async Task<List<AuditEntry>> EntriesAsync() => [.. (await Store.GetAuditEntriesAsync(50)).Where(e => e.Action.StartsWith("notification.", StringComparison.Ordinal))];

        public ValueTask DisposeAsync() => Store.DisposeAsync();
    }

    private sealed class Clock : TimeProvider
    {
        public TimeSpan Offset { get; set; }
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow + Offset;
    }

    private sealed class Clients(Func<HttpMessageHandler> create) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(create());
    }

    private sealed class Upstream(List<string> messages, Func<HttpResponseMessage> answer) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal((HttpMethod.Post, Address, "application/json"), (request.Method, request.RequestUri!.AbsoluteUri, request.Content!.Headers.ContentType!.MediaType));
            messages.Add(await request.Content.ReadAsStringAsync(cancellationToken));
            return answer();
        }
    }

    private sealed class LogText : ILoggerProvider, ILogger
    {
        private readonly StringBuilder _text = new();

        public ILogger CreateLogger(string categoryName) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Dispose() { }

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (_text)
            {
                _text.AppendLine(formatter(state, exception)).Append(exception);
            }
        }

        public override string ToString()
        {
            lock (_text)
            {
                return _text.ToString();
            }
        }
    }
}
