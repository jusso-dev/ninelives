using System.Net;
using System.Net.Http.Json;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using Xunit;

namespace NineLives.Tests;

/// <summary>
/// The reference says which permission each address needs. Here, keys that have one permission and nothing else try all of them,
/// so a new address without a check, or one with the wrong check, is noticed whoever has written it.
/// </summary>
public sealed partial class PermissionTests
{
    private const string Note = "Something that only readers of cases may see";
    private const string Script = "script-tests-0123456789abcdef-0123456789";

    private static readonly string Reference = File.ReadAllText(Path.Combine(Path.GetDirectoryName(ThisFile())!, "..", "..", "docs-site", "reference", "api.md"));

    [Fact]
    public async Task OnlyAnAuthorisedCaseReadIsAttributedToTheNamedKey()
    {
        using var factory = new ApiFactory();
        using var script = Client(factory, Script);
        using var created = await script.PostAsJsonAsync("/api/v1/cases", new CreateCaseRequest("Restricted", "private text", null, null, false, false), NineLivesJsonContext.Default.CreateCaseRequest);
        var id = (await created.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!.CaseId;
        using var reader = Client(factory, KeyOf(NineLivesPermissions.CasesRead));
        using var other = Client(factory, KeyOf(NineLivesPermissions.AuditRead));
        using var anonymous = factory.CreateClient();
        var path = $"/api/v1/cases/{id}";
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync(path)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await other.GetAsync(path)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await reader.GetAsync(path)).StatusCode);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var read = Assert.Single(await store.GetAuditEntriesAsync(), e => e.Action == "case.read");
        Assert.Equal(("only-cases-read" + Automation.ApiKeyDomain, id, "Success", "{}"),
            (read.Actor, read.ResourceId, read.Outcome, read.DetailsJson));
    }

    [Fact]
    public async Task EveryAddress_NeedsExactlyThePermissionThatTheReferenceNames()
    {
        using var factory = new ApiFactory();
        using var script = Client(factory, Script);
        using var created = await script.PostAsJsonAsync("/api/v1/cases", new CreateCaseRequest("A case", "https://garden-club.invalid/a", null, null, false, false), NineLivesJsonContext.Default.CreateCaseRequest);
        var caseId = (await created.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.InvestigationCase))!.CaseId;
        using var noted = await script.PatchAsJsonAsync($"/api/v1/cases/{caseId}", new UpdateCaseRequest(Comment: Note), NineLivesJsonContext.Default.UpdateCaseRequest);
        using var launched = await script.PostAsJsonAsync("/api/v1/chambers/launch", new LaunchChamberRequest(caseId, null, null), NineLivesJsonContext.Default.LaunchChamberRequest);
        var chamberId = (await launched.Content.ReadFromJsonAsync(NineLivesJsonContext.Default.DetonationChamber))!.ChamberId;
        var documented = DocumentedAddresses();
        var wrong = new List<string>();
        foreach (var permission in NineLivesPermissions.All)
        {
            using var client = Client(factory, KeyOf(permission));
            foreach (var (method, path, needed, requiresAll, humanOnly) in documented)
            {
                using var request = new HttpRequestMessage(new HttpMethod(method), path.Replace("{caseId}", caseId, StringComparison.Ordinal).Replace("{chamberId}", chamberId, StringComparison.Ordinal))
                {
                    // A change that works, because its answer is a case
                    Content = method == "GET" ? null : new StringContent(method == "PATCH" ? """{"comment":"seen"}""" : "{}", Encoding.UTF8, "application/json")
                };
                using var answer = await client.SendAsync(request);
                // A human-only permission must reject every integration key, including one with the named permission.
                var isAllowed = !humanOnly && needed.Contains(permission) && (!requiresAll || needed.Count == 1);
                if (isAllowed == (answer.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized))
                {
                    wrong.Add($"{method} {path} answers {(int)answer.StatusCode} to a key with only {permission}");
                }

                // The ledger has the notes as well, and whoever may read it knows them
                if (permission is not (NineLivesPermissions.CasesRead or NineLivesPermissions.AuditRead or NineLivesPermissions.AuditExport) && (await answer.Content.ReadAsStringAsync()).Contains(Note, StringComparison.Ordinal))
                {
                    wrong.Add($"{method} {path} shows a note of a case to a key with only {permission}");
                }
            }
        }

        Assert.InRange(documented.Count, 45, 80);
        Assert.Empty(wrong);
    }

    [Fact]
    public void EveryAddress_IsInTheReference()
    {
        using var factory = new ApiFactory();
        var documented = AddressWithMethod().Matches(Reference).Select(m => (Method: m.Groups[1].Value, Path: m.Groups[2].Value.Split('?')[0])).ToHashSet();

        // Pages, other names of an address, and what is passed on to the analyser as it is
        string[] others = ["/", "/cases/{caseId}", "/api/auth/", "/analyze", "/results/", "/graph/", "/export/", "/history", "/stats", "/cyberbro", "/about", "/api/is_analysis_complete/", "/api/results/", "/static/", "/saml/slo"];
        var missing = factory.Services.GetServices<EndpointDataSource>().SelectMany(s => s.Endpoints).OfType<RouteEndpoint>()
            .SelectMany(e => (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods ?? []).Select(m => (Method: m, Path: $"/{e.RoutePattern.RawText!.TrimStart('/')}")))
            .Distinct().Where(a => !documented.Contains(a) && !others.Any(o => o == a.Path || (o.Length > 1 && o.EndsWith('/') && a.Path.StartsWith(o, StringComparison.Ordinal)))).ToList();

        Assert.Empty(missing);
    }

    /// <summary>What is behind "or" in brackets is only for some requests. "and" requires every listed permission.</summary>
    private static List<(string Method, string Path, HashSet<string> Needed, bool RequiresAll, bool HumanOnly)> DocumentedAddresses() =>
        [.. Reference.Split('\n').Select(line => line.Split(" | "))
            .Where(cells => cells.Length > 3 && AddressWithMethod().IsMatch(cells[0]) && NineLivesPermissions.All.Any(p => cells[1].Contains($"`{p}`", StringComparison.Ordinal)))
            .Select(cells =>
            {
                var address = AddressWithMethod().Match(cells[0]);
                var needed = cells[1].Split("*(")[0];
                var permissions = NineLivesPermissions.All.Where(p => needed.Contains($"`{p}`", StringComparison.Ordinal)).ToHashSet();
                var requiresAll = permissions.Count > 1 && needed.Contains(" and ", StringComparison.OrdinalIgnoreCase);
                var humanOnly = needed.Contains("and a human session", StringComparison.OrdinalIgnoreCase);
                return (address.Groups[1].Value, address.Groups[2].Value, permissions, requiresAll, humanOnly);
            })];

    [GeneratedRegex("`(GET|POST|PATCH|PUT|DELETE) (/[^` ]*)`")]
    private static partial Regex AddressWithMethod();

    private static string KeyOf(string permission) => $"{permission}-0123456789abcdef-0123456789";

    private static HttpClient Client(ApiFactory factory, string key)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Add("X-Api-Key", key);
        return client;
    }

    private static string ThisFile([CallerFilePath] string path = "") => path;

    private sealed class ApiFactory : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            var settings = new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = "Data Source=:memory:",
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Kasm:DryRunMode"] = "true",
                ["Cyberbro:Enabled"] = "false",
                ["Security:RateLimitRequestsPerMinute"] = "0",
                ["Security:ApiKeys:0:Name"] = "script",
                ["Security:ApiKeys:0:Secret"] = Script,
                ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.PlatformAdmin
            };
            foreach (var (permission, i) in NineLivesPermissions.All.Select((p, i) => (p, i + 1)))
            {
                settings[$"Security:ApiKeys:{i}:Name"] = $"only-{permission.Replace(':', '-')}";
                settings[$"Security:ApiKeys:{i}:Secret"] = KeyOf(permission);
                settings[$"Security:ApiKeys:{i}:Roles:0"] = NineLivesRoles.PlatformAdmin;
                settings[$"Security:ApiKeys:{i}:Permissions:0"] = permission;
            }

            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(settings));
        }
    }
}
