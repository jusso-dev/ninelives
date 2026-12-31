using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Serialization;
using Xunit;

namespace NineLives.Tests;

/// <summary>Lists in the documentation are copies of something in the code, and copies grow old without anybody noticing.</summary>
public sealed partial class DocumentationTests
{
    private static readonly string Root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(ThisFile())!, "..", ".."));

    [Fact]
    public void ProductionInstall_UsesTheReleaseInTheChangelog()
    {
        var version = Regex.Match(Read("CHANGELOG.md"), @"(?m)^## (\d+\.\d+\.\d+) ").Groups[1].Value;
        Assert.NotEmpty(version);
        var guide = Read("docs-site/getting-started/quickstart.md");
        Assert.Contains($"--branch v{version} ", guide, StringComparison.Ordinal);
        Assert.Contains($"oci://ghcr.io/jusso-dev/ninelives:{version} ", guide, StringComparison.Ordinal);
        Assert.Contains($"NINELIVES_VERSION={version}\n", guide.ReplaceLineEndings("\n"), StringComparison.Ordinal);
        Assert.Contains($"NINELIVES_VERSION={version}`", Read("docs-site/getting-started/operations.md"), StringComparison.Ordinal);
        Assert.Contains($"NINELIVES_VERSION={version} ", Read("README.md"), StringComparison.Ordinal);
    }

    [Fact]
    public void EverySetting_IsInTheReference()
    {
        var reference = Read("docs-site/reference/configuration.md");
        var settings = new[]
        {
            typeof(NineLivesSecurityOptions).GetProperties(), typeof(Saml2Options).GetProperties(), typeof(KasmOptions).GetProperties(), typeof(NekoOptions).GetProperties(),
            typeof(CyberbroOptions).GetProperties(), typeof(SentinelOptions).GetProperties(), typeof(DefenderOptions).GetProperties(), typeof(StorageOptions).GetProperties(), typeof(NotificationOptions).GetProperties()
        }.SelectMany(properties => properties).Where(p => p.SetMethod is not null).Select(p => p.Name).ToList();

        Assert.InRange(settings.Count, 80, 200);
        Assert.DoesNotContain(settings, name => !Regex.IsMatch(reference, $"(?<![A-Za-z]){name}(?![A-Za-z])"));
    }

    /// <summary>A client decides by the code whether to try again.</summary>
    [Fact]
    public void EveryErrorCode_IsInTheReference()
    {
        var reference = Read("docs-site/reference/api.md");
        var codes = SourceFiles().SelectMany(file => ErrorCode().Matches(File.ReadAllText(file))).Select(m => m.Groups[1].Value).Distinct().ToList();

        Assert.InRange(codes.Count, 20, 60);
        Assert.DoesNotContain(codes, code => !reference.Contains($"`{code}`", StringComparison.Ordinal));
    }

    [GeneratedRegex("(?:new ErrorResponse\\(|Error: |error = |Status\\d{3}\\w+ => \\()\"([A-Z][A-Za-z]+)\"")]
    private static partial Regex ErrorCode();

    /// <summary>With single sign-on, no script can get the cookie of a browser, so an example with one leads nowhere.</summary>
    [Fact]
    public void EveryExample_SignsInWithSomethingThatAScriptHas()
    {
        var examples = Directory.EnumerateFiles(Path.Combine(Root, "docs-site"), "*.md", SearchOption.AllDirectories).Where(f => !f.Contains("node_modules", StringComparison.Ordinal))
            .SelectMany(file => Example().Matches(File.ReadAllText(file)).Select(m => (Page: Path.GetFileName(file), Code: m.Groups[1].Value)))
            .Where(e => e.Code.Contains("curl", StringComparison.Ordinal) && e.Code.Contains("/api/v1/", StringComparison.Ordinal)).ToList();

        Assert.InRange(examples.Count, 10, 100);
        Assert.All(examples, e => Assert.True(
            new[] { "X-Api-Key: $", "X-NineLives-Signature: $", "-u \"firewall:$" }.Any(way => e.Code.Contains(way, StringComparison.Ordinal)) && !e.Code.Contains("cookies", StringComparison.Ordinal), $"{e.Page}: {e.Code}"));
    }

    [GeneratedRegex(@"```bash\r?\n(.*?)```", RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex Example();

    private static IEnumerable<string> SourceFiles() => Directory.EnumerateFiles(Path.Combine(Root, "src"), "*.cs", SearchOption.AllDirectories)
        .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal));

    /// <summary>NineLives refuses a field that it does not know, so a playbook with one would fail for every incident.</summary>
    [Theory]
    [InlineData("NineLives-AutoTriage-Phishing.json")]
    [InlineData("NineLives-Malware-Detonation.json")]
    public void Playbook_SendsOnlyFieldsThatExist(string template)
    {
        using var document = JsonDocument.Parse(Read($"deploy/sentinel/{template}"));
        var objects = Objects(document.RootElement).Select(o => o.EnumerateObject().Select(p => p.Name).ToHashSet(StringComparer.Ordinal)).ToList();
        var payloads = objects.Where(o => o.Contains("incidentId")).ToList();
        var entities = objects.Where(o => o.Contains("kind") && o.Contains("value")).ToList();

        Assert.NotEmpty(payloads);
        Assert.NotEmpty(entities);
        Assert.All(payloads, names => Assert.Subset(NamesOf(NineLivesJsonContext.Default.SentinelIncidentWebhookPayload), names));
        Assert.All(entities, names => Assert.Subset(NamesOf(NineLivesJsonContext.Default.SentinelEntityDto), names));

        static HashSet<string> NamesOf(JsonTypeInfo type) => type.Properties.Select(p => p.Name).ToHashSet(StringComparer.Ordinal);
        static IEnumerable<JsonElement> Objects(JsonElement element) => element.ValueKind switch
        {
            JsonValueKind.Object => element.EnumerateObject().SelectMany(p => Objects(p.Value)).Prepend(element),
            JsonValueKind.Array => element.EnumerateArray().SelectMany(Objects),
            _ => []
        };
    }

    /// <summary>An auditor writes a check of the ledger from this example.</summary>
    [Fact]
    public void TheExampleOfAnEntry_HasTheHashThatTheServiceComputes()
    {
        var page = Read("docs-site/actions/audit-and-compliance.md");
        var entry = JsonSerializer.Deserialize(JsonExample().Match(page).Groups[1].Value, NineLivesJsonContext.Default.AuditEntry)!;
        var text = TextExample().Match(page).Groups[1].Value.Trim();

        Assert.True(new AuditHashChain().VerifyChain([entry]).IsValid);
        Assert.Equal(entry.EntryHash, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text))));
    }

    [GeneratedRegex("```json\n(\\{\"sequenceId\".*)\n```")]
    private static partial Regex JsonExample();

    [GeneratedRegex("```text\n(1\\|aud_.*)\n```")]
    private static partial Regex TextExample();

    /// <summary>Azure throws away a column that the rule does not know, and reports success.</summary>
    [Fact]
    public void TheAuditTableInAzure_HasTheColumnsOfTheLedger()
    {
        using var template = JsonDocument.Parse(Read("deploy/sentinel/NineLives-Audit-DCR.json"));
        var columns = template.RootElement.GetProperty("variables").GetProperty("AuditColumns").EnumerateArray()
            .ToDictionary(c => c.GetProperty("name").GetString()!, c => c.GetProperty("type").GetString());
        var sent = typeof(SentinelDcrAuditRecord).GetProperties().ToDictionary(
            p => p.GetCustomAttribute<JsonPropertyNameAttribute>()!.Name,
            p => p.PropertyType == typeof(long) ? "long" : p.PropertyType == typeof(DateTimeOffset) ? "datetime" : "string");

        Assert.Equal(sent.OrderBy(c => c.Key, StringComparer.Ordinal), columns.OrderBy(c => c.Key, StringComparer.Ordinal)!);
    }

    /// <summary>Somebody who filters the ledger or writes a rule for it needs to know what can be in there.</summary>
    [Fact]
    public void EveryActionOfTheLedger_IsInTheCatalogue()
    {
        var catalogue = Read("docs-site/actions/audit-and-compliance.md");
        var actions = SourceFiles().SelectMany(file => ActionName().Matches(File.ReadAllText(file))).Select(m => m.Groups[1].Value).Distinct().ToList();

        Assert.InRange(actions.Count, 25, 100);
        Assert.DoesNotContain(actions, action => !catalogue.Contains($"`{action}`", StringComparison.Ordinal));

        // The overview of the console says it in words
        var console = Read("src/NineLives.Api/wwwroot/app.js");
        Assert.DoesNotContain(actions, action => !console.Contains($"\"{action}\": \"", StringComparison.Ordinal));
    }

    [Fact]
    public void NumbersOfPermissions_AreRight()
    {
        var roles = Read("docs-site/roles/index.md");

        Assert.Contains($"**{NineLivesPermissions.All.Count} granular permissions**", roles);
        Assert.All(NineLivesRoles.All, role => Assert.Matches($@"\*\*\[{role}\][^\n]*\| \*\*{NineLivesRbacPolicy.GetRolePermissions(role).Count}\*\* \|", roles));
        Assert.All(NineLivesPermissions.All, permission => Assert.Contains($"'{permission}'", Read("docs-site/.vitepress/theme/components/RolePermissionMatrix.vue")));
    }

    /// <summary>JavaScript silently keeps the last of two functions with the same name.</summary>
    [Fact]
    public void NoFunctionOfTheConsole_IsWrittenTwice()
    {
        var names = Regex.Matches(Read("src/NineLives.Api/wwwroot/app.js"), @"^  (?:async )?function (\w+)", RegexOptions.Multiline).Select(m => m.Groups[1].Value).ToList();

        Assert.InRange(names.Count, 100, 500);
        Assert.Empty(names.GroupBy(name => name).Where(same => same.Count() > 1).Select(same => same.Key));
    }

    [Fact]
    public void EveryRule_IsExplained()
    {
        var page = Read("docs-site/actions/artifact-analysis.md");
        var source = Read("src/NineLives.Core/Services/StaticArtifactAnalyzer.cs") + Read("src/NineLives.Core/Services/StaticArtifactAnalyzer.Email.cs");
        var rules = RuleId().Matches(source).Select(m => m.Value).Distinct().ToList();

        Assert.StartsWith("# ", page);
        Assert.InRange(rules.Count, 40, 100);
        Assert.DoesNotContain(rules, rule => !page.Contains($"| `{rule}` |", StringComparison.Ordinal));
        Assert.Contains($"**{rules.Count(r => r.StartsWith("NL-YARA", StringComparison.Ordinal))} Built-In YARA-Style", page);
    }

    [GeneratedRegex(@"""((?:platform|auth|saml|case|phishing|cyberbro|sample|chamber|audit|sentinel|defender)(?:\.[a-z_]+)+)""", RegexOptions.CultureInvariant)]
    private static partial Regex ActionName();

    [GeneratedRegex("NL-(?:YARA|MAIL)-[0-9]{3}", RegexOptions.CultureInvariant)]
    private static partial Regex RuleId();

    private static string Read(string path) => File.ReadAllText(Path.Combine(Root, path));

    private static string ThisFile([CallerFilePath] string path = "") => path;
}
