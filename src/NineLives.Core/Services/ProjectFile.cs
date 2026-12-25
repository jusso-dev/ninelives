using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;

namespace NineLives.Core.Services;

/// <summary>
/// Reads files of software projects that run commands as soon as someone opens, installs or builds the project. Someone
/// who is sent a project, for example as a task for an interview, looks at the program and not at these.
/// </summary>
internal static partial class ProjectFile
{
    public const string Build = "Build Project (MSBuild)";
    public const string Settings = "Project Settings (JSON)";

    private const int MaxListed = 20;
    private const int MaxShown = 300;
    private const int MaxCommands = 1000;

    // npm and Composer run these without being asked when a project is installed
    private static readonly string[] AtInstallation = ["preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish", "pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "post-autoload-dump", "post-root-package-install", "post-create-project-cmd"];

    // A container is separate from the computer, except for what is run before there is one
    private static readonly string[] OfContainer = ["initializeCommand"];

    private static readonly JsonDocumentOptions Lenient = new() { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip };

    public static bool Is(string type) => type is Build or Settings;

    /// <summary>Returns null for a file that does nothing on its own.</summary>
    /// <param name="extension">In lower case.</param>
    public static string? Detect(string fileName, string extension, ReadOnlySpan<char> beginning) => extension switch
    {
        ".csproj" or ".vbproj" or ".fsproj" or ".vcxproj" or ".proj" or ".props" or ".targets" or ".pubxml" when beginning.StartsWith("<") => Build,
        ".json" when SettingsName().IsMatch(fileName.TrimEnd(' ', '.')) => Settings,

        // MSBuild compiles and runs the program in such a file whatever its name is
        _ when beginning.StartsWith("<") && ProjectRoot().IsMatch(beginning) => Build,
        _ => null
    };

    public static OfficeContents Read(string type, byte[] file, string text, AnalysisBudget budget)
    {
        var commands = new List<string>();
        var listing = new StringBuilder();
        var isWhole = type == Build ? ReadBuild(file, commands, listing, budget) : ReadSettings(text, commands, listing);
        var found = commands.Select(c => c.Trim()).Where(c => c.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        return OfficeContents.None with
        {
            Listing = listing.ToString(),
            Notes = [.. found.Take(1).Select(c => $"The project runs '{Shorten(c)}'{(found.Count > 1 ? $" and {found.Count - 1} more command(s)" : string.Empty)} when it is {(type == Build ? "built" : "opened or installed")}.")],
            Script = string.Join('\n', found),
            Gap = !isWhole ? $"The file is damaged or too long to be read completely, so something in it {AnalysisGap.Marker}."
                : found.Count > 0 ? $"The project runs commands without being asked, so what these do {AnalysisGap.Marker}."
                : null
        };
    }

    private static bool ReadBuild(byte[] file, List<string> commands, StringBuilder listing, AnalysisBudget budget)
    {
        var xml = XmlText.Read(file);
        var path = new List<string>();
        var imports = new List<string>();
        var end = XmlText.ForEach(xml.Text, reader =>
        {
            if (reader.NodeType == XmlNodeType.Element)
            {
                path.RemoveRange(Math.Min(reader.Depth, path.Count), path.Count - Math.Min(reader.Depth, path.Count));
                path.Add(reader.LocalName);
                var name = reader.LocalName;
                while (reader.MoveToNextAttribute())
                {
                    if (Is(name, "Exec") && Is(reader.LocalName, "Command"))
                    {
                        commands.Add(reader.Value);
                    }
                    else if (Is(reader.LocalName, "Project") || Is(reader.LocalName, "AssemblyFile") || Is(reader.LocalName, "Sdk"))
                    {
                        imports.Add(reader.Value);
                    }
                }
            }
            else if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA && path.Exists(name => Event().IsMatch(name)) && !Is(path[^1], "Message"))
            {
                commands.Add(reader.Value);
            }

            return commands.Count >= MaxCommands;
        });

        // What is imported can run commands as well
        NetworkShare.Add(imports, budget.OwnDomains, listing);
        return end == XmlEnd.Whole && xml.IsComplete && commands.Count < MaxCommands;

        static bool Is(string name, string other) => name.Equals(other, StringComparison.OrdinalIgnoreCase);
    }

    private static bool ReadSettings(string text, List<string> commands, StringBuilder listing)
    {
        try
        {
            using var document = JsonDocument.Parse(text.TrimStart('\uFEFF'), Lenient);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return true;
            }

            if (root.TryGetProperty("scripts", out var scripts) && scripts.ValueKind == JsonValueKind.Object)
            {
                // One of them can call another by its name
                var all = scripts.EnumerateObject().DistinctBy(s => s.Name).ToDictionary(s => s.Name, s => Texts(s.Value).ToList(), StringComparer.Ordinal);
                var names = new Queue<string>(all.Keys.Where(AtInstallation.Contains));
                var seen = names.ToHashSet(StringComparer.Ordinal);
                while (names.TryDequeue(out var name))
                {
                    commands.AddRange(all[name]);
                    foreach (var other in all[name].SelectMany(command => OtherScript().Matches(command)).SelectMany(m => new[] { $"pre{m.Groups[1].Value}", m.Groups[1].Value, $"post{m.Groups[1].Value}" }).Where(all.ContainsKey).Where(seen.Add))
                    {
                        names.Enqueue(other);
                    }
                }
            }

            commands.AddRange(root.EnumerateObject().Where(p => OfContainer.Contains(p.Name)).SelectMany(p => Texts(p.Value)));
            foreach (var task in root.TryGetProperty("tasks", out var tasks) && tasks.ValueKind == JsonValueKind.Array ? tasks.EnumerateArray().Where(OpensWithFolder) : [])
            {
                // Each system can have a command of its own
                foreach (var part in task.EnumerateObject().Where(p => p.Name is "windows" or "osx" or "linux" && p.Value.ValueKind == JsonValueKind.Object).Select(p => p.Value).Prepend(task))
                {
                    var command = string.Join(' ', part.EnumerateObject().Where(p => p.Name is "command" or "script" or "args").OrderBy(p => p.Name == "args").SelectMany(p => Texts(p.Value)));
                    commands.Add(command);
                    if (WindowsProgram.IsStartedBy(command) && listing.Length < MaxListed * MaxShown)
                    {
                        listing.Append(WindowsFile.Command).Append(Shorten(command)).Append('\n');
                    }
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>The editor runs such a task when someone opens the folder of the project.</summary>
    private static bool OpensWithFolder(JsonElement task) =>
        task.ValueKind == JsonValueKind.Object && task.TryGetProperty("runOptions", out var options) && options.ValueKind == JsonValueKind.Object &&
        options.TryGetProperty("runOn", out var when) && when.ValueKind == JsonValueKind.String && when.ValueEquals("folderOpen");

    /// <summary>A command is a text, a list of its parts, or a text with a note on how it is quoted.</summary>
    private static IEnumerable<string> Texts(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => [value.GetString()!],
        JsonValueKind.Array => value.EnumerateArray().SelectMany(Texts),
        JsonValueKind.Object => value.TryGetProperty("value", out var quoted) ? Texts(quoted) : value.EnumerateObject().SelectMany(p => Texts(p.Value)),
        _ => []
    };

    private static string Shorten(string value) => ArchiveInspector.Printable(value.Length > MaxShown ? $"{value[..(MaxShown - 1)]}…" : value);

    [GeneratedRegex(@"(?:^|[\\/])(?:package|composer|tasks|devcontainer|\.devcontainer)\.json$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SettingsName();

    [GeneratedRegex(@"(?:\b(?:npm|pnpm|yarn|bun|composer)\s+(?:-\S{1,50}\s+){0,5}(?:run(?:-script)?\s+)?(?:-\S{1,50}\s+){0,5}|(?:^|\s)@)([\w:.-]{1,100})", RegexOptions.CultureInvariant)]
    private static partial Regex OtherScript();

    [GeneratedRegex(@"^(?:<\?xml[^>]{0,200}>\s{0,100})?(?:<!--(?>(?:[^-]|-(?!->))*)-->\s{0,100}){0,20}<Project\b[^>]{0,1000}(?:schemas\.microsoft\.com/developer/msbuild|\bSdk\s*=|\bToolsVersion\s*=)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProjectRoot();

    /// <summary>Elements with commands, and with a program that is compiled and run.</summary>
    [GeneratedRegex(@"^(?:Pre|Post)(?:Build|Link)Event$|^CustomBuildStep$|^Code$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Event();
}
