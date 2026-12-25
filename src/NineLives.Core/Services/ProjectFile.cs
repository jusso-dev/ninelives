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

    // npm runs these without being asked when a project is installed
    private static readonly string[] AtInstallation = ["preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish", "dependencies", "predependencies", "postdependencies", "pnpm:devPreinstall"];

    private static readonly string[] Dependencies = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides", "resolutions", "pnpm"];

    // A container is separate from the computer, except for what is run before there is one
    private static readonly string[] OfContainer = ["initializeCommand"];

    private static readonly JsonDocumentOptions Lenient = new() { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip };

    public static bool Is(string type) => type is Build or Settings;

    /// <summary>Returns null for a file that does nothing on its own. The programs go by the name, whatever a file begins with.</summary>
    /// <param name="extension">In lower case.</param>
    public static string? Detect(string fileName, string extension) => extension switch
    {
        ".csproj" or ".vbproj" or ".fsproj" or ".vcxproj" or ".sqlproj" or ".wixproj" or ".proj" or ".props" or ".targets" or ".pubxml" => Build,
        ".code-workspace" => Settings,
        ".json" when SettingsName().IsMatch(fileName.TrimEnd(' ', '.')) => Settings,
        _ => null
    };

    /// <summary>True for the beginning of a project, which MSBuild runs whatever its name is.</summary>
    /// <param name="root">The name of the first element.</param>
    /// <param name="child">The name of one inside it.</param>
    public static bool IsBuild(string root, string child) => root == "Project" &&
        child is "PropertyGroup" or "ItemGroup" or "ItemDefinitionGroup" or "Target" or "UsingTask" or "Import" or "ImportGroup" or "Choose" or "Sdk";

    public static OfficeContents Read(string type, string fileName, byte[] file, string text, AnalysisBudget budget)
    {
        var found = new Commands();
        var isWhole = type == Build ? ReadBuild(file, found, budget) : ReadSettings(fileName, text, found);
        var commands = found.Texts.Select(c => c.Trim()).Where(c => c.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        var when = type == Build ? "built" : "opened or installed";
        return OfficeContents.None with
        {
            Listing = found.Listing.ToString(),
            Notes =
            [
                .. commands.Take(1).Select(c => $"The project runs '{Shorten(c)}'{(commands.Count > 1 ? $" and {commands.Count - 1} more command(s)" : string.Empty)} when it is {when}."),
                .. found.Others.Distinct(StringComparer.Ordinal).Take(MaxListed).Select(o => $"The project uses '{Shorten(o)}' when it is {when}.")
            ],
            Script = string.Join('\n', commands),
            Gap = !isWhole ? $"The file is damaged or too long to be read completely, so something in it {AnalysisGap.Marker}."
                : commands.Count > 0 ? $"The project runs commands without being asked, so what these do {AnalysisGap.Marker}."
                : found.Others.Count > 0 ? $"The project uses a program that is not part of the file, so what that does {AnalysisGap.Marker}."
                : null
        };
    }

    private sealed class Commands
    {
        public List<string> Texts { get; } = [];

        /// <summary>Programs that are somewhere else and run without a command.</summary>
        public List<string> Others { get; } = [];

        public StringBuilder Listing { get; } = new();

        public bool IsFull => Texts.Count >= MaxCommands || Others.Count >= MaxCommands;
    }

    private static bool ReadBuild(byte[] file, Commands found, AnalysisBudget budget)
    {
        var xml = XmlText.Read(file);

        // For each open element its name, and whether it is inside one with commands
        var path = new List<(string Name, bool IsEvent)>();
        var imports = new List<string>();
        var end = XmlText.ForEach(xml.Text, reader =>
        {
            if (reader.NodeType == XmlNodeType.Element)
            {
                var name = reader.LocalName;
                path.RemoveRange(Math.Min(reader.Depth, path.Count), path.Count - Math.Min(reader.Depth, path.Count));
                path.Add((name, Event().IsMatch(name) || (path.Count > 0 && path[^1].IsEvent)));
                var attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                while (reader.MoveToNextAttribute())
                {
                    attributes[reader.LocalName] = reader.Value;
                }

                // Most elements can be written as an attribute, too
                if ((Is(name, "Exec") || Event().IsMatch(name)) && attributes.TryGetValue("Command", out var command))
                {
                    found.Texts.Add(command);
                }

                found.Texts.AddRange(attributes.Where(a => Line().IsMatch(a.Key)).Select(a => a.Value));

                // MSBuild loads the program for a step from a file, or compiles it
                found.Others.AddRange(Is(name, "UsingTask") ? attributes.Where(a => Is(a.Key, "AssemblyFile") || Is(a.Key, "TaskFactory")).Select(a => a.Value) : Is(name, "Code") ? attributes.Where(a => Is(a.Key, "Source")).Select(a => a.Value) : []);
                imports.AddRange(attributes.Where(a => Is(a.Key, "Project") || Is(a.Key, "AssemblyFile") || Is(a.Key, "Source")).Select(a => a.Value));
            }
            else if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA && path.Count > 0 && (Event().IsMatch(path[^1].Name) || Line().IsMatch(path[^1].Name) || (path[^1].IsEvent && Is(path[^1].Name, "Command"))))
            {
                found.Texts.Add(reader.Value);
            }
            else if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA && path.Count > 0 && Tool().IsMatch(path[^1].Name))
            {
                found.Others.Add(reader.Value);
            }

            return found.IsFull;
        });

        // What is imported can run commands as well
        NetworkShare.Add(imports, budget.OwnDomains, found.Listing);
        return end == XmlEnd.Whole && xml.IsComplete && !found.IsFull;

        static bool Is(string name, string other) => name.Equals(other, StringComparison.OrdinalIgnoreCase);
    }

    private static bool ReadSettings(string fileName, string text, Commands found)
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
                ReadScripts(scripts, isComposer: ComposerName().IsMatch(fileName), found);
            }

            found.Others.AddRange(root.EnumerateObject().Where(p => Dependencies.Contains(p.Name) && p.Value.ValueKind == JsonValueKind.Object)
                .SelectMany(p => p.Value.EnumerateObject()).SelectMany(p => Texts(p.Value)).Where(v => Elsewhere().IsMatch(v)).Take(MaxCommands));
            if (ComposerName().IsMatch(fileName) && root.TryGetProperty("repositories", out var repositories))
            {
                found.Others.AddRange(Texts(repositories).Where(v => Elsewhere().IsMatch(v)).Take(MaxCommands));
            }

            found.Texts.AddRange(root.EnumerateObject().Where(p => OfContainer.Contains(p.Name)).SelectMany(p => Texts(p.Value)));

            // A workspace has the same settings one level further in
            ReadTasks(root, found);
            if (root.TryGetProperty("tasks", out var inside) && inside.ValueKind == JsonValueKind.Object)
            {
                ReadTasks(inside, found);
            }

            return !found.IsFull;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return false;
        }
    }

    private static void ReadScripts(JsonElement scripts, bool isComposer, Commands found)
    {
        // Of two with the same name, the last one counts. One of them can call another.
        var all = scripts.EnumerateObject().GroupBy(s => s.Name).ToDictionary(s => s.Key, s => Texts(s.Last().Value).ToList(), StringComparer.Ordinal);
        var names = new Queue<string>(all.Keys.Where(name => isComposer ? ComposerEvent().IsMatch(name) : AtInstallation.Contains(name)));
        var seen = names.ToHashSet(StringComparer.Ordinal);
        while (names.TryDequeue(out var name) && !found.IsFull)
        {
            found.Texts.AddRange(all[name]);
            foreach (var other in all[name].SelectMany(command => OtherScript().Matches(command)).SelectMany(m => new[] { $"pre{m.Groups[1].Value}", m.Groups[1].Value, $"post{m.Groups[1].Value}" }).Where(all.ContainsKey).Where(seen.Add))
            {
                names.Enqueue(other);
            }
        }
    }

    /// <summary>The editor runs some tasks when someone opens the folder of the project, together with those that they need.</summary>
    private static void ReadTasks(JsonElement settings, Commands found)
    {
        var tasks = settings.TryGetProperty("tasks", out var list) && list.ValueKind == JsonValueKind.Array ? list.EnumerateArray().Where(t => t.ValueKind == JsonValueKind.Object).ToList() : [];
        var names = tasks.SelectMany((task, i) => NamesOf(task).Select(name => (Name: name, Number: i))).ToLookup(t => t.Name, t => t.Number, StringComparer.Ordinal);
        var next = new Queue<int>(Enumerable.Range(0, tasks.Count).Where(i => PartsOf(tasks[i]).Any(RunsByItself)));
        var seen = next.ToHashSet();
        if (next.Count > 0)
        {
            // A task without a command of its own runs the one of the whole file
            Add(settings);
        }

        while (next.TryDequeue(out var number) && !found.IsFull)
        {
            found.Others.Add(NamesOf(tasks[number]).FirstOrDefault() ?? "a task without a name");
            Add(tasks[number]);
            foreach (var other in PartsOf(tasks[number]).Where(p => p.TryGetProperty("dependsOn", out _)).SelectMany(p => Texts(p.GetProperty("dependsOn"))).Distinct(StringComparer.Ordinal).SelectMany(name => names[name]).Where(seen.Add))
            {
                next.Enqueue(other);
            }
        }

        void Add(JsonElement task)
        {
            foreach (var part in PartsOf(task))
            {
                var shell = part.TryGetProperty("options", out var options) && options.ValueKind == JsonValueKind.Object && options.TryGetProperty("shell", out var own) ? Texts(own) : [];
                var command = string.Join(' ', [.. shell, .. part.EnumerateObject().Where(p => p.Name is "command" or "script" or "args").OrderBy(p => p.Name == "args").SelectMany(p => Texts(p.Value))]);
                found.Texts.Add(command);
                if (WindowsProgram.IsStartedBy(command) && found.Listing.Length < MaxListed * MaxShown)
                {
                    found.Listing.Append(WindowsFile.Command).Append(Shorten(command)).Append('\n');
                }
            }
        }

        // Each system can have settings of its own
        static IEnumerable<JsonElement> PartsOf(JsonElement task) => task.EnumerateObject().Where(p => p.Name is "windows" or "osx" or "linux" && p.Value.ValueKind == JsonValueKind.Object).Select(p => p.Value).Prepend(task);

        static IEnumerable<string> NamesOf(JsonElement task) => task.EnumerateObject().Where(p => p.Name is "label" or "taskName" && p.Value.ValueKind == JsonValueKind.String).Select(p => p.Value.GetString()!);

        static bool RunsByItself(JsonElement task) => task.TryGetProperty("runOptions", out var options) && options.ValueKind == JsonValueKind.Object &&
            options.TryGetProperty("runOn", out var when) && when.ValueKind == JsonValueKind.String && !string.Equals(when.GetString(), "default", StringComparison.OrdinalIgnoreCase);
    }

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

    [GeneratedRegex(@"(?:^|[\\/])composer\.json$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ComposerName();

    /// <summary>Events of Composer. Names with these beginnings are never commands that someone types.</summary>
    [GeneratedRegex(@"^(?:(?:pre|post)-[a-z-]{1,50}|init|command)$", RegexOptions.CultureInvariant)]
    private static partial Regex ComposerEvent();

    /// <summary>A package that does not come from the registry.</summary>
    [GeneratedRegex(@"^\s*(?:https?:|ssh:|git(?:\+[a-z]{1,10})?:|[\w.-]{1,50}@[\w.-]{1,200}:|(?:github|gitlab|bitbucket|gist|sourcehut):|~?[\w.-]{1,100}/[\w.-]{1,100}(?:#|$))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Elsewhere();

    /// <summary>Elements with commands, and with a program that is compiled and run.</summary>
    [GeneratedRegex(@"^(?:Pre|Post)(?:Build|Link)Event$|^CustomBuild(?:Step)?$|^Code$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Event();

    /// <summary>The compiler and other tools can be replaced by any program.</summary>
    [GeneratedRegex(@"^\w{1,40}Tool(?:Exe|Path)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Tool();

    /// <summary>Settings that are a command as a whole.</summary>
    [GeneratedRegex(@"^NMake\w{0,30}CommandLine$|^(?:Pre|Post)BuildEventCommand$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Line();
}
