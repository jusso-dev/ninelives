using System.Buffers.Binary;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Reads a Windows shortcut (.lnk, MS-SHLLINK). It names a program and what to tell it, so it can do anything that a
/// command line can, while it looks like a document. The program is there in several places, which need not agree.
/// </summary>
internal static partial class ShortcutFile
{
    private const int HeaderLength = 76;
    private const int MaxShown = 300;

    [Flags]
    private enum Has
    {
        TargetItems = 1,
        LinkInfo = 2,
        Name = 4,
        RelativePath = 8,
        WorkingDirectory = 0x10,
        Arguments = 0x20,
        Icon = 0x40,
        Unicode = 0x80
    }

    public static OfficeContents Read(byte[] file, AnalysisBudget budget)
    {
        var targets = new List<string>();
        var icons = new List<string>();
        var arguments = string.Empty;
        var machine = string.Empty;
        var hasUnknown = false;
        var rest = 0;
        string? gap = null;
        try
        {
            var flags = (Has)Number(file, 20);
            var at = HeaderLength;
            if (flags.HasFlag(Has.TargetItems))
            {
                var length = Short(file, at);
                ReadItems(file.AsSpan(at + 2, length), targets, ref hasUnknown);
                at += 2 + length;
            }

            if (flags.HasFlag(Has.LinkInfo))
            {
                var length = (int)Number(file, at);
                targets.AddRange(ReadLinkInfo(file.AsSpan(at, length)));
                at += length;
            }

            foreach (var part in new[] { Has.Name, Has.RelativePath, Has.WorkingDirectory, Has.Arguments, Has.Icon }.Where(p => flags.HasFlag(p)))
            {
                var length = Short(file, at) * (flags.HasFlag(Has.Unicode) ? 2 : 1);
                var value = (flags.HasFlag(Has.Unicode) ? Encoding.Unicode : Encoding.Latin1).GetString(file.AsSpan(at + 2, length)).TrimEnd('\0');
                at += 2 + length;
                switch (part)
                {
                    case Has.RelativePath:
                        targets.Add(value);
                        break;
                    case Has.Arguments:
                        arguments = value;
                        break;
                    case Has.Icon:
                        icons.Add(value);
                        break;
                }
            }

            rest = ReadBlocks(file, at, targets, icons, ref machine, ref hasUnknown);
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or IndexOutOfRangeException or OverflowException)
        {
            gap = $"The shortcut is damaged, so what it opens {AnalysisGap.Marker}.";
        }

        targets = [.. targets.Select(t => t.Trim(' ', '\0')).Where(t => t.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)];
        var starts = targets.FirstOrDefault(WindowsProgram.IsInterpreter) ?? targets.FirstOrDefault(t => FullPath().IsMatch(t)) ?? targets.FirstOrDefault() ?? string.Empty;

        // The command line ignores this sign, which breaks up every word that a scanner looks for
        var command = $"{starts} {arguments}".Trim().Replace("^", string.Empty, StringComparison.Ordinal);
        var listing = new StringBuilder();
        if (arguments.Length > 0 && (WindowsProgram.IsInterpreter(starts) || WindowsProgram.IsStartedBy(arguments.Replace("^", string.Empty, StringComparison.Ordinal))))
        {
            listing.Append(WindowsFile.Command).Append(ArchiveInspector.Printable(Shorten(command))).Append('\n');
        }

        var opensShare = NetworkShare.Add(targets.Concat(icons), budget.OwnDomains, listing);

        var notes = new List<string>();
        if (command.Length > 0)
        {
            notes.Add($"The shortcut opens '{ArchiveInspector.Printable(Shorten(command))}'.");
        }

        if (machine.Length > 0)
        {
            notes.Add($"The shortcut was made on a computer with the name '{ArchiveInspector.Printable(machine)}'.");
        }

        gap ??= command.Length == 0 ? $"The shortcut does not name a file, so what it opens {AnalysisGap.Marker}."
            : arguments.Length > 0 || targets.Any(t => ScriptName().IsMatch(t) || StaticArtifactAnalyzer.IsProgramName(t)) ? $"The shortcut starts a program that is not part of it, so what that does {AnalysisGap.Marker}."
            : opensShare ? $"The shortcut opens something on another computer, so what that is {AnalysisGap.Marker}."
            : hasUnknown ? $"A part of the shortcut is in a form that is not known, so what it opens {AnalysisGap.Marker}."
            : null;
        return OfficeContents.None with
        {
            Texts = [Encoding.UTF8.GetBytes(string.Join('\n', [command, .. targets, .. icons]))],
            Listing = listing.ToString(),
            Notes = notes,
            Evasion = rest > 0 ? $"There are {rest:N0} more bytes behind the end of the shortcut, where Windows never writes anything. A command can take a program from there."
                : Blanks().IsMatch(arguments) ? "The shortcut hides its command behind blanks, so that its properties do not show it."
                : null,
            Gap = gap
        };
    }

    /// <summary>The folders and the file as Explorer knows them, one item each.</summary>
    private static void ReadItems(ReadOnlySpan<byte> items, List<string> targets, ref bool hasUnknown)
    {
        const int kindOffset = 2;
        const int shortNameOffset = 14;
        var path = new List<string>();
        for (var at = 0; at + kindOffset < items.Length && Short(items, at) is var length and > kindOffset;)
        {
            var item = items.Slice(at, Math.Min(length, items.Length - at));
            at += length;
            switch (item[kindOffset] & 0x70)
            {
                case 0x10 when item[kindOffset] == 0x1F:
                    // The desktop, or another folder that only Explorer has
                    break;
                case 0x20:
                    path.Add(Text(item[(kindOffset + 1)..]).TrimEnd('\\'));
                    break;
                case 0x30 when item.Length > shortNameOffset:
                    var name = LongName(item);
                    path.Add(name.Length > 0 ? name : (item[kindOffset] & 4) != 0 ? WideText(item[shortNameOffset..]) : Text(item[shortNameOffset..]));
                    break;
                case 0x70 when item[kindOffset] == 0x74 && LongName(item) is { Length: > 0 } inner:
                    // A folder of the user, around an ordinary item
                    path.Add(inner);
                    break;
                case 0x40:
                    path.Add(Text(item[Math.Min(item.Length, 5)..]));
                    break;
                default:
                    // Addresses, control panels and what other programs add. Whatever can be read of them counts.
                    hasUnknown = true;
                    targets.AddRange(ReadableText().Matches(Encoding.Latin1.GetString(item)).Select(m => m.Value));
                    targets.AddRange(ReadableText().Matches(Encoding.Unicode.GetString(item[..(item.Length / 2 * 2)])).Select(m => m.Value));
                    targets.AddRange(ReadableText().Matches(Encoding.Unicode.GetString(item[1..(1 + ((item.Length - 1) / 2 * 2))])).Select(m => m.Value));
                    break;
            }
        }

        targets.Add(string.Join('\\', path.Where(p => p.Length > 0)));
    }

    /// <summary>The long name is in an extension behind the short one. Newer versions of Windows put more in front of it.</summary>
    private static string LongName(ReadOnlySpan<byte> item)
    {
        const int versionOffset = 2;
        const int markOffset = 4;
        var extension = item.IndexOf((ReadOnlySpan<byte>)[4, 0, 0xEF, 0xBE]) - markOffset;
        if (extension < 0)
        {
            return string.Empty;
        }

        var name = extension + Short(item, extension + versionOffset) switch
        {
            >= 9 => 46,
            8 => 42,
            7 => 38,
            _ => 20
        };
        return name < item.Length ? WideText(item[name..]) : string.Empty;
    }

    private static List<string> ReadLinkInfo(ReadOnlySpan<byte> info)
    {
        const int lengthWithUnicode = 0x24;
        const int local = 1;
        const int network = 2;
        var targets = new List<string>();
        var kind = Number(info, 8);
        var hasUnicode = Number(info, 4) >= lengthWithUnicode;
        string At(ReadOnlySpan<byte> data, int offset, bool isUnicode) => Number(data, offset) is var start and > 0 ? isUnicode ? WideText(data[(int)start..]) : Text(data[(int)start..]) : string.Empty;

        // The end of the path is stored on its own
        string[] ends = hasUnicode ? [At(info, 24, false), At(info, 32, true)] : [At(info, 24, false)];
        if ((kind & local) != 0)
        {
            targets.Add(At(info, 16, false) + ends[0]);
            targets.Add(hasUnicode ? At(info, 28, true) + ends[^1] : string.Empty);
        }

        if ((kind & network) != 0)
        {
            var share = info[(int)Number(info, 20)..];
            var path = $"{At(share, 8, false)}\\{ends[^1]}";
            if ((kind & local) == 0 || NetworkShare.IsExternal(path, []))
            {
                targets.Add(path);
            }
        }

        return targets;
    }

    /// <summary>Reads the additional data, and returns how much is behind it.</summary>
    private static int ReadBlocks(byte[] file, int at, List<string> targets, List<string> icons, ref string machine, ref bool hasUnknown)
    {
        const int minimum = 8;
        const uint environment = 0xA0000001;
        const uint iconEnvironment = 0xA0000007;
        const uint tracker = 0xA0000003;
        const uint otherItems = 0xA000000C;
        const uint firstKnown = 0xA0000001;
        const uint lastKnown = 0xA000000C;
        const int ansiLength = 260;
        while (at + 4 <= file.Length && Number(file, at) is >= minimum and var length)
        {
            var block = file.AsSpan(at, (int)length);
            var signature = Number(block, 4);
            if (signature is environment or iconEnvironment)
            {
                var paths = signature == environment ? targets : icons;
                paths.Add(Text(block[minimum..]));
                paths.Add(block.Length > minimum + ansiLength ? WideText(block[(minimum + ansiLength)..]) : string.Empty);
            }
            else if (signature == tracker && block.Length > 32)
            {
                machine = Text(block.Slice(16, 16));
            }

            else if (signature == otherItems)
            {
                // Newer versions of Windows go by these
                ReadItems(block[minimum..], targets, ref hasUnknown);
            }

            hasUnknown |= signature is < firstKnown or > lastKnown;
            at += (int)length;
        }

        // The end is marked with a number that is too small for a block
        var rest = file.AsSpan(Math.Min(file.Length, at + 4)).Trim((byte)0);
        return rest.Length;
    }

    private static string Shorten(string value)
    {
        var text = Whitespace().Replace(value, " ");
        return text.Length > MaxShown ? $"{text[..MaxShown]}…" : text;
    }

    private static int Short(ReadOnlySpan<byte> data, int at) => BinaryPrimitives.ReadUInt16LittleEndian(data[at..]);

    private static uint Number(ReadOnlySpan<byte> data, int at) => BinaryPrimitives.ReadUInt32LittleEndian(data[at..]);

    private static string Text(ReadOnlySpan<byte> data) => Encoding.Latin1.GetString(data[..(data.IndexOf((byte)0) is var end and >= 0 ? end : data.Length)]);

    private static string WideText(ReadOnlySpan<byte> data)
    {
        var text = Encoding.Unicode.GetString(data[..(data.Length / 2 * 2)]);
        return text.IndexOf('\0', StringComparison.Ordinal) is var end and >= 0 ? text[..end] : text;
    }

    [GeneratedRegex(@"[ -~\u00A0-\u024F]{4,}", RegexOptions.CultureInvariant)]
    private static partial Regex ReadableText();

    [GeneratedRegex(@"\.(?:exe|py|pyw|pyz|jar|msc|cpl|dll)[ .]*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptName();

    /// <summary>Room for a few options. Whoever writes more blanks than that wants the rest to be out of sight.</summary>
    [GeneratedRegex(@"\s{60}", RegexOptions.CultureInvariant)]
    private static partial Regex Blanks();

    [GeneratedRegex(@"^(?:[A-Za-z]:|%|\\\\)", RegexOptions.CultureInvariant)]
    private static partial Regex FullPath();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex Whitespace();
}
