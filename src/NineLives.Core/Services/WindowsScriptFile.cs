using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Reads script files in XML (.wsf, .wsc and .sct). With a declaration in front, letters in their scripts can be numbers or
/// abbreviations. Without one, Windows takes the scripts as they are.
/// </summary>
internal static partial class WindowsScriptFile
{
    /// <param name="text">The same as text.</param>
    public static OfficeContents Read(byte[] file, string text)
    {
        var xml = XmlText.Read(file);
        var script = $"{text}\n{PageXml.Plain(xml.Text).Page}";
        var others = ScriptSource().Matches(script).Select(m => m.Groups["address"].Value).Where(a => a.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var listing = new StringBuilder();
        foreach (var share in others.Where(a => NetworkShare.IsShare(a)))
        {
            listing.Append(OfficeText.LoadedAddress).Append(ArchiveInspector.Printable(share)).Append('\n');
        }

        return OfficeContents.None with
        {
            Script = script,
            Listing = listing.ToString(),
            Gap = others.Count > 0 ? $"The file runs a script that is not in it ('{ArchiveInspector.Printable(others[0].Length > 200 ? others[0][..200] : others[0])}'), so what that does {AnalysisGap.Marker}."
                : !xml.IsComplete ? $"The file defines parts of itself in a way that is not read, so something in it {AnalysisGap.Marker}."
                : null
        };
    }

    [GeneratedRegex(@"<(?:\w{1,40}:)?script\b(?:[^<>""']|""[^""<]*""|'[^'<]*')*?\bsrc\s*=\s*(?:""(?<address>[^""]{0,2000})|'(?<address>[^']{0,2000})|(?<address>[^\s""'>]{1,2000}))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptSource();
}
