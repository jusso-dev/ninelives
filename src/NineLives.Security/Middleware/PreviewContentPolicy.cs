using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Security.Middleware;

/// <summary>
/// The threat intelligence pages are third-party code that runs on this origin with the analyst's session, and they show
/// text that attackers wrote. Only the script that their server rendered may run. Script that reaches a page any other
/// way, for example through an indicator that the page inserts as HTML, is blocked by the browser.
/// </summary>
public static partial class PreviewContentPolicy
{
    /// <summary>For everything that is not a page: style sheets, images, data and errors.</summary>
    public static string Default { get; } = Build("'self'");

    /// <summary>Marks the script in a page as trusted and returns the policy that allows exactly that script.</summary>
    public static (string Html, string Policy) Protect(string html)
    {
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(18));
        // The server escapes quotes in data, so a quoted handler in its output is always its own.
        var handlers = InlineHandler().Matches(html)
            .Select(m => WebUtility.HtmlDecode(m.Groups["code"].Value))
            .Distinct(StringComparer.Ordinal)
            .Select(code => $"'sha256-{Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(code)))}'");

        return (
            ScriptTag().Replace(html, $"<script nonce=\"{nonce}\""),
            Build($"'nonce-{nonce}' 'strict-dynamic' 'unsafe-hashes' {string.Join(' ', handlers)}".TrimEnd()));
    }

    private static string Build(string scripts) =>
        "default-src 'self'; " +
        $"script-src {scripts}; " +
        "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://cdn.datatables.net https://unpkg.com; " +
        "img-src 'self' data: https://img.icons8.com https://upload.wikimedia.org https://cdnjs.cloudflare.com; " +
        "font-src 'self' data: https://cdnjs.cloudflare.com; " +
        "connect-src 'self'; " +
        "frame-ancestors 'self'; " +
        "base-uri 'self'; " +
        "form-action 'self'; " +
        "object-src 'none'";

    [GeneratedRegex(@"<script(?=[\s>])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptTag();

    [GeneratedRegex(@"\son[a-z]+\s*=\s*(?:""(?<code>[^""]*)""|'(?<code>[^']*)')", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex InlineHandler();
}
