using System.Globalization;
using System.IO.Compression;
using System.Net.Http.Headers;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// Reads what a link leads to: a page, or a file that the browser would save. What could not be read is said, because a
/// phishing site decides itself what it sends to whom.
/// </summary>
internal sealed class AnswerReader(IStaticArtifactAnalyzer? analyzer)
{
    private const int MaxPageBytes = 4 * 1024 * 1024;
    private const int MaxFileBytes = 10 * 1024 * 1024;
    private const int MaxFindingsOfFile = 6;

    // Files are held in memory while they are analysed, and an incident can have ten links
    private static readonly SemaphoreSlim FileSlots = new(2);

    /// <summary>Returns null for something that is only shown, such as a picture.</summary>
    /// <param name="timeout">Also covers the time that the site takes.</param>
    public async Task<PageEvidence?> ReadAsync(HttpResponseMessage response, Uri address, CancellationToken timeout, CancellationToken caller)
    {
        if (!response.IsSuccessStatusCode)
        {
            // Kits answer like this to anyone who does not look like a victim, and sites that were taken down do too
            return Gap($"The site answered with HTTP {(int)response.StatusCode}, so the page that a visitor sees");
        }

        var type = response.Content.Headers.ContentType;
        var kind = KindOf(type?.MediaType, response.Content.Headers.ContentDisposition);
        if (kind == Kind.Shown)
        {
            return null;
        }

        if (kind == Kind.Page)
        {
            var (page, problem) = await ReadBodyAsync(response, MaxPageBytes, timeout, caller).ConfigureAwait(false);
            if (page.Length == 0)
            {
                return Gap(problem ?? "The site sent an empty page, so what a visitor sees");
            }

            var evidence = PageInspector.Inspect(EmailParser.EncodingOf(type?.CharSet?.Trim('"')).GetString(page), address);
            return problem is null ? evidence : evidence with { Findings = [.. evidence.Findings, $"{problem} {AnalysisGap.Marker}."] };
        }

        return await ReadFileAsync(response, address, timeout, caller).ConfigureAwait(false);
    }

    private async Task<PageEvidence> ReadFileAsync(HttpResponseMessage response, Uri address, CancellationToken timeout, CancellationToken caller)
    {
        var name = NameOf(response.Content.Headers.ContentDisposition, address);
        if (analyzer is null)
        {
            return Gap($"The link downloads {name}, which was not analysed, so something in it");
        }

        try
        {
            await FileSlots.WaitAsync(timeout).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!caller.IsCancellationRequested)
        {
            return Gap($"The link downloads {name}, and there was no time to analyse it, so something in it");
        }

        try
        {
            var (file, problem) = await ReadBodyAsync(response, MaxFileBytes, timeout, caller).ConfigureAwait(false);
            if (problem is not null)
            {
                // The beginning alone would get a hash that nobody knows
                return Gap($"The link downloads {name}. {problem}");
            }

            StaticArtifactAnalysisResult result;
            try
            {
                result = await analyzer.AnalyzeInTurnAsync(name, file, timeout).ConfigureAwait(false) with { ContainedIn = address.AbsoluteUri };
            }
            catch (OperationCanceledException) when (!caller.IsCancellationRequested)
            {
                return Gap($"The link downloads {name}, and there was no time to analyse it, so something in it");
            }

            var size = string.Create(CultureInfo.InvariantCulture, $"{Math.Max(1, file.Length / 1024):N0} KB");
            return new PageEvidence(
                result.RiskScore,
                [$"The link downloads {result.FileName} ({result.DetectedFileType}, {size}): {result.Verdict}, risk {result.RiskScore}/100.", .. result.Findings.Take(MaxFindingsOfFile), .. result.Findings.Skip(MaxFindingsOfFile).Where(AnalysisGap.IsIn)],
                RefreshTarget: null,
                result);
        }
        finally
        {
            FileSlots.Release();
        }
    }

    private static PageEvidence Gap(string reason) => new(0, [$"{reason} {AnalysisGap.Marker}."], null);

    private enum Kind
    {
        Page,
        File,

        /// <summary>Pictures, plain text and data, which a browser displays without running anything.</summary>
        Shown
    }

    private static Kind KindOf(string? mediaType, ContentDispositionHeaderValue? disposition)
    {
        if (string.Equals(disposition?.DispositionType, "attachment", StringComparison.OrdinalIgnoreCase))
        {
            return Kind.File;
        }

        // A browser guesses when the type is missing, and most of the time it is a page
        return mediaType?.ToLowerInvariant() switch
        {
            null or "text/html" or "application/xhtml+xml" or "image/svg+xml" or "text/xml" or "application/xml" => Kind.Page,
            "application/json" or "application/javascript" or "application/x-javascript" => Kind.Shown,
            var other when other.StartsWith("text/", StringComparison.Ordinal) || other.StartsWith("image/", StringComparison.Ordinal) ||
                           other.StartsWith("audio/", StringComparison.Ordinal) || other.StartsWith("video/", StringComparison.Ordinal) ||
                           other.StartsWith("font/", StringComparison.Ordinal) => Kind.Shown,
            _ => Kind.File
        };
    }

    private static string NameOf(ContentDispositionHeaderValue? disposition, Uri address)
    {
        const int maxLength = 120;
        var name = Path.GetFileName((disposition?.FileNameStar ?? disposition?.FileName)?.Trim('"').Replace('\\', '/'));
        if (string.IsNullOrWhiteSpace(name))
        {
            name = Uri.UnescapeDataString(Path.GetFileName(address.AbsolutePath));
        }

        name = string.Concat(name.Where(EmailParser.IsVisible));
        return name.Length == 0 ? "download" : name.Length > maxLength ? name[^maxLength..] : name;
    }

    /// <returns>What arrived, and why it is not everything.</returns>
    private static async Task<(byte[] Content, string? Problem)> ReadBodyAsync(HttpResponseMessage response, int limit, CancellationToken timeout, CancellationToken caller)
    {
        using var content = new MemoryStream();
        try
        {
            var body = await response.Content.ReadAsStreamAsync(timeout).ConfigureAwait(false);
            await using var decoded = Decompress(body, response.Content.Headers.ContentEncoding);
            if (decoded is null)
            {
                return ([], $"The site compressed its answer in an unknown way ({string.Join(", ", response.Content.Headers.ContentEncoding)}), so what a visitor sees");
            }

            var buffer = new byte[32 * 1024];
            int read;
            while ((read = await decoded.ReadAsync(buffer, timeout).ConfigureAwait(false)) > 0)
            {
                if (content.Length + read > limit)
                {
                    content.Write(buffer, 0, (int)(limit - content.Length));
                    return (content.ToArray(), $"Only the first {limit >> 20} MB were read, so something behind them");
                }

                content.Write(buffer, 0, read);
            }

            return (content.ToArray(), null);
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or InvalidDataException or OperationCanceledException && !caller.IsCancellationRequested)
        {
            return (content.ToArray(), "The answer broke off or took too long, so the rest of it");
        }
    }

    /// <summary>
    /// A server can compress its answer without being asked to, and a browser reads it all the same. Returns null for a
    /// method that is not known.
    /// </summary>
    private static Stream? Decompress(Stream body, ICollection<string> encodings)
    {
        foreach (var encoding in encodings.Reverse())
        {
            switch (encoding.Trim().ToLowerInvariant())
            {
                case "gzip" or "x-gzip":
                    body = new GZipStream(body, CompressionMode.Decompress);
                    break;
                case "br":
                    body = new BrotliStream(body, CompressionMode.Decompress);
                    break;
                case "deflate":
                    body = new ZLibStream(body, CompressionMode.Decompress);
                    break;
                case "identity" or "":
                    break;
                default:
                    body.Dispose();
                    return null;
            }
        }

        return body;
    }
}
