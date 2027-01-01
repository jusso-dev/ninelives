using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// Reads what a link leads to: a page, or a file that the browser would save. What could not be read is said, because a
/// phishing site decides itself what it sends to whom, and what it calls it.
/// </summary>
internal sealed partial class AnswerReader(IStaticArtifactAnalyzer? analyzer, IReadOnlyCollection<string>? ownDomains = null)
{
    private const int MaxPageBytes = 4 * 1024 * 1024;
    private const int MaxFileBytes = 10 * 1024 * 1024;
    private const int MaxFindingsOfFile = 6;
    private const int ProbeLength = 1024;

    // Each one adds a layer that calls the next, so thousands of them would overflow the stack
    private const int MaxEncodings = 3;

    // Files are held in memory while they are analysed, and an incident can have ten links
    private static readonly SemaphoreSlim FileSlots = new(2);

    /// <summary>Returns null for something that is only shown, such as a picture.</summary>
    /// <param name="timeout">Also covers the time that the site takes.</param>
    public async Task<PageEvidence?> ReadAsync(HttpResponseMessage response, Uri address, CancellationToken timeout, CancellationToken caller)
    {
        var evidence = await ReadContentAsync(response, address, timeout, caller).ConfigureAwait(false);

        // Works like the tag in a page, and with every kind of answer
        if (!response.Headers.TryGetValues("Refresh", out var refresh) || PageInspector.ReadRefresh(string.Join(", ", refresh)) is not { } next)
        {
            return evidence;
        }

        evidence ??= new PageEvidence(0, [], null);
        return !next.IsSlow ? evidence with { RefreshTarget = next.Target }
            // It is not known here how much there is to read meanwhile
            : Uri.TryCreate(address, next.Target, out var later) && PhishingInspector.GetRegistrableDomain(later.SafeHost()) != PhishingInspector.GetRegistrableDomain(address.SafeHost())
                ? evidence with { Findings = [.. evidence.Findings, $"The server sends its visitor on to '{ArchiveInspector.Printable(later.SafeHost())}' after a while, so what a visitor sees {AnalysisGap.Marker}."] }
                : evidence;
    }

    private async Task<PageEvidence?> ReadContentAsync(HttpResponseMessage response, Uri address, CancellationToken timeout, CancellationToken caller)
    {
        var type = response.Content.Headers.ContentType;
        if (!response.IsSuccessStatusCode)
        {
            // Kits answer like this to anyone who does not look like a victim, and sites that were taken down do too
            var gap = Gap($"The site answered with HTTP {(int)response.StatusCode}, so the page that a visitor sees");
            return KindOf(type?.MediaType) == Kind.Page && await ReadErrorPageAsync(response, address, timeout, caller).ConfigureAwait(false) is { } shown
                ? shown with { NoteIfLast = null, Findings = [.. shown.Findings, .. gap.Findings] }
                : gap;
        }

        var disposition = response.Content.Headers.TryGetValues("Content-Disposition", out var values) ? string.Join("; ", values) : string.Empty;
        var kind = disposition.TrimStart().StartsWith("attachment", StringComparison.OrdinalIgnoreCase) ? Kind.File : KindOf(type?.MediaType);
        await using var body = new Body(response, timeout, caller);

        // The type is what the site says about it. A program stays one when it is called a text.
        var probe = await body.ReadUpToAsync(ProbeLength).ConfigureAwait(false);
        kind = StaticArtifactAnalyzer.StartsLikeAFile(probe) ? Kind.File : kind;
        switch (kind)
        {
            case Kind.Shown:
                return null;

            case Kind.Page:
                var page = await body.ReadUpToAsync(MaxPageBytes).ConfigureAwait(false);
                if (page.Length == 0)
                {
                    return Gap(body.Problem ?? "The site sent an empty page, so what a visitor sees");
                }

                PageEvidence evidence;
                try
                {
                    evidence = PageInspector.Inspect(Decode(page, type?.CharSet), address, ownDomains);
                }
                catch (Exception ex) when (ex is RegexMatchTimeoutException or OutOfMemoryException)
                {
                    // The page is made by an attacker, who must not be able to end the inspection with it
                    return Gap("The page could not be read to its end, so what a visitor sees");
                }

                return body.Problem is null ? evidence : evidence with { Findings = [.. evidence.Findings, $"{body.Problem} {AnalysisGap.Marker}."] };

            default:
                return await ReadFileAsync(body, NameOf(disposition, address), address, timeout, caller).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// A browser shows what comes with an error like any other page, and some kits send their sign-in page like that, because
    /// scanners stop there. Null when it has nothing to say: the ordinary page about an error is no evidence.
    /// </summary>
    private async Task<PageEvidence?> ReadErrorPageAsync(HttpResponseMessage response, Uri address, CancellationToken timeout, CancellationToken caller)
    {
        try
        {
            await using var body = new Body(response, timeout, caller);
            var page = await body.ReadUpToAsync(MaxPageBytes).ConfigureAwait(false);
            return page.Length > 0 && PageInspector.Inspect(Decode(page, response.Content.Headers.ContentType?.CharSet), address, ownDomains) is { } evidence && (evidence.Score > 0 || evidence.RefreshTarget is not null) ? evidence : null;
        }
        catch (Exception ex) when (ex is RegexMatchTimeoutException or OutOfMemoryException or HttpRequestException or IOException or InvalidDataException || (ex is OperationCanceledException && !caller.IsCancellationRequested))
        {
            return null;
        }
    }

    private async Task<PageEvidence> ReadFileAsync(Body body, string name, Uri address, CancellationToken timeout, CancellationToken caller)
    {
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
            var file = await body.ReadUpToAsync(MaxFileBytes).ConfigureAwait(false);
            if (body.Problem is not null)
            {
                // The beginning alone would get a hash that nobody knows
                return Gap($"The link downloads {name}. {body.Problem}");
            }

            var result = await analyzer.AnalyzeInTurnAsync(name, file, timeout).ConfigureAwait(false) with { ContainedIn = address.AbsoluteUri };
            var size = string.Create(CultureInfo.InvariantCulture, $"{Math.Max(1, file.Length / 1024):N0} KB");
            return new PageEvidence(
                result.RiskScore,
                [$"The link downloads {result.FileName} ({result.DetectedFileType}, {size}): {result.Verdict}, risk {RiskScores.Display(result.RiskScore, result.Verdict)}.", .. result.Findings.Take(MaxFindingsOfFile), .. result.Findings.Skip(MaxFindingsOfFile).Where(AnalysisGap.IsIn)],
                RefreshTarget: null,
                Download: result);
        }
        catch (OperationCanceledException) when (!caller.IsCancellationRequested)
        {
            return Gap($"The link downloads {name}, and there was no time to analyse it, so something in it");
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

    /// <summary>A browser guesses when the type is missing, and most of the time it is a page.</summary>
    private static Kind KindOf(string? mediaType) => mediaType?.ToLowerInvariant() switch
    {
        null or "text/html" or "application/xhtml+xml" or "image/svg+xml" or "text/xml" or "application/xml" => Kind.Page,
        "application/json" or "application/javascript" or "application/x-javascript" => Kind.Shown,
        var other when other.StartsWith("text/", StringComparison.Ordinal) || other.StartsWith("image/", StringComparison.Ordinal) ||
                       other.StartsWith("audio/", StringComparison.Ordinal) || other.StartsWith("video/", StringComparison.Ordinal) ||
                       other.StartsWith("font/", StringComparison.Ordinal) => Kind.Shown,
        _ => Kind.File
    };

    /// <summary>Like browsers, a mark at the beginning counts for more than what the server says.</summary>
    private static string Decode(byte[] page, string? charset) => page switch
    {
        [0xFF, 0xFE, ..] => Encoding.Unicode.GetString(page),
        [0xFE, 0xFF, ..] => Encoding.BigEndianUnicode.GetString(page),
        [0xEF, 0xBB, 0xBF, ..] => Encoding.UTF8.GetString(page),
        _ => EmailParser.EncodingOf(charset?.Trim('"')).GetString(page)
    };

    /// <summary>Reads the header itself, because .NET rejects names with blanks and without quotes, and browsers do not.</summary>
    private static string NameOf(string disposition, Uri address)
    {
        const int maxLength = 120;
        var name = Path.GetFileName((EmailParser.Parameter(disposition, "filename") is { Length: > 0 } quoted && (disposition.Contains("filename*", StringComparison.OrdinalIgnoreCase) || !UnquotedName().IsMatch(disposition))
            ? quoted
            : UnquotedName().Match(disposition).Groups[1].Value).Trim().Replace('\\', '/'));
        if (string.IsNullOrWhiteSpace(name))
        {
            name = Uri.UnescapeDataString(Path.GetFileName(address.AbsolutePath));
        }

        name = string.Concat(name.Where(EmailParser.IsVisible));
        return name.Length == 0 ? "download" : name.Length > maxLength ? name[^maxLength..] : name;
    }

    [GeneratedRegex(@"\bfilename\s*=\s*([^"";\s][^"";]*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UnquotedName();

    /// <summary>The content of an answer, which is read as far as it is needed.</summary>
    private sealed class Body(HttpResponseMessage response, CancellationToken timeout, CancellationToken caller) : IAsyncDisposable
    {
        private readonly MemoryStream _content = new();
        private Stream? _stream;
        private bool _isAtEnd;

        /// <summary>Why this is not everything.</summary>
        public string? Problem { get; private set; }

        /// <summary>Returns everything from the beginning.</summary>
        public async Task<byte[]> ReadUpToAsync(int limit)
        {
            try
            {
                _stream ??= Open(await response.Content.ReadAsStreamAsync(timeout).ConfigureAwait(false));
                var buffer = new byte[32 * 1024];
                while (!_isAtEnd && _stream is not null && _content.Length < limit)
                {
                    var read = await _stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, limit - _content.Length)), timeout).ConfigureAwait(false);
                    _isAtEnd = read == 0;
                    _content.Write(buffer, 0, read);
                }

                if (!_isAtEnd && _stream is not null && limit > ProbeLength && await _stream.ReadAsync(buffer.AsMemory(0, 1), timeout).ConfigureAwait(false) > 0)
                {
                    _isAtEnd = true;
                    Problem ??= $"Only the first {limit >> 20} MB were read, so something behind them";
                }
            }
            catch (Exception ex) when (ex is IOException or HttpRequestException or InvalidDataException or InvalidOperationException or OperationCanceledException && !caller.IsCancellationRequested)
            {
                _isAtEnd = true;
                Problem ??= "The answer broke off or took too long, so the rest of it";
            }

            return _content.ToArray();
        }

        /// <summary>
        /// A server can compress its answer without being asked to, and a browser reads it all the same. Returns null for
        /// a method that is not known.
        /// </summary>
        private Stream? Open(Stream body)
        {
            var encodings = response.Content.Headers.ContentEncoding.Select(e => e.Trim().ToLowerInvariant()).Where(e => e is not ("" or "identity")).Take(MaxEncodings + 1).ToList();
            if (encodings.Count > MaxEncodings || encodings.Any(e => e is not ("gzip" or "x-gzip" or "br" or "deflate" or "zstd")))
            {
                _isAtEnd = true;
                Problem = $"The site compressed its answer in an unknown way ({string.Join(", ", encodings)}), so what a visitor sees";
                body.Dispose();
                return null;
            }

            foreach (var encoding in Enumerable.Reverse(encodings))
            {
                body = encoding switch
                {
                    "br" => new BrotliStream(body, CompressionMode.Decompress),

                    // Browsers accept no larger window either (RFC 9659). A server could ask for 128 MB otherwise.
                    "zstd" => new ZstandardStream(body, new ZstandardDecompressionOptions { MaxWindowLog2 = 23 }, leaveOpen: false),
                    "deflate" => new ZLibStream(body, CompressionMode.Decompress),
                    _ => new GZipStream(body, CompressionMode.Decompress)
                };
            }

            return body;
        }

        public async ValueTask DisposeAsync()
        {
            if (_stream is not null)
            {
                await _stream.DisposeAsync().ConfigureAwait(false);
            }

            await _content.DisposeAsync().ConfigureAwait(false);
        }
    }
}
