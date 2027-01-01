using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

public sealed partial class StaticArtifactAnalyzer : IStaticArtifactAnalyzer
{
    private const double HighEntropyThreshold = 7.2;
    // The window bounds the time spent on one file. All text inside it is searched: a limit on the text itself would let
    // an attacker hide a payload behind padding. Droppers append their payload, and ZIP files keep their index at the end, so the tail is scanned as well.
    private const int MaxHeadBytesToCarve = 3 * 1024 * 1024;
    private const int MaxTailBytesToCarve = 1024 * 1024;
    internal const int MaxBytesToCarve = MaxHeadBytesToCarve + MaxTailBytesToCarve;

    private const string ImageType = "Image";
    private const string MediaType = "Audio or Video";
    private const string FontType = "Font";
    private const string OleType = "OLE2 Compound Document / MSI";
    private const int MaxListedContents = 10;
    private const string PdfType = "PDF Document";
    private const string SvgType = "SVG Image";
    private const string RtfType = "Rich Text Document (RTF)";
    private const string OfficeXmlType = "Office XML Document";
    private const string ShortcutType = "Internet Shortcut";
    private const string LnkType = "Windows Shortcut (LNK)";
    private const string UnknownType = "Unknown Binary";
    private const string CalendarType = "Calendar Invitation";
    private const string WebArchiveType = "Web Archive (MHTML)";
    private const string HtmlType = "HTML / Script Document";
    private const string JavaScriptType = "JavaScript File";
    private const string PowerShellType = "PowerShell Script";
    private const string VbScriptType = "VBScript";
    private const string BatchType = "Windows Batch Script";
    private const string ScriptFileType = "Windows Script File (XML)";
    private const string ShellType = "POSIX Shell Script";
    private const string LoadingScript = "NL-YARA-027";
    private const string MacroRule = "NL-YARA-003";

    private readonly IIocExtractor _iocExtractor;
    private readonly IReadOnlyList<StaticYaraRule> _rules;
    private readonly string[] _indicators;
    private readonly SearchValues<string> _indicatorSearch;
    private readonly Action<Exception>? _onError;
    private readonly IReadOnlyCollection<string> _ownDomains = [];

    /// <param name="onError">Learns about files that made the analysis fail. The result only says that it did.</param>
    /// <param name="ownDomains">The domains of the organisation, whose servers are nothing unusual in a file.</param>
    /// <summary>The only rule that looks at nothing but the name of a file.</summary>
    public const string RuleAboutName = "NL-YARA-010";

    public StaticArtifactAnalyzer(IIocExtractor iocExtractor, Action<Exception>? onError = null, IReadOnlyCollection<string>? ownDomains = null)
        : this(iocExtractor, BuiltInRules)
    {
        _onError = onError;
        _ownDomains = ownDomains ?? [];
    }

    internal StaticArtifactAnalyzer(IIocExtractor iocExtractor, IReadOnlyList<StaticYaraRule> rules)
    {
        _iocExtractor = iocExtractor ?? throw new ArgumentNullException(nameof(iocExtractor));
        _rules = rules ?? throw new ArgumentNullException(nameof(rules));
        _indicators = [.. rules.SelectMany(rule => rule.Indicators).Distinct(StringComparer.OrdinalIgnoreCase)];
        _indicatorSearch = SearchValues.Create(_indicators, StringComparison.OrdinalIgnoreCase);
    }

    // A file of a few kilobytes can expand to the limits of the analysis, so what counts is how many are analysed at once
    private const long MemoryPerAnalysis = 640L * 1024 * 1024;
    private static readonly SemaphoreSlim Slots = new(Math.Clamp((int)(GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / MemoryPerAnalysis), 1, Environment.ProcessorCount));

    public async Task<StaticArtifactAnalysisResult> AnalyzeInTurnAsync(string fileName, byte[] content, CancellationToken ct = default, string? password = null)
    {
        await Slots.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var budget = new AnalysisBudget { OwnDomains = _ownDomains, EnteredPassword = password };
            var result = Analyze(fileName, content, depth: 0, budget);

            // Without this, a typing error looks like a file that nobody can open
            return password is not { Length: > 0 } || budget.EnteredPasswordFits ? result
                : budget.HasUnusablePassword ? result with { Findings = [$"The password that was entered was not used, because files of this kind are not decrypted, so the content {AnalysisGap.Marker}.", .. result.Findings] }
                : budget.NeedsPassword ? result with { Findings = [$"The password that was entered does not open the file, so its content {AnalysisGap.Marker}.", .. result.Findings] }
                : result;
        }
        finally
        {
            Slots.Release();
        }
    }

    public StaticArtifactAnalysisResult Analyze(string fileName, ReadOnlySpan<byte> content) =>
        Analyze(fileName, content.ToArray(), depth: 0, new AnalysisBudget { OwnDomains = _ownDomains });

    /// <summary>
    /// One file that nobody thought of must not take the results of all others with it, and no server error either: then
    /// a crafted attachment would keep an email from ever becoming a case.
    /// </summary>
    internal StaticArtifactAnalysisResult Analyze(string fileName, byte[] file, int depth, AnalysisBudget budget, CompoundFile.Storage? embedded = null)
    {
        try
        {
            return AnalyzeFile(fileName, file, depth, budget, embedded);
        }
        catch (Exception ex)
        {
            // This includes a lack of memory: what the file needed is free again here
            _onError?.Invoke(ex);
            return new StaticArtifactAnalysisResult(
                FileName: string.IsNullOrWhiteSpace(fileName) ? "unknown.bin" : fileName.Trim(),
                SizeBytes: file.Length,
                Sha256: Convert.ToHexStringLower(SHA256.HashData(file)),
                Sha1: Convert.ToHexStringLower(SHA1.HashData(file)),
                Md5: Convert.ToHexStringLower(MD5.HashData(file)),
                DetectedFileType: "Unknown Binary",
                ShannonEntropy: Math.Round(ComputeShannonEntropy(file), 4),
                IsHighEntropy: false,
                MatchedRules: [],
                CarvedIocs: [],
                Findings: [$"{StoppedFinding} ({ex.GetType().Name}), so everything in it {AnalysisGap.Marker}."],
                RiskScore: 0,
                Verdict: ThreatVerdict.Unknown,
                AnalyzedAtUtc: DateTimeOffset.UtcNow);
        }
    }

    internal const string StoppedFinding = "The analysis of this file stopped with an error";

    /// <summary>
    /// Runs the steps of an analysis one by one. An error in one of them must not cost what the others have found, because
    /// then a crafted part would hide the rest.
    /// </summary>
    private sealed class Steps(Action<Exception>? onError)
    {
        private string? _error;

        public IEnumerable<string> Findings => _error is null ? [] : [$"{StoppedFinding} ({_error}), so something in it {AnalysisGap.Marker}."];

        public T Run<T>(Func<T> step, T otherwise)
        {
            try
            {
                return step();
            }
            catch (Exception ex)
            {
                // What the step needed in memory is free again here
                onError?.Invoke(ex);
                _error ??= ex.GetType().Name;
                return otherwise;
            }
        }
    }

    /// <param name="embedded">An object that is spread over the container it is in, so there is no file and no hash.</param>
    private StaticArtifactAnalysisResult AnalyzeFile(string fileName, byte[] file, int depth, AnalysisBudget budget, CompoundFile.Storage? embedded)
    {
        var safeFileName = SafeName(fileName);
        var analyzedAt = DateTimeOffset.UtcNow;

        var sha256 = embedded is null ? Convert.ToHexStringLower(SHA256.HashData(file)) : string.Empty;
        var sha1 = embedded is null ? Convert.ToHexStringLower(SHA1.HashData(file)) : string.Empty;
        var md5 = embedded is null ? Convert.ToHexStringLower(MD5.HashData(file)) : string.Empty;

        var steps = new Steps(_onError);

        // Browsers, mail clients and script hosts read UTF-16 like any other text
        var content = steps.Run(() => OfficeXml.IsWrapped(file) ? OfficeXml.Unwrap(file, budget) ?? file
            : ReadUtf16(file) is { } text ? Encoding.UTF8.GetBytes(text)
            : file, file);
        var (types, xml) = embedded is null ? steps.Run(() => DetectFileTypes(safeFileName, content, file), ([UnknownType], null)) : ([OleType], null);
        var detectedType = types[0];
        var entropy = Math.Round(ComputeShannonEntropy(file), 4);
        var isHighEntropy = entropy >= HighEntropyThreshold;
        var hashes = (Sha256: sha256, Sha1: sha1, Md5: md5);
        if (detectedType == EmailType)
        {
            return AnalyzeEmail(safeFileName, detectedType, file.Length, EmailParser.Parse(content), hashes, entropy, analyzedAt, depth, budget);
        }

        var compound = types.Contains(OleType) ? steps.Run(() => CompoundFile.Open(content), null) : null;
        if (compound is not null && detectedType == OleType && steps.Run(() => OutlookMessage.Read(compound, budget), null) is { } outlookMessage)
        {
            return AnalyzeEmail(safeFileName, OutlookEmailType, file.Length, outlookMessage, hashes, entropy, analyzedAt, depth, budget);
        }

        // Each email in a mailbox is read as one, which leaves out its recipients
        var picture = detectedType == ImageType ? steps.Run(() => PngText.Read(content), null) : null;
        var carvedText = detectedType == ArchiveFiles.Mailbox ? string.Empty : picture is null ? CarvePrintableStrings(content) : $"{CarvePrintableStrings(picture.Rest)}\n{picture.Text}";
        var extension = ExtensionOf(safeFileName);
        if (detectedType == CalendarType)
        {
            carvedText = steps.Run(() => InvitationFile.Unfold(carvedText), carvedText);
        }

        string? archivedPage = null;
        var isInstaller = detectedType == OleType && IsInstaller(content, safeFileName);
        var rawText = carvedText;
        var office = steps.Run(() => embedded is not null ? LegacyOffice.Read(embedded, budget)
            : WindowsFile.Is(detectedType) ? WindowsFile.Read(detectedType, extension, DecodeText(content), budget)
            : UnixFile.Is(detectedType) ? UnixFile.Read(detectedType, extension, file, DecodeText(content), budget)
            : ProjectFile.Is(detectedType) ? ProjectFile.Read(detectedType, safeFileName, file, DecodeText(content), budget)
            : types.Contains(RtfType) ? RtfDocument.Read(content, budget)
            : detectedType == OfficeXmlType ? OfficeXml.Read(xml!, budget)
            : types.Contains(OleType) && !isInstaller ? LegacyOffice.Read(compound, budget)
            : types.Contains(LnkType) ? ShortcutFile.Read(content, budget)
            : detectedType == ArchiveFiles.Tnef ? OfficeContents.None with { Files = TnefFile.ReadBodies(content) }
            : detectedType == ShortcutType ? ReadAddresses(DecodeText(content), budget)
            : detectedType == CalendarType ? InvitationFile.Read(DecodeText(content), budget)
            : detectedType == ScriptFileType ? WindowsScriptFile.Read(file, DecodeText(content))
            : detectedType == ArchiveFiles.OneNote ? OfficeContents.None with { Listing = OneNoteFile.List(content, budget) }
            : detectedType == WebArchiveType ? ReadWebArchive(content, out archivedPage)
            : OfficeContents.None, OfficeContents.None);
        // Outlook shows an invitation like an email, so the name of a command in it says as little
        var invitation = detectedType == CalendarType ? steps.Run(() => InvitationFile.Split(DecodeText(content)), default) : default;
        (bool IsRequest, bool CanBeRun) request = invitation.Shown is not null ? steps.Run(() => ReadRequest(invitation.Shown), (true, true)) : default;
        if (request.CanBeRun && office.Gap is null)
        {
            office = office with { Gap = $"The invitation asks its reader to run something or names a command that is ready to run, so what it does {AnalysisGap.Marker}." };
        }

        if (invitation.Shown is not null && office.Gap is null && steps.Run(() => FindRequests([invitation.Shown], string.Empty, []), []) is [{ } wish, ..])
        {
            office = office with { Gap = wish.Replace("The file", "The invitation", StringComparison.Ordinal) };
        }

        if (office.Text is not null)
        {
            carvedText = office.Text;
        }
        else if (office.Texts.Count > 0)
        {
            carvedText = $"{carvedText}\n{string.Join('\n', office.Texts.Select(t => CarvePrintableStrings(t, isWhole: true)))}";
        }
        else if (archivedPage is not null)
        {
            carvedText = $"{carvedText}\n{archivedPage}";
        }

        // The rules look for names of parts and the like in the file, and indicators only come from what somebody can read
        var readable = office.ReplacesFile && embedded is null && detectedType == OleType ? $"{string.Join('\n', office.Texts.Select(t => CarvePrintableStrings(t, isWhole: true)))}\n{office.CellText}" : null;
        carvedText = office.CellText.Length > 0 ? $"{carvedText}\n{office.CellText}" : carvedText;
        var diagram = steps.Run(() => DiagramText.Read(carvedText), (string.Empty, false));
        carvedText = diagram is { Text.Length: > 0 } ? $"{carvedText}\n{diagram.Value.Text}" : carvedText;
        var pageText = archivedPage ?? (detectedType is HtmlType or SvgType || office.HoldsPage ? DecodeText(content).Replace("\0", string.Empty, StringComparison.Ordinal) : carvedText);
        var areEntitiesReplaced = true;
        if (detectedType is HtmlType or SvgType or OfficeXmlType && extension is not (".html" or ".htm" or ".shtml" or ".hta") && PlainXmlPart().IsMatch(pageText))
        {
            // In XML, the elements of a page can have any prefix, letters in a script can be numbers, and the file can
            // define abbreviations. When it is not well-formed, a browser may read it as an ordinary page after all.
            xml ??= steps.Run(() => XmlText.Read(file), null);
            var (plainPage, end) = xml is null ? (string.Empty, XmlEnd.Error) : steps.Run(() => PageXml.Plain(xml.Text), (string.Empty, XmlEnd.Error));

            // In a file that is certainly XML, a browser might have read more than was read here
            areEntitiesReplaced = xml?.IsComplete != false && end != XmlEnd.Limit && (end == XmlEnd.Whole || extension is not (".svg" or ".xhtml" or ".xht" or ".xml"));
            pageText = end == XmlEnd.Whole ? plainPage : $"{steps.Run(() => PrefixedTag().Replace(pageText, "<$1"), pageText)}\n{plainPage}";
            carvedText = $"{carvedText}\n{plainPage}";
        }

        var hidesZip = !types.Contains(ArchiveFiles.OfficeDocument) && detectedType != ArchiveFiles.Zip && types.Contains(ArchiveFiles.Zip);
        var archive = detectedType is ArchiveFiles.Zip or ArchiveFiles.OfficeDocument || hidesZip ? steps.Run(() => ArchiveInspector.Inspect(content, budget), ArchiveContents.None) : ArchiveContents.None;
        var isPage = detectedType is HtmlType or SvgType or WebArchiveType || office.HoldsPage;
        var pageContents = isPage ? steps.Run(() => HtmlReader.Read(pageText), null) : null;
        var outerPage = pageText;
        if (pageContents?.Inner.Length > 0)
        {
            // Not only markup can be written with numbers for letters, but also the page of a frame and what an element does
            pageText = $"{pageText}\n{pageContents.Inner}";
        }

        var links = pageContents is null ? string.Empty : string.Join('\n', pageContents.Links.Select(l => l.Target).Distinct(StringComparer.Ordinal));
        budget.PictureProblems = PictureProblem.None;
        var pdf = types.Contains(PdfType) ? steps.Run(() => PdfText.Read(content, budget), PdfContents.None) : PdfContents.None;

        // The body of an email is searched for this as well. In a file, no sender and no filter for emails gets in the way.
        var shownText = detectedType == PdfType ? pdf.Shown : detectedType == ArchiveFiles.OfficeDocument ? archive.Shown : isPage ? pageContents?.Text ?? string.Empty
            : detectedType is OfficeXmlType or RtfType ? office.Text ?? carvedText : isInstaller ? string.Empty : detectedType is "Plain Text" or WindowsFile.Table ? DecodeText(content)
            : detectedType == OleType ? steps.Run(() => $"{ShownIn(content)}\n{string.Join('\n', office.Texts.Select(t => ShownIn(t)))}\n{office.CellText}", carvedText) : string.Empty;

        var codes = detectedType == ImageType ? steps.Run(() => ReadCodes(file, budget), []) : isPage ? steps.Run(() => ReadCodesInPage(pageText, budget), [])
            : detectedType == ArchiveFiles.OfficeDocument ? steps.Run(() => ReadCodesInDocument(content, budget), [])
            : detectedType is RtfType or OleType ? steps.Run(() => ReadCodesInside(content, detectedType == RtfType, budget), []) : pdf.Codes;

        var pictureProblems = detectedType == PdfType ? [] : DescribeProblems(budget.PictureProblems, detectedType == ImageType ? string.Empty : "in the file").ToList();
        var script = $"{pdf.Script}{office.Script}{archive.Script}";
        // In program code, "shell.run" and "element.id" are calls and properties, although "run" and "id" are domains too
        var isCode = isPage || detectedType is JavaScriptType or PowerShellType or VbScriptType or ScriptFileType;
        var isScript = detectedType is JavaScriptType or PowerShellType or VbScriptType or BatchType or ScriptFileType;
        var signatureText = string.Empty;
        var code = IsCompressedFormat(detectedType) ? script : script.Length > 0 ? $"{pageText}\n{script}" : isScript ? steps.Run(() => ScriptCommands.WithoutSignature(DecodeText(content), out signatureText), pageText) : pageText;
        var plainCode = isCode || isScript || script.Length > 0 || types.Contains(LnkType)
            ? steps.Run(() => ScriptText.Read(code, isBatch: detectedType == BatchType || types.Contains(LnkType), isPowerShell: detectedType == PowerShellType), PlainScript.None with { IsComplete = false }) : PlainScript.None;
        var isProgramText = isScript || detectedType == ShellType || office.Script.Length > 0 || archive.Script.Length > 0 || (detectedType == HtmlType && extension == ".hta");
        var language = detectedType switch { BatchType => ScriptLanguage.Batch, PowerShellType => ScriptLanguage.PowerShell, VbScriptType => ScriptLanguage.VisualBasic, ShellType => ScriptLanguage.UnixShell, _ when UnixFile.Is(detectedType) => ScriptLanguage.UnixShell, _ => ScriptLanguage.Other };
        CommandsOfScript ReadCommands(string text) => !isProgramText || text.Length == 0 ? CommandsOfScript.None : steps.Run(() => ScriptCommands.Read(text, language), CommandsOfScript.None);
        var commands = ReadCommands(code);
        var tidyCommands = ReadCommands(plainCode.Tidy);
        var plainCommands = ReadCommands(plainCode.Text);

        // Whoever opens the file signs in to these computers. Its own file server is nothing unusual for an organisation, and
        // a link needs a click, so without a list of the own domains it only says that something was not read.
        var shares = new StringBuilder();
        var listed = $"{archive.Listing}\n{office.Listing}\n{commands.Listing}\n{tidyCommands.Listing}\n{plainCommands.Listing}";
        var linked = steps.Run(() => ListedAddresses(listed, OfficeText.LinkedAddress).Concat(office.Links.Select(l => l.Target)).Concat(NetworkShare.InText().Matches(pdf.Text).Select(m => m.Value)).Concat(pdf.Text.Split('\n').Where(line => line.StartsWith("//", StringComparison.Ordinal)))
            .Where(a => NetworkShare.IsExternal(a, budget.OwnDomains)).Concat((pageContents?.Links ?? []).Select(l => l.Target).Where(a => NetworkShare.IsExternal(a, budget.OwnDomains, isPage: true))).Distinct(StringComparer.OrdinalIgnoreCase).ToList(), []);
        steps.Run(() => NetworkShare.Add((pageContents?.Shares ?? []).Concat(StyleSheet().Matches(pageText).Select(m => m.Groups[1].Value)), budget.OwnDomains, shares, isPage: true) |
            NetworkShare.Add(ListedAddresses(listed, OfficeText.LoadedAddress).Concat(budget.OwnDomains.Count > 0 ? linked : []), budget.OwnDomains, shares), false);
        if (isPage && extension is ".xls" or ".xlt" or ".xlsx")
        {
            // Excel calculates the cells of a table in a page
            var cells = new StringBuilder(office.Listing);
            steps.Run(() => WindowsFile.ReadCells(pageText, cells), null);
            office = office with { Listing = cells.ToString() };
        }

        var containedFiles = types.Where(ArchiveFiles.IsArchive).Aggregate(
            ArchiveFiles.Read(office.Files, budget), (files, type) => files.Concat(ArchiveFiles.Read(type, safeFileName, content, budget)));

        var contained = steps.Run(() => AnalyzeContents(detectedType, safeFileName, containedFiles, depth, budget), ([], [], string.Empty));
        var hiddenTimedOut = false;
        var hidden = steps.Run(() => EncodedText.Decode(plainCode.Text.Length > 0 ? plainCode.Text : code, () => hiddenTimedOut |= budget.IsOutOfTime), new HiddenText(string.Empty, true));
        var hiddenIocs = steps.Run(() => _iocExtractor.Extract(hidden.Text, isProgramCode: true).Where(ioc => !WellKnownDomains.IsInfrastructure(HostOf(ioc))).ToList(), []);
        List<ExtractedIoc> Extract(string text, bool isProgramCode = false) => steps.Run(() => _iocExtractor.Extract(text, isProgramCode).ToList(), []);
        var shownLinks = Extract(pdf.Shown).Where(ioc => ioc.Type == IocType.Url && !ioc.Value.Contains(PdfShownText.Unknown, StringComparison.Ordinal)).Select(ioc => ioc.Value).ToHashSet(StringComparer.Ordinal);

        // On a page of a PDF, a link can be in pieces, and the first one looks like a link as well. Only the file and the pages as
        // they are written have those. Links from anywhere else are real, also when a longer one stands on the page.
        var shownHosts = shownLinks.Select(link => HostOf(new ExtractedIoc(IocType.Url, link, link))).ToHashSet(StringComparer.OrdinalIgnoreCase);
        bool IsPiece(ExtractedIoc ioc) => shownLinks.Count > 0 && ioc.Type switch
        {
            IocType.Url => !shownLinks.Contains(ioc.Value) && shownLinks.Any(link => link.StartsWith(ioc.Value, StringComparison.Ordinal)),

            // The beginning of a name, or its end from somewhere in the middle of a word
            IocType.Domain => !shownHosts.Contains(ioc.Value) && shownHosts.Any(host => host.StartsWith(ioc.Value, StringComparison.OrdinalIgnoreCase) ||
                (host.EndsWith(ioc.Value, StringComparison.OrdinalIgnoreCase) && host[^(ioc.Value.Length + 1)] != '.')),
            _ => false
        };

        var carvedIocs = Extract(string.Join('\n', codes.SelectMany(LinksOf)))
            .Concat(Extract(readable ?? carvedText, isCode).Where(ioc => !IsPiece(ioc))
            // Random bytes of a picture or of compressed data often look like a short domain or address
            .Where(ioc => !IsCompressedFormat(detectedType) || ioc.Type == IocType.Url))
            // The addresses in a certificate are those of the authorities that issued it
            .Where(_ => !SignedFile.Is(detectedType))
            .Concat(Extract($"{archive.ExternalTargets}\n{links}"))
            .Concat(Extract(archive.Text).Where(ioc => ioc.Type == IocType.Url || ioc.Value.StartsWith("www.", StringComparison.OrdinalIgnoreCase)))
            // Every PDF has an ID that looks like a hash, and the description of its history has dozens
            .Concat(Extract(string.Join('\n', shownLinks)))
            .Concat(Extract(pdf.Text).Concat(Extract($"{(pdf.Pages.Length > 0 ? pdf.Script[..^pdf.Pages.Length] : pdf.Script)}{office.Script}{archive.Script}", isProgramCode: true)).Concat(Extract(pdf.Pages, isProgramCode: true).Where(ioc => !IsPiece(ioc)))
                .Where(ioc => ioc.Type is not (IocType.Md5 or IocType.Sha1 or IocType.Sha256)))
            .Concat(Extract(plainCode.Text, isProgramCode: true))
            .Concat(hiddenIocs)
            .DistinctBy(ioc => (ioc.Type, ioc.Value))
            .Where(ioc => !WellKnownDomains.IsInfrastructure(HostOf(ioc)))
            .ToList();
        var addresses = carvedIocs.Where(ioc => ioc.Type == IocType.Url).Select(ioc => ioc.Value).ToList();
        var number = isPage ? null : new[] { archive.ExternalTargets, pdf.Text, rawText, office.Listing }.SelectMany(text => NumberInLink().Matches(text).Take(20))
            .Select(m => Uri.UnescapeDataString(m.Groups["number"].Value)).FirstOrDefault(dialled => dialled.Count(char.IsAsciiDigit) > 6);
        var requests = steps.Run(() => FindRequests([.. new[] { shownText, archive.Shown, archive.Clean, office.Shown ?? string.Empty }.Distinct(StringComparer.Ordinal)], isPage ? pageText : string.Empty, addresses, number, budget), []);

        // For a page, a rule of its own looks at these
        if (!isPage && addresses.Select(Lures.FindAccessRequest).FirstOrDefault(found => found is not null) is { } access)
        {
            requests.Add($"A link in the file gives an application access to the account of whoever agrees ({access}), so an attempt to read emails or files {AnalysisGap.Marker}. The access stays when the password is changed.");
        }

        var hasMoreIndicators = IndicatorLimits.IsReached(carvedIocs) || carvedIocs.Count > budget.IndicatorsLeft;
        if (carvedIocs.Count > budget.IndicatorsLeft)
        {
            carvedIocs = carvedIocs.GetRange(0, budget.IndicatorsLeft);
        }

        budget.IndicatorsLeft -= carvedIocs.Count;

        // The rules about names in archives read the list of a ZIP file, which has names that cannot be unpacked as well
        string[] searchable = [signatureText, commands.Text == code ? string.Empty : commands.Text, commands.Listing, tidyCommands.Text, tidyCommands.Listing, carvedText, office.Text is null ? string.Empty : rawText, pageText == carvedText ? string.Empty : pageText, archive.Listing, contained.Listing, office.Listing, shares.ToString(), links, pdf.Text, script, plainCode.Tidy, hidden.Text];

        var matchedRules = new List<YaraRuleMatch>();
        var findings = new List<string>();
        var reasons = new List<RiskReason>();
        var riskScore = 0;
        void Count(int points, string finding)
        {
            riskScore += points;
            findings.Add(finding);
            reasons.Add(new RiskReason(points, finding));
        }

        void AddMatches(List<YaraRuleMatch> matches)
        {
            // Two rules can be about the same command, which must not count twice as much
            var isDownloader = matchedRules.Concat(matches).Any(m => m.RuleId is "NL-YARA-001" or "NL-YARA-002");
            foreach (var match in matches.Select(m => m.RuleId == LoadingScript && isDownloader ? m with { Severity = "Medium" } : m))
            {
                matchedRules.Add(match);
                riskScore += ScoreOf(match.Severity);
                findings.Add(Describe(match));
            }
        }

        // On its own, this command of PowerShell only says that the rest of the script is somewhere else
        var runsText = false;
        List<YaraRuleMatch> Evaluate(params string[] texts)
        {
            var matches = steps.Run(() => EvaluateRules(types, safeFileName, texts).ToList(), []);
            runsText |= isScript && matches.RemoveAll(m => m.MatchedIndicators is [InvokeExpression]) > 0;
            return matches;
        }

        var found = Evaluate(searchable);
        if (invitation.Rest is not null && !request.IsRequest && found.Exists(m => IsAboutCommands(m.RuleId)))
        {
            var used = Evaluate(invitation.Rest).Select(m => m.RuleId).ToHashSet(StringComparer.Ordinal);
            var mentioned = found.Where(m => IsAboutCommands(m.RuleId) && !used.Contains(m.RuleId)).ToList();
            if (mentioned.Count > 0)
            {
                found = [.. found.Except(mentioned)];
                findings.Add($"The invitation names commands that attackers use ('{string.Join("', '", mentioned.SelectMany(m => m.MatchedIndicators).Distinct(StringComparer.OrdinalIgnoreCase).Take(3).Select(i => ArchiveInspector.Printable(i.Trim())))}'). Nothing in its text runs by itself, and no request to run them was recognised.");
            }
        }

        AddMatches([.. found, .. steps.Run(() => CheckLinks(office.Links, budget.OwnDomains, confirmedSender: null, findings).ToList(), [])]);
        findings.AddRange(office.Notes);
        findings.AddRange(DescribeCodes(codes));
        findings.AddRange(pictureProblems);

        // What is only there when the words are put together again was meant to stay unnoticed
        var disguised = plainCode.Text.Length == 0 ? [] : Evaluate(plainCode.Text, plainCommands.Text, plainCommands.Listing)
            .Where(m => matchedRules.All(known => known.RuleId != m.RuleId) || m.RuleId != LoadingScript && m.MatchedIndicators.Any(i => !searchable.Any(text => text.Contains(i, StringComparison.OrdinalIgnoreCase)))).ToList();
        if (disguised.Count > 0)
        {
            AddMatches(disguised.Where(m => matchedRules.All(known => known.RuleId != m.RuleId)).ToList());
            Count(15, $"The script breaks up words such as '{ArchiveInspector.Printable(disguised[0].MatchedIndicators[0])}', which keeps them from filters.");
        }

        // High entropy finding (packed, obfuscated, or encrypted payload)
        if (isHighEntropy && !IsCompressedFormat(detectedType))
        {
            Count(15, $"High Shannon entropy ({entropy:F2} bits/byte >= {HighEntropyThreshold:F1}) indicates packed, compressed, or encrypted content.");
        }

        // Old documents end with an archive when there is one in them, and a PDF can have one as an attachment, with more
        // of the PDF behind it. Nothing else is two things by accident.
        var isAttached = detectedType == PdfType && types is [_, ArchiveFiles.Zip] && !ArchiveFiles.IsZipToTheEnd(content);
        if (types.Count > 1 && !isAttached && (detectedType is ImageType or MediaType or FontType or PdfType or "Plain Text" || types.Any(t => t != detectedType && t != ArchiveFiles.Zip)))
        {
            Count(25, $"The file is {string.Join(" and ", types.Skip(1).Select(t => $"of the type '{t}'"))} at the same time as it is of the type '{detectedType}', so programs disagree about what it contains.");
        }

        if (office.Evasion is { } evasion)
        {
            Count(25, evasion);
        }

        // File extension vs magic-byte masquerading detection
        if (IsExtensionMasquerading(safeFileName, detectedType))
        {
            Count(25, $"File extension masquerading detected: '{safeFileName}' has magic bytes matching '{detectedType}'.");
        }

        var notes = picture?.IsComplete == false || diagram?.IsComplete == false ? $"Compressed notes or a diagram in the file could not be read completely, so something in it {AnalysisGap.Marker}." : null;
        findings.AddRange(new[] { pdf.Gap, archive.Gap, office.Gap, notes, commands.Gap ?? tidyCommands.Gap ?? plainCommands.Gap ?? (runsText ? ScriptCommands.RunsTextGap : null) }.OfType<string>());
        findings.AddRange(requests);
        if (budget.OwnDomains.Count == 0 && linked.Count > 0)
        {
            findings.Add($"A link opens a file on another computer ('{ArchiveInspector.Printable(linked[0])}'), so what that is {AnalysisGap.Marker}.");
        }

        if (pageContents?.HasMoreLinks == true)
        {
            findings.Add($"The page has more links than are read, so some of them {AnalysisGap.Marker}.");
        }

        if (InternalTarget().IsMatch(listed))
        {
            findings.Add($"The document loads a template or an object from a server of the organisation, so what is in that {AnalysisGap.Marker}.");
        }

        if (!areEntitiesReplaced)
        {
            findings.Add($"The file is damaged or defines parts of itself in a way that is not read, so something in it {AnalysisGap.Marker}.");
        }

        if (!plainCode.IsComplete)
        {
            findings.Add($"The script breaks up more words than are put together, so something in it {AnalysisGap.Marker}.");
        }

        if (SignedFile.Is(detectedType) && steps.Run(() => SignedFile.HasOtherText(content, detectedType), true))
        {
            findings.Add($"The signature contains more text than one needs, so something in it {AnalysisGap.Marker}.");
        }

        // Installers for Linux and macOS are a script with an archive behind it
        if ((isScript && !IsPredominantlyText(content)) || (detectedType == ShellType && (content.Contains((byte)0) || !IsPredominantlyText(content))))
        {
            findings.Add($"The script contains data that is not text, so what it does {AnalysisGap.Marker}.");
        }

        if (isScript && code.Contains("#@~^", StringComparison.Ordinal))
        {
            Count(25, $"The script is encoded, so that only Windows can read it, and what it does {AnalysisGap.Marker}.");
        }

        // Programs and media are never read as a whole, but nobody expects a gap in the middle of a page or a script
        if (content.Length > MaxBytesToCarve && detectedType is not (RtfType or OfficeXmlType or ArchiveFiles.Mailbox) && (isPage || detectedType == ArchiveFiles.OneNote || (!IsCompressedFormat(detectedType) && IsPredominantlyText(content))))
        {
            findings.Add($"Only the first {MaxHeadBytesToCarve >> 20} MB and the last {MaxTailBytesToCarve >> 20} MB of the file were read, so something in between {AnalysisGap.Marker}.");
        }

        if ((isInstaller ? ProgramsAreNotRun : WhyNotUnderstood(detectedType, safeFileName.TrimEnd(' ', '.'), content)) is { } reason)
        {
            findings.Add($"{reason} {AnalysisGap.Marker}.");
        }

        if (!hidden.IsComplete && (!isPage || hiddenTimedOut))
        {
            findings.Add($"The file contains more encoded text than is decoded, so something in it {AnalysisGap.Marker}.");
        }

        if (hasMoreIndicators)
        {
            findings.Add($"The file contains more indicators than are kept (at most {IndicatorLimits.MaxPerType:N0} of each type and {IndicatorLimits.MaxPerUpload:N0} for each upload), so some {AnalysisGap.Marker}.");
        }

        if ((isPage || isScript || detectedType == PdfType) && (hidden.HoldsPage || hiddenIocs.Any(ioc => ioc.Type == IocType.Url)))
        {
            Count(20, "The file hides a web page or an address in encoded text, which keeps it from filters.");
        }

        // A web page as a file: attached to an email, it opens in the browser without any address that could be blocked
        if (isPage)
        {
            var page = steps.Run(() => PageInspector.Inspect(outerPage, new Uri("file:///"), budget.OwnDomains), new PageEvidence(0, [], null));
            riskScore += page.Score;
            reasons.AddRange(page.Reasons);
            findings.AddRange(page.Findings);
            findings.AddRange(page.NoteIfLast is { } note ? [note] : []);
        }

        // Carved network IOCs (URLs or IP addresses embedded in artifacts)
        var networkIocCount = carvedIocs.Count(i => i.Type is IocType.Url or IocType.IpAddress);
        if (networkIocCount > 0)
        {
            // They are in most documents, so they are only a reason when something else is one
            const int points = 10;
            var finding = $"Carved {networkIocCount} embedded network indicator(s) (URL/IP) from artifact strings.";
            riskScore += points;
            findings.Add(finding);
            reasons.AddRange(riskScore >= ScoreOf("High") ? [new RiskReason(points, finding)] : []);
        }

        findings.AddRange(steps.Findings);
        if (budget.OpenedWith.Remove(content, out var passwords))
        {
            findings.Add(ArchivePasswords.Describe("file", passwords, budget));
        }

        findings.AddRange(contained.Findings);
        if (budget.IsOutOfTime && !findings.Any(AnalysisGap.IsIn))
        {
            findings.Add($"The analysis of {safeFileName} ran out of time before finishing, so something in it {AnalysisGap.Marker}. Re-upload when the server is less busy, split large archives, or inspect it in a sandbox.");
        }

        riskScore = Math.Clamp(contained.Results.Select(c => c.RiskScore).Append(riskScore).Max(), 0, 100);

        return new StaticArtifactAnalysisResult(
            FileName: safeFileName,
            SizeBytes: file.Length,
            Sha256: sha256,
            Sha1: sha1,
            Md5: md5,
            DetectedFileType: detectedType,
            ShannonEntropy: entropy,
            IsHighEntropy: isHighEntropy,
            MatchedRules: matchedRules,
            CarvedIocs: IndicatorLimits.Merge([carvedIocs, .. contained.Results.Select(c => c.CarvedIocs)]),
            Findings: findings,
            RiskScore: riskScore,
            Verdict: VerdictOf(riskScore, findings, contained.Results),
            AnalyzedAtUtc: analyzedAt,
            Attachments: contained.Results.Count > 0 ? [.. contained.Results.Take(MaxListedContents)] : null,
            Reasons: reasons.Count > 0 ? reasons : null)
        {
            QrCodes = codes.Count > 0 ? codes : null
        };
    }

    /// <summary>True for an email, a calendar invitation, and a file that is nothing but a link or shows a code, so that the pages behind it decide what it is.</summary>
    public static bool IsAboutItsLinks(StaticArtifactAnalysisResult result) =>
        result.Email is not null || result.QrCodes is not null || result.DetectedFileType is ShortcutType or CalendarType || UnixFile.IsOnlyALink(result.DetectedFileType, ExtensionOf(result.FileName));

    /// <summary>True when its links are worth a visit. Most documents have some, and those of a phishing document are all that is wrong with it.</summary>
    public static bool HasLinksToVisit(StaticArtifactAnalysisResult result) => IsAboutItsLinks(result) || result.DetectedFileType is PdfType or ArchiveFiles.OfficeDocument or RtfType;

    /// <summary>Internet shortcuts, whose icons are loaded without a click.</summary>
    private static OfficeContents ReadAddresses(string text, AnalysisBudget budget)
    {
        var listing = new StringBuilder();
        var opensShare = NetworkShare.Add(NetworkShare.InText().Matches(text).Select(m => m.Value).Concat(ShortcutTarget().Matches(text).Select(m => m.Groups[1].Value)), budget.OwnDomains, listing);
        return OfficeContents.None with { Listing = listing.ToString(), Gap = opensShare ? WindowsFile.OnAnotherComputer : null };
    }

    /// <summary>The page itself is encoded for transport, which hides nothing. Its other parts are files of their own.</summary>
    private static OfficeContents ReadWebArchive(byte[] content, out string? page)
    {
        var archive = EmailParser.ParseWebArchive(content);
        page = archive.Html.Length > 0 ? archive.Html : null;
        return OfficeContents.None with
        {
            Files = [.. archive.Attachments.Select(a => (a.Name, (Func<Stream>?)ArchiveFiles.InMemory(a.Content)))],
            Gap = archive.IsIncomplete ? $"The web archive has more parts than are read, so something in it {AnalysisGap.Marker}." : null
        };
    }

    /// <summary>
    /// A right-to-left override makes "invoice[...]fdp.exe" read as a PDF, so hidden characters are made visible. The name of
    /// an attachment can have any length, and a very long one would push everything else out of the view of an analyst.
    /// </summary>
    private static string SafeName(string fileName)
    {
        const int maxName = 255;
        const int maxEnd = 60;
        var name = fileName.Trim();
        name = name.Length > maxName ? $"{name[..(maxName - maxEnd - 1)]}\u2026{name[^maxEnd..]}" : name;
        return name.Length == 0 ? "unknown.bin" : string.Concat(name.Select(ch => EmailParser.IsVisible(ch) ? ch : '\uFFFD'));
    }

    /// <summary>The whole text, with letters outside of ASCII. Like everything else, long ones are read at both ends.</summary>
    private static string DecodeText(ReadOnlySpan<byte> content)
    {
        static string Decode(ReadOnlySpan<byte> part) => Encoding.UTF8.GetString(part) is var text && text.Contains('\uFFFD', StringComparison.Ordinal) ? Encoding.Latin1.GetString(part) : text;
        return content.Length <= MaxBytesToCarve ? Decode(content) : $"{Decode(content[..MaxHeadBytesToCarve])}\n{Decode(content[^MaxTailBytesToCarve..])}";
    }

    /// <summary>The extension that Windows goes by, in lower case. It drops dots and blanks at the end of a name.</summary>
    private static string ExtensionOf(string fileName) => Path.GetExtension(fileName.TrimEnd(' ', '.')).ToLowerInvariant();

    /// <summary>An error in the middle of an archive must not cost the files in front of it.</summary>
    private IEnumerable<ArchivedFile> UntilError(IEnumerable<ArchivedFile> files)
    {
        using var all = files.GetEnumerator();
        while (true)
        {
            var hasMore = false;
            var hasFailed = false;
            try
            {
                hasMore = all.MoveNext();
            }
            catch (Exception ex)
            {
                _onError?.Invoke(ex);
                hasFailed = true;
            }

            if (hasFailed || !hasMore)
            {
                if (hasFailed)
                {
                    yield return new ArchivedFile(string.Empty, null, ArchiveProblem.ArchiveDamaged);
                }

                yield break;
            }

            yield return all.Current;
        }
    }

    /// <summary>A link that dials.</summary>
    [GeneratedRegex(@"\btel:(?<number>(?:[^\s""'<>]|(?<=[\d)]) (?=[\d(])){7,90})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NumberInLink();

    /// <summary>In a file, there can be a lot of text in front of a request.</summary>
    /// <param name="page">The same as a page of a browser, or empty.</param>
    private static List<string> FindRequests(IReadOnlyList<string> texts, string page, IReadOnlyCollection<string> links, string? number = null, AnalysisBudget? budget = null)
    {
        const int most = 20;
        const int overlap = 5_000;
        const int step = Lures.MaxText - overlap;
        var (shown, cutWord) = page.Length > 0 ? HtmlReader.ReadInOrder(page, MaxBytesToCarve) : ([], null);
        return texts.Concat(shown).SelectMany(source => Enumerable.Range(0, Math.Min(most, (source.Length + step - 1) / step)).Select(i => source[(i * step)..Math.Min(source.Length, (i * step) + Lures.MaxText)]))
            .TakeWhile(_ => budget is null || !budget.IsOutOfTime)
            .SelectMany(part => Lures.InFile(part, links, number)).DistinctBy(request => request.Kind).Select(request => request.Description)
            .Concat(cutWord is null ? [] : [$"The page hides something inside of its words ('{ArchiveInspector.Printable(cutWord)}'), which a filter reads and a person does not, so what it wants {AnalysisGap.Marker}."]).ToList();
    }

    private static IEnumerable<string> ListedAddresses(string listing, string label) =>
        listing.Split('\n').Where(line => line.StartsWith(label, StringComparison.Ordinal)).Select(line => line[label.Length..]);

    /// <summary>Analyses what is inside an archive like the attachments of an email. The riskiest come first.</summary>
    private (IReadOnlyList<StaticArtifactAnalysisResult> Results, IReadOnlyList<string> Findings, string Listing) AnalyzeContents(
        string type, string fileName, IEnumerable<ArchivedFile> files, int depth, AnalysisBudget budget)
    {
        var results = new List<StaticArtifactAnalysisResult>();
        var problems = new List<ArchivedFile>();
        var listing = new StringBuilder();
        foreach (var file in UntilError(files))
        {
            listing.Append(file.Name.Length > 0 ? ArchiveInspector.Entry(file.Name) : string.Empty);
            var isTimedOut = budget.IsOutOfTime && file.Problem == ArchiveProblem.None;
            var isOverLimit = !isTimedOut && depth >= MaxNesting && file.Problem == ArchiveProblem.None;
            if (file.Problem != ArchiveProblem.None || isTimedOut || isOverLimit)
            {
                problems.Add(isTimedOut ? file with { Problem = ArchiveProblem.TimedOut } : isOverLimit ? file with { Problem = ArchiveProblem.Limit } : file);
            }

            if (file.Content is not null && !isTimedOut && !isOverLimit && depth < MaxNesting && !budget.IsOutOfTime)
            {
                results.Add(Analyze(file.Name, file.Content, depth + 1, budget) with { ContainedIn = fileName });
            }
        }

        var ordered = results
            // Settings and pictures of a document are not worth a line of their own
            .Where(r => type is not (ArchiveFiles.OfficeDocument or OfficeXmlType or WebArchiveType or UnixFile.PropertyList) || r.Verdict != ThreatVerdict.Benign || r.QrCodes is not null || (type is ArchiveFiles.OfficeDocument or OfficeXmlType && r.DetectedFileType == "Plain Text" && r.CarvedIocs.Any(ioc => ioc.Type == IocType.Url)) || r.DetectedFileType is not (ImageType or MediaType or FontType or "Unknown Binary" or "Plain Text" or "Empty"))
            .OrderByDescending(r => r.RiskScore)
            .ThenByDescending(r => r.Verdict == ThreatVerdict.Unknown)
            .ThenBy(r => r.DetectedFileType is ImageType or MediaType or "Plain Text")
            .ToList();
        var findings = ordered.Take(MaxListedContents).Select(r => $"Contains {r.FileName} ({r.DetectedFileType}): {r.Verdict}, risk {RiskScores.Display(r.RiskScore, r.Verdict)}.").ToList();
        if (ordered.Count > MaxListedContents)
        {
            findings.Add($"{ordered.Count - MaxListedContents} more files in the archive were analysed and have no higher risk.");

            // The console shows these for listed files only
            findings.AddRange(ordered.Skip(MaxListedContents).SelectMany(r => r.Findings.Where(AnalysisGap.IsIn).Select(gap => $"{r.FileName}: {gap}")).Take(MaxListedContents));
        }

        findings.AddRange(ArchiveFiles.DescribeProblems(fileName, problems));
        return (ordered, findings, listing.ToString());
    }

    /// <summary>Returns null for anything that is not text in UTF-16. Without a mark, every second byte has to be zero.</summary>
    internal static string? ReadUtf16(ReadOnlySpan<byte> file)
    {
        const int probeLength = 512;
        if (file.Length < 4)
        {
            return null;
        }

        if (file.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]) || file.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]))
        {
            var marked = (file[0] == 0xFF ? Encoding.Unicode : Encoding.BigEndianUnicode).GetString(file[2..(file.Length / 2 * 2)]);
            return marked.AsSpan(0, Math.Min(marked.Length, probeLength)).ContainsAnyExceptInRange('\t', '\uFFFC') ? null : marked;
        }

        var probe = file[..(Math.Min(file.Length, probeLength) / 2 * 2)];
        var (even, odd) = (0, 0);
        for (var i = 0; i < probe.Length; i += 2)
        {
            even += probe[i] == 0 ? 1 : 0;
            odd += probe[i + 1] == 0 ? 1 : 0;
            if ((probe[i] | probe[i + 1]) is < 0x20 and not ((byte)'\t' or (byte)'\r' or (byte)'\n'))
            {
                return null;
            }
        }

        var characters = probe.Length / 2;
        return odd >= characters * 9 / 10 && even == 0 ? Encoding.Unicode.GetString(file[..(file.Length / 2 * 2)])
            : even >= characters * 9 / 10 && odd == 0 ? Encoding.BigEndianUnicode.GetString(file[..(file.Length / 2 * 2)])
            : null;
    }

    private IEnumerable<YaraRuleMatch> EvaluateRules(IReadOnlyList<string> types, string fileName, params string[] texts)
    {
        var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var text in texts)
        {
            FindIndicators(text, present);
        }

        // A rule can have two sets of conditions
        return (from rule in _rules
                where rule.OnlyForTypes is null || rule.OnlyForTypes.Any(types.Contains)
                let indicators = EvaluateRule(rule, fileName, texts, present, IsCompiled(types[0]))
                where indicators.Count > 0
                select new YaraRuleMatch(rule.RuleId, rule.RuleName, rule.Severity,

                    // An analyst who reads of a document tells the user something wrong
                    rule.RuleId == MacroRule && types[0] is JavaScriptType or VbScriptType or ScriptFileType ? "The script can start other programs." : rule.Description, indicators)).DistinctBy(match => match.RuleId);
    }

    /// <summary>
    /// Finds which of all rules' indicators occur, in one pass. Searching for each of them took most of the time that the
    /// analysis of a file needs.
    /// </summary>
    private void FindIndicators(string text, HashSet<string> present)
    {
        // Where they are frequent, looking at every occurrence takes longer than a search for the few that are left
        const int maxOccurrences = 5000;
        var rest = text.AsSpan();
        for (var occurrences = 0; rest.IndexOfAny(_indicatorSearch) is var at and >= 0; occurrences++)
        {
            if (occurrences == maxOccurrences)
            {
                present.UnionWith(_indicators.Where(i => !present.Contains(i) && text.Contains(i, StringComparison.OrdinalIgnoreCase)).ToList());
                break;
            }

            rest = rest[at..];
            foreach (var indicator in _indicators)
            {
                if (rest.StartsWith(indicator, StringComparison.OrdinalIgnoreCase))
                {
                    present.Add(indicator);
                }
            }

            rest = rest[1..];
        }
    }

    private static int ScoreOf(string severity) => severity switch
    {
        "Critical" => 35,
        "High" => 25,
        "Medium" => 15,
        _ => 5
    };

    /// <summary>Benign only when everything was looked at. Otherwise, padding a file would be a way to get an all-clear.</summary>
    private static ThreatVerdict VerdictOf(int riskScore, IEnumerable<string> findings, IEnumerable<StaticArtifactAnalysisResult> contents) => riskScore switch
    {
        >= 60 => ThreatVerdict.Malicious,
        >= 25 => ThreatVerdict.Suspicious,
        _ when findings.Any(AnalysisGap.IsIn) || contents.Any(c => c.Verdict == ThreatVerdict.Unknown) => ThreatVerdict.Unknown,
        _ => ThreatVerdict.Benign
    };

    private static string Describe(YaraRuleMatch match) =>
        $"[{match.Severity}] Rule {match.RuleId} ({match.RuleName}) matched: {string.Join(", ", match.MatchedIndicators)}.";

    /// <summary>
    /// Returns null for files that are read as what they are. For the others, that no pattern was found means little: a
    /// program without a known text in it is still a program.
    /// </summary>
    private static string? WhyNotUnderstood(string detectedType, string fileName, ReadOnlySpan<byte> content) => detectedType switch
    {
        ArchiveFiles.OneNote when !OneNoteFile.IsLocalFormat(content) => "The document is in the format of OneNote on the web, which keeps files in pieces, so what is in them",
        "Windows PE Executable (MZ/PE)" or "Windows MZ Executable" or "Linux ELF Executable" or "macOS Mach-O Executable" or "Java Class File" => ProgramsAreNotRun,
        "Unknown Binary" or OleType when fileName.EndsWith(".rpmsg", StringComparison.OrdinalIgnoreCase) => "The message is protected by Microsoft Purview, and only its recipients can open it, so its content",
        "Unknown Binary" when fileName.EndsWith(".p7m", StringComparison.OrdinalIgnoreCase) => "The message is encrypted or signed as a whole, so its content",
        "Unknown Binary" => "The type of the file is not known, so what it contains",
        "Plain Text" when IsEncryptedText(Encoding.Latin1.GetString(content[..Math.Min(content.Length, TypeProbeLength)])) => "The file is encrypted with PGP, so its content",
        "Plain Text" or HtmlType or UnixFile.AppleScript when OtherLanguage().IsMatch(fileName) => "The file is a program in a language that is only searched for known patterns, so what it does",
        _ => null
    };

    [GeneratedRegex(@"^[\uFEFF\s]{0,100}begin [0-7]{3,4} [^\r\n]{1,200}\r?\n[ -`]", RegexOptions.CultureInvariant)]
    private static partial Regex EncodedFile();

    /// <summary>A signature alone hides nothing, and has another first line.</summary>
    private static bool IsEncryptedText(string text) => EncryptedText().IsMatch(text);

    [GeneratedRegex(@"^[ \t>]{0,20}-----BEGIN PGP MESSAGE(?:, PART [\d/]{1,9})?-----", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex EncryptedText();

    /// <summary>The class IDs of installation packages (000C1084) and patches (000C1086) in the directory of the file.</summary>
    private static bool IsInstaller(ReadOnlySpan<byte> content, string fileName) =>
        Path.GetExtension(fileName.TrimEnd(' ', '.')).ToLowerInvariant() is ".msi" or ".msp" ||
        content.IndexOf((ReadOnlySpan<byte>)[0x84, 0x10, 0x0C, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46]) >= 0 ||
        content.IndexOf((ReadOnlySpan<byte>)[0x86, 0x10, 0x0C, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46]) >= 0;

    private const string ProgramsAreNotRun = "Programs are only searched for known patterns and not run, so what it does";

    /// <summary>Formats that are compressed by design, where high entropy is normal and not a sign of packing.</summary>
    private static bool IsCompressedFormat(string detectedType) =>
        detectedType.EndsWith("Archive", StringComparison.Ordinal) || SignedFile.Is(detectedType) || detectedType is ArchiveFiles.Iso or ArchiveFiles.OneNote ||
        detectedType is ImageType or MediaType or FontType or PdfType or ArchiveFiles.OfficeDocument;

    private static string HostOf(ExtractedIoc ioc) => ioc.Type switch
    {
        IocType.Domain => ioc.Value,
        IocType.Url when Uri.TryCreate(ioc.Value, UriKind.Absolute, out var uri) => uri.SafeHost(),
        _ => string.Empty
    };

    private static double ComputeShannonEntropy(ReadOnlySpan<byte> content)
    {
        if (content.IsEmpty)
        {
            return 0.0;
        }

        Span<int> counts = stackalloc int[256];
        foreach (var b in content)
        {
            counts[b]++;
        }

        double entropy = 0.0;
        double length = content.Length;
        for (var i = 0; i < 256; i++)
        {
            var count = counts[i];
            if (count == 0)
            {
                continue;
            }

            var p = count / length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    /// <summary>
    /// Everything that the file is, the most likely first. Programs look for the beginning of some formats in different
    /// places, so one file can be several things, and the name decides which of them its reader gets to see.
    /// </summary>
    /// <param name="content">The text of the file in UTF-8, or the file as it is.</param>
    /// <param name="file">The file, which says in what encoding its XML is.</param>
    private static (List<string> Types, XmlContents? Xml) DetectFileTypes(string fileName, byte[] content, byte[] file)
    {
        var type = DetectFileType(fileName, content);
        if (type == EmailType)
        {
            return ([MailboxFile.Split(content).Count > 0 ? ArchiveFiles.Mailbox : type], null);
        }

        // Programs that go by the name do not care about the first element
        XmlContents? xml = null;
        if (OfficeText.IsMarkup(content) && !IsProgramName(fileName) && DetectPage(fileName, content) is null)
        {
            xml = XmlText.Read(OfficeXml.IsWrapped(file) ? content : file);
            var text = xml.Text;
            type = OfficeXml.IsOfficeXml(text) ? OfficeXmlType
                : type is not (HtmlType or SvgType or ShortcutType) && !WindowsFile.Is(type) && !UnixFile.Is(type) && !ProjectFile.Is(type) && PageXml.IsIn(text) ? HtmlType
                : type == "Plain Text" && !OtherLanguage().IsMatch(fileName) ? TypeOfRoot(text)
                : type;
        }

        // The first bytes of a font or a picture say less than those of a PDF somewhere behind them
        type = type is FontType or ImageType or MediaType && FindPdf(content) >= 0 ? PdfType : type;
        var isArchive = ArchiveFiles.IsArchive(type) && !SignedFile.Is(type);
        var types = new List<string> { type };
        void Add(string other, bool isPresent)
        {
            if (isPresent && !types.Contains(other))
            {
                types.Add(other);
            }
        }

        // What is in an archive or an old document can begin like a PDF or end like a ZIP file, and is read on its own
        Add(PdfType, !isArchive && type != OleType && FindPdf(content) >= 0);
        Add(RtfType, RtfDocument.IsRtf(content) && !IsProgramName(fileName));
        Add(OleType, IsCompound(content));
        Add(LnkType, IsShortcut(content));
        Add(ArchiveFiles.Iso, IsoImage.IsIso(content));
        Add(ArchiveFiles.Tar, ArchiveFiles.IsTar(content));
        Add(ArchiveFiles.Zip, type != ArchiveFiles.OfficeDocument && (!isArchive || IsZipName(fileName)) && ArchiveFiles.EndsLikeAZip(content));

        // These programs look for the beginning of an archive further in, because it can be behind a program that unpacks it
        var isOther = !isArchive && type != OleType && !type.Contains("Executable", StringComparison.Ordinal);
        Add(ArchiveFiles.Rar, isOther && RarFile.Find(content) > 0);
        Add(ArchiveFiles.SevenZip, isOther && SevenZipFile.Find(content) > 0);
        return (types, xml);
    }

    /// <summary>Lists of Apple and projects are read by what is in them, whatever their name is.</summary>
    private static string TypeOfRoot(string xml)
    {
        var (root, type) = (string.Empty, "Plain Text");
        XmlText.ForEach(xml, reader =>
        {
            if (reader.NodeType != XmlNodeType.Element || reader.Depth > 1)
            {
                return false;
            }

            root = reader.Depth == 0 ? reader.LocalName : root;
            type = root == "plist" ? UnixFile.PropertyList : reader.Depth == 1 && ProjectFile.IsBuild(root, reader.LocalName) ? ProjectFile.Build : type;

            // With anything else at the beginning, nothing inside changes what it is
            return type != "Plain Text" || root is not "Project";
        });
        return type;
    }

    private static bool IsShortcut(ReadOnlySpan<byte> content) => content.StartsWith((ReadOnlySpan<byte>)[0x4C, 0, 0, 0, 1, 0x14, 2, 0]);

    /// <summary>Returns where a PDF begins, or -1. Readers accept something else in front of it.</summary>
    private static int FindPdf(ReadOnlySpan<byte> content)
    {
        const int maxOffset = 1024;
        var offset = content[..Math.Min(content.Length, maxOffset)].IndexOf("%PDF-"u8);
        return offset <= 0 || content.IndexOf("endobj"u8) >= 0 ? offset : -1;
    }

    private static bool IsCompound(ReadOnlySpan<byte> content) => content.StartsWith((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0]);

    private static bool IsZipName(string fileName) =>
        ExtensionOf(fileName) is ".zip" or ".jar" or ".docx" or ".docm" or ".xlsx" or ".xlsm" or ".pptx" or ".pptm" or ".odt" or ".ods" or ".apk" or ".vsix" or ".nupkg";

    private static string DetectFileType(string fileName, ReadOnlySpan<byte> content)
    {
        if (content.IsEmpty)
        {
            return "Empty";
        }

        // The header of a program leaves room for that of another format
        if (IsProgram(content))
        {
            return "Windows PE Executable (MZ/PE)";
        }

        // One zero byte in it does not keep a mail client from showing an email
        var extension = ExtensionOf(fileName);
        if (extension == ".eml")
        {
            return EmailType;
        }

        // A browser opens these by their name, whatever they begin with
        if (DetectPage(fileName, content) is { } page)
        {
            return page;
        }

        // Windows runs these by their name, too
        if (ScriptTypeOf(extension) is { } script)
        {
            return script;
        }

        // And so do Excel and the programs for settings, which look for their text behind anything else
        var beginning = Encoding.UTF8.GetString(content[..Math.Min(content.Length, TypeProbeLength)]);
        if (IsPredominantlyText(content))
        {
            if (extension is ".mht" or ".mhtml")
            {
                return WebArchiveType;
            }

            // Excel opens a page that was saved with everything in it by the name of a spreadsheet, too
            if (WindowsFile.Detect(fileName, extension, beginning.AsSpan().TrimStart("\uFEFF \t\r\n")) is { } windowsFile && !(extension is ".xls" or ".xlt" && EmailParser.LooksLikeWebArchive(content)))
            {
                return windowsFile;
            }

            if ((UnixFile.Detect(extension) ?? ProjectFile.Detect(fileName, extension)) is { } settings)
            {
                return settings;
            }
        }

        if (UnixFile.IsBinaryList(content))
        {
            return UnixFile.PropertyList;
        }

        // The beginning of a disk image is unused, so anything can be there
        if (IsoImage.IsIso(content))
        {
            return ArchiveFiles.Iso;
        }

        if (FindPdf(content) is var pdf && (pdf == 0 || (pdf > 0 && extension == ".pdf")))
        {
            return PdfType;
        }

        // Before anything that is recognised by its first bytes, because those are the name of the first file
        if (ArchiveFiles.IsTar(content))
        {
            return ArchiveFiles.Tar;
        }

        // Windows PE / MZ (4D 5A)
        if (content.Length >= 2 && content[0] == 0x4D && content[1] == 0x5A)
        {
            return "Windows MZ Executable";
        }

        // Linux ELF (7F 45 4C 46)
        if (content.Length >= 4 &&
            content[0] == 0x7F && content[1] == 0x45 && content[2] == 0x4C && content[3] == 0x46)
        {
            return "Linux ELF Executable";
        }

        // Java class files share the magic number of universal binaries. Bytes 4 to 7 hold the class file version, at
        // least 45, where a universal binary has its small number of architectures.
        if (content.Length >= 8 && content[..4].SequenceEqual((ReadOnlySpan<byte>)[0xCA, 0xFE, 0xBA, 0xBE]) && content[7] >= 45)
        {
            return "Java Class File";
        }

        // Images
        if (content.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) ||
            content.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]) ||
            // "GIF89a = 1" is also the beginning of a script
            ((content.StartsWith("GIF87a"u8) || content.StartsWith("GIF89a"u8)) && !IsPredominantlyText(content)) ||
            content.StartsWith("II*\0"u8) || content.StartsWith("MM\0*"u8) ||
            (content.StartsWith("BM"u8) && content.Length > 26 && content.Slice(6, 4).SequenceEqual((ReadOnlySpan<byte>)[0, 0, 0, 0])) ||
            (content.Length > 22 && content[..2].SequenceEqual((ReadOnlySpan<byte>)[0, 0]) && content[2] is 1 or 2 && content[3] == 0 && content[4] > 0 && content[5] == 0) ||
            (content.Length > 44 && content.StartsWith((ReadOnlySpan<byte>)[1, 0, 0, 0]) && content.Slice(40, 4).SequenceEqual(" EMF"u8)) || content.StartsWith((ReadOnlySpan<byte>)[0xD7, 0xCD, 0xC6, 0x9A]) ||
            (content.StartsWith("RIFF"u8) && content.Length >= 12 && content.Slice(8, 4).SequenceEqual("WEBP"u8)) || Picture.IsPhotoOfPhone(content))
        {
            return ImageType;
        }

        if (content.StartsWith("OTTO\0"u8) || content.StartsWith("ttcf\0"u8) || content.StartsWith("wOFF"u8) || content.StartsWith("wOF2"u8) || content.StartsWith((ReadOnlySpan<byte>)[0, 1, 0, 0, 0]))
        {
            return FontType;
        }

        // A script can start with these letters as well, and then it consists of text
        if ((content.StartsWith("ID3"u8) || content.StartsWith("OggS"u8) || content.StartsWith("RIFF"u8) ||
             (content.Length >= 12 && content.Slice(4, 4).SequenceEqual("ftyp"u8))) && !IsPredominantlyText(content))
        {
            return MediaType;
        }

        // Containers that hide a payload from mail filters
        if (OneNoteFile.IsOneNote(content))
        {
            return ArchiveFiles.OneNote;
        }

        if (CabinetFile.Is(content))
        {
            return ArchiveFiles.Cabinet;
        }

        if (SignedFile.Detect(content) is { } signature)
        {
            return signature;
        }

        if (TnefFile.IsTnef(content))
        {
            return ArchiveFiles.Tnef;
        }

        // macOS Mach-O / Universal Binary
        if (content.Length >= 4 &&
            ((content[0] == 0xFE && content[1] == 0xED && content[2] == 0xFA && (content[3] == 0xCE || content[3] == 0xCF)) ||
             ((content[0] == 0xCE || content[0] == 0xCF) && content[1] == 0xFA && content[2] == 0xED && content[3] == 0xFE) ||
             (content[0] == 0xCA && content[1] == 0xFE && content[2] == 0xBA && content[3] == 0xBE)))
        {
            return "macOS Mach-O Executable";
        }

        if (IsShortcut(content))
        {
            return LnkType;
        }

        // OLE2 Compound Document / MSI (D0 CF 11 E0)
        if (IsCompound(content))
        {
            return OleType;
        }

        // ZIP / Office Open XML (PK..)
        if (content.Length >= 4 &&
            content[0] == 0x50 && content[1] == 0x4B &&
            ((content[2] == 0x03 && content[3] == 0x04) ||
             (content[2] == 0x05 && content[3] == 0x06) ||
             (content[2] == 0x07 && content[3] == 0x08)))
        {
            var probeLen = Math.Min(content.Length, 4096);
            var probe = Encoding.Latin1.GetString(content[..probeLen]);
            if (probe.Contains("[Content_Types].xml", StringComparison.OrdinalIgnoreCase) ||
                probe.Contains("word/", StringComparison.OrdinalIgnoreCase) ||
                probe.Contains("xl/", StringComparison.OrdinalIgnoreCase) ||
                probe.Contains("ppt/", StringComparison.OrdinalIgnoreCase))
            {
                return ArchiveFiles.OfficeDocument;
            }

            return ArchiveFiles.Zip;
        }

        // GZIP (1F 8B)
        if (content.Length >= 2 && content[0] == 0x1F && content[1] == 0x8B)
        {
            return ArchiveFiles.Gzip;
        }

        if (RarFile.Is(content))
        {
            return ArchiveFiles.Rar;
        }

        if (SevenZipFile.Is(content))
        {
            return ArchiveFiles.SevenZip;
        }

        // Scripts are run whatever they begin with
        if (RtfDocument.IsRtf(content) && !IsProgramName(fileName))
        {
            return RtfType;
        }

        // Text / HTML / Script heuristics
        if (IsPredominantlyText(content))
        {
            var text = beginning;
            // Windows does not care about what is in front when it opens these
            if (!IsProgramName(fileName) && EmailParser.LooksLikeEmail(text))
            {
                return EmailType;
            }

            // WinRAR and others open it like an archive
            if (!IsProgramName(fileName) && (EncodedFile().IsMatch(text) || (extension is ".uue" or ".uu" && EmailParser.ReadUuencoded(text).Any())))
            {
                return ArchiveFiles.Uuencoded;
            }

            // Word opens a web archive with the name of a document, too
            if (!IsProgramName(fileName) && EmailParser.LooksLikeWebArchive(content))
            {
                return WebArchiveType;
            }

            var firstLine = text.AsSpan().TrimStart("\uFEFF \t\r\n");
            if (firstLine.StartsWith("BEGIN:VCALENDAR", StringComparison.OrdinalIgnoreCase))
            {
                return CalendarType;
            }

            if (firstLine.StartsWith("[InternetShortcut", StringComparison.OrdinalIgnoreCase) || extension == ".url")
            {
                return ShortcutType;
            }

            if (PageRoot().Match(text).Groups[1].Value.Equals("svg", StringComparison.OrdinalIgnoreCase))
            {
                return SvgType;
            }

            if (text.Contains("<!doctype html", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("<html", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("<script", StringComparison.OrdinalIgnoreCase) ||
                extension is ".html" or ".htm" or ".hta")
            {
                return HtmlType;
            }

            if (LooksLikePowerShell(text, isNote: extension is ".txt" or ".vcf" or ".md" or ".log" or ".json" or ".yml" or ".yaml" or ".ini" or ".cfg" or ".conf" or ".rst" or ".xml"))
            {
                return PowerShellType;
            }

            if (text.Contains("@echo off", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("setlocal", StringComparison.OrdinalIgnoreCase))
            {
                return BatchType;
            }

            if (text.Contains("WScript.Shell", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("CreateObject(", StringComparison.OrdinalIgnoreCase))
            {
                return VbScriptType;
            }

            if (text.StartsWith("#!/bin/sh", StringComparison.Ordinal) ||
                text.StartsWith("#!/bin/bash", StringComparison.Ordinal) ||
                text.StartsWith("#!/usr/bin/env", StringComparison.Ordinal))
            {
                return ShellType;
            }

            return pdf > 0 ? PdfType : "Plain Text";
        }

        return pdf > 0 ? PdfType : UnknownType;
    }

    private static string? ScriptTypeOf(string extension) => extension switch
    {
        ".js" or ".jse" => JavaScriptType,
        ".ps1" or ".psm1" or ".psd1" => PowerShellType,
        ".bat" or ".cmd" => BatchType,
        ".vbs" or ".vbe" => VbScriptType,
        ".wsf" or ".wsc" or ".sct" => ScriptFileType,
        ".sh" or ".bash" or ".zsh" or ".command" or ".tool" => ShellType,
        _ => null
    };

    /// <summary>Notes and logs mention the name and commands of PowerShell without being a script.</summary>
    private static bool LooksLikePowerShell(string text, bool isNote)
    {
        string[] signs = ["Invoke-Expression", "-EncodedCommand", "New-Object", "powershell", "Invoke-WebRequest", "FromBase64String", "Start-Process", "$env:", "[System.", "Set-ExecutionPolicy"];
        var found = signs.Count(sign => text.Contains(sign, StringComparison.OrdinalIgnoreCase));
        return isNote ? found >= 3 : signs.Take(4).Any(sign => text.Contains(sign, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// True for the beginning of something that a browser saves. Text, pictures and pages can be named like that, too, but
    /// a program or an archive that is called a text is not one.
    /// </summary>
    internal static bool StartsLikeAFile(ReadOnlySpan<byte> beginning) => !beginning.IsEmpty && DetectFileType(string.Empty, beginning)
        is not ("Unknown Binary" or "Plain Text" or BatchType or ShellType or ImageType or MediaType or FontType or HtmlType or SvgType
            or JavaScriptType or PowerShellType or VbScriptType or ScriptFileType or EmailType or CalendarType or ShortcutType or WebArchiveType);

    /// <summary>Returns null for anything but a page.</summary>
    private static string? DetectPage(string fileName, ReadOnlySpan<byte> content)
    {
        var extension = ExtensionOf(fileName);
        if (extension is not (".html" or ".htm" or ".xhtml" or ".xht" or ".shtml" or ".hta" or ".svg"))
        {
            return null;
        }

        return IsPredominantlyText(content) || Markup().IsMatch(Encoding.Latin1.GetString(content)) ? extension == ".svg" ? SvgType : HtmlType : null;
    }

    internal static bool IsPicture(ReadOnlySpan<byte> file) => !file.IsEmpty && DetectFileType(string.Empty, file) == ImageType;

    /// <summary>True when the first element is a page or a drawing.</summary>
    internal static bool IsPage(string beginning) => PageRoot().IsMatch(beginning);

    /// <summary>True for names that start a script or a program when someone opens them.</summary>
    internal static bool IsProgramName(string name) => ArchiveInspector.Entry(name).TrimEnd() is var entry && (ArchivedScriptRegex().IsMatch(entry) || ArchivedProgramRegex().IsMatch(entry));

    /// <summary>In which order the files of an archive are read: 0 for those that start something, 2 for those that never do.</summary>
    internal static int UrgencyOf(string path)
    {
        var name = path[(path.LastIndexOfAny(['/', '\\']) + 1)..];
        var extension = ExtensionOf(name);
        return path.Contains("node_modules/", StringComparison.OrdinalIgnoreCase) && name == "package.json" ? 2
            : extension == ".js" ? 1
            : IsProgramName(name) || ScriptTypeOf(extension) is not null || WindowsFile.Detect(name, extension, []) is not (null or WindowsFile.Table) || UnixFile.Detect(extension) is not null || ProjectFile.Detect(name, extension) is not null ? 0
            : extension is ".css" or ".scss" or ".less" or ".map" or ".ts" or ".tsx" or ".jsx" or ".json" or ".txt" or ".md" or ".log" or ".csv" or ".yml" or ".yaml" or ".png" or ".jpg" or ".jpeg" or ".gif" or ".webp" or ".ico" or
                ".woff" or ".woff2" or ".ttf" or ".otf" or ".eot" or ".mp3" or ".mp4" or ".mov" or ".wav" ? 2
            : 1;
    }

    private static bool IsProgram(ReadOnlySpan<byte> content)
    {
        const int headerPointer = 60;
        if (!content.StartsWith("MZ"u8) || content.Length < headerPointer + 4)
        {
            return false;
        }

        var header = BitConverter.ToInt32(content.Slice(headerPointer, 4));
        return header > 0 && header <= content.Length - 4 && content.Slice(header, 4).SequenceEqual("PE\0\0"u8);
    }

    private static bool IsPredominantlyText(ReadOnlySpan<byte> content)
    {
        var probeLen = Math.Min(content.Length, 4096);
        var printable = 0;

        for (var i = 0; i < probeLen; i++)
        {
            var b = content[i];
            if (b == 0x00)
            {
                return false;
            }

            if (b is >= 0x20 and <= 0x7E or (byte)'\r' or (byte)'\n' or (byte)'\t' or >= 0x80)
            {
                printable++;
            }
        }

        return printable >= probeLen * 0.85;
    }

    private static bool IsExtensionMasquerading(string fileName, string detectedType)
    {
        var ext = ExtensionOf(fileName);
        if (string.IsNullOrEmpty(ext))
        {
            return false;
        }

        // A page named like one is what it says, and only a program is not
        var isPage = ext is ".html" or ".htm" or ".svg" or ".xhtml";
        var claimsToBeHarmless = isPage || ext is ".pdf" or ".doc" or ".docx" or ".xls" or ".xlsx" or ".ppt" or ".pptx" or ".rtf" or ".odt" or ".ods" or ".odp" or ".txt" or ".csv" or ".one" or ".eml" or ".msg" or ".ics" or ".vcf" or
            ".jpg" or ".jpeg" or ".png" or ".gif" or ".bmp" or ".webp" or ".tif" or ".tiff" or ".heic" or ".ico" or ".mp3" or ".m4a" or ".wav" or ".mp4" or ".mov" or ".avi" or ".mkv" or ".zip" or ".7z" or ".rar" or ".gz" or ".tar";
        if (!claimsToBeHarmless)
        {
            return false;
        }

        if (isPage)
        {
            return detectedType.Contains("Executable", StringComparison.Ordinal) || detectedType == LnkType;
        }

        return detectedType.Contains("Executable", StringComparison.OrdinalIgnoreCase) ||
               detectedType.Contains("Shortcut (LNK)", StringComparison.OrdinalIgnoreCase) ||
               detectedType.Contains("PowerShell", StringComparison.OrdinalIgnoreCase) ||
               detectedType.Contains("Batch", StringComparison.OrdinalIgnoreCase) ||
               detectedType.Contains("VBScript", StringComparison.OrdinalIgnoreCase) ||
               detectedType.Contains("JavaScript", StringComparison.OrdinalIgnoreCase) ||
               detectedType.Contains("HTML", StringComparison.OrdinalIgnoreCase);
    }

    private static string CarvePrintableStrings(ReadOnlySpan<byte> content, bool isWhole = false)
    {
        var text = new StringBuilder(Math.Min(content.Length, 65536));
        if (isWhole || content.Length <= MaxBytesToCarve)
        {
            CarveInto(text, content);
        }
        else
        {
            CarveInto(text, content[..MaxHeadBytesToCarve]);
            CarveInto(text, content[^MaxTailBytesToCarve..]);
        }

        return text.ToString();
    }

    private static void CarveInto(StringBuilder text, ReadOnlySpan<byte> content)
    {
        const int minimumLength = 4;

        // 1. ASCII
        var runStart = -1;
        for (var i = 0; i <= content.Length; i++)
        {
            if (i < content.Length && content[i] is >= 0x20 and <= 0x7E or (byte)'\t' or (byte)'\r' or (byte)'\n')
            {
                runStart = runStart < 0 ? i : runStart;
            }
            else if (runStart >= 0)
            {
                if (i - runStart >= minimumLength)
                {
                    text.Append(Encoding.ASCII.GetString(content[runStart..i])).Append('\n');
                }

                runStart = -1;
            }
        }

        // 2. UTF-16LE. Strings in .NET metadata start at any offset, so this follows each run instead of a fixed alignment.
        for (var i = 0; i + 1 < content.Length;)
        {
            var end = i;
            while (end + 1 < content.Length && content[end + 1] == 0 && content[end] is >= 0x20 and <= 0x7E)
            {
                end += 2;
            }

            if ((end - i) / 2 >= minimumLength)
            {
                text.Append(Encoding.Unicode.GetString(content[i..end])).Append('\n');
                i = end;
            }
            else
            {
                i++;
            }
        }
    }

    /// <summary>The sentences in a file that also has other data, such as an old Word document, with the letters outside of ASCII.</summary>
    private static string ShownIn(ReadOnlySpan<byte> content)
    {
        const int minimumLength = 8;
        var shown = new StringBuilder();
        var run = new StringBuilder();
        if (content.Length > MaxBytesToCarve)
        {
            return $"{ShownIn(content[..MaxHeadBytesToCarve])}\n{ShownIn(content[^MaxTailBytesToCarve..])}";
        }

        // In UTF-16 from the first and from the second byte on, and in the character set of Windows
        for (var i = 0; i + 1 < content.Length; i += 2)
        {
            Add((char)(content[i] | (content[i + 1] << 8)), isWide: true);
        }

        Close(isWide: true);
        for (var i = 1; i + 1 < content.Length; i += 2)
        {
            Add((char)(content[i] | (content[i + 1] << 8)), isWide: true);
        }

        Close(isWide: true);
        foreach (var value in content)
        {
            Add((char)value, isWide: false);
        }

        Close(isWide: false);
        return shown.ToString();

        void Add(char letter, bool isWide)
        {
            // Word has signs of its own for the end of a cell, a line break, and the parts of a link
            if (letter is >= ' ' and <= '~' || (letter >= 0x80 && (!isWide || IsForPeople(letter))))
            {
                run.Append(letter);
            }
            else if (letter is '\r' or '\n' or '\t' or '\a' or '\v' or '\x01' or '\x13' or '\x14' or '\x15' or '\x1E' or '\x1F')
            {
                run.Append(letter is '\r' or '\n' or '\a' or '\v' ? '\n' : letter == '\x1E' ? '-' : letter == '\x1F' ? '\u00AD' : ' ');
            }
            else
            {
                Close(isWide);
            }
        }

        // Other data seldom has many letters of ASCII in a row
        void Close(bool isWide)
        {
            if (run.Length >= minimumLength)
            {
                var text = run.ToString();
                shown.Append(isWide || text.Count(char.IsAscii) >= text.Length / 4 * 3 ? text : string.Empty).Append('\n');
            }

            run.Clear();
        }
    }

    /// <summary>European alphabets, accents, and whatever else a sentence can have. Two letters of ASCII make a Chinese one.</summary>
    private static bool IsForPeople(char letter) => letter is >= '\u00A0' and <= '\u058F' or >= '\u13A0' and <= '\u13FF' or >= '\u1C80' and <= '\u20CF' or >= '\u2100' and <= '\u214F' or >= '\u2460' and <= '\u24FF' or >= '\uD800' and <= '\uDFFF' or '\uFEFF' or >= '\uFF00' and <= '\uFFEF';

    private static bool IsCompiled(string type) => type.EndsWith("Executable", StringComparison.Ordinal) || type.EndsWith("(MZ/PE)", StringComparison.Ordinal) || type == "Java Class File";

    private static List<string> EvaluateRule(StaticYaraRule rule, string fileName, string[] texts, HashSet<string> present, bool isCompiled)
    {
        var matches = new List<string>();

        if (rule.MatchAgainstFileNameOnly)
        {
            if (rule.RegexPattern is not null)
            {
                var regexMatch = rule.RegexPattern.Match(fileName);
                if (regexMatch.Success)
                {
                    matches.Add(regexMatch.Value);
                }
            }

            return matches;
        }

        if (rule.RegexPattern is not null && (rule.HasPatternForPrograms || !isCompiled))
        {
            var regexMatch = texts.Select(text => rule.RegexPattern.Match(text)).FirstOrDefault(match => match.Success);
            if (regexMatch is not null)
            {
                matches.Add(LineLabel().Replace(regexMatch.Value, string.Empty).Trim());
            }
        }

        foreach (var indicator in rule.Indicators)
        {
            if (present.Contains(indicator) && !(isCompiled && rule.NotInPrograms.Contains(indicator, StringComparer.Ordinal)))
            {
                matches.Add(indicator.Trim());
            }
        }

        return matches.Count >= rule.MinimumMatches && (rule.AnyOf.Length == 0 || matches.Any(rule.AnyOf.Contains)) ? matches : [];
    }

    internal sealed record StaticYaraRule(
        string RuleId,
        string RuleName,
        string Severity,
        string Description,
        string[] Indicators,
        int MinimumMatches = 1,
        Regex? RegexPattern = null,
        bool MatchAgainstFileNameOnly = false,
        string[]? OnlyForTypes = null)
    {
        /// <summary>Indicators that say something in a script or document, while many ordinary programs have them.</summary>
        public string[] NotInPrograms { get; init; } = [];

        public bool HasPatternForPrograms { get; init; } = true;

        /// <summary>At least one of these has to be among the matches.</summary>
        public string[] AnyOf { get; init; } = [];
    }

    private static readonly IReadOnlyList<StaticYaraRule> BuiltInRules =
    [
        new StaticYaraRule(
            "NL-YARA-001",
            "PowerShell_Encoded_Or_DownloadCradle",
            "High",
            "It runs PowerShell in a hidden or encoded way, or downloads and runs code in memory.",
            [
                "-EncodedCommand", "DownloadString", "DownloadFile",
                InvokeExpression, "Invoke-WebRequest", "IEX(", "IEX (",
                "FromBase64String", "-ep bypass", "-ExecutionPolicy Bypass",
                "Net.WebClient", "-w hidden"
            ],
            MinimumMatches: 1,
            RegexPattern: EncodedCommandRegex())
        {
            NotInPrograms = ["DownloadString", "DownloadFile", "FromBase64String", "Net.WebClient", "Invoke-WebRequest"]
        },

        new StaticYaraRule(
            "NL-YARA-002",
            "LOLBin_Proxy_Execution",
            "High",
            "It calls Windows tools that attackers use to download and start programs unnoticed.",
            [
                "mshta.exe", "mshta ", "certutil.exe", "certutil ",
                "bitsadmin.exe", "bitsadmin ", "rundll32.exe", "rundll32 ",
                "regsvr32 /s /n /u", "wmic process call create"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            MacroRule,
            "Office_VBA_Macro_AutoExecution",
            "High",
            "It contains macro code that runs as soon as the document is opened, or that starts other programs.",
            [
                "WScript.Shell", "CreateObject(\"WScript", OfficeText.AutomaticMacro
            ],
            MinimumMatches: 1,
            RegexPattern: AutomaticMacroRegex())
        {
            HasPatternForPrograms = false
        },

        new StaticYaraRule(
            "NL-YARA-004",
            "Credential_Stealer_LSASS_Mimikatz",
            "Critical",
            "It names tools or techniques that steal passwords from memory.",
            [
                "mimikatz", "sekurlsa", "logonpasswords", "lsass.exe",
                "comsvcs.dll", "ntds.dit"
            ],
            MinimumMatches: 1,
            RegexPattern: MemoryDumpRegex()),

        // Crash reporters use the others as well, but not on the program that knows the passwords
        new StaticYaraRule(
            "NL-YARA-004",
            "Credential_Stealer_LSASS_Mimikatz",
            "Critical",
            "It names tools or techniques that steal passwords from memory.",
            ["lsass", "MiniDump", "procdump"],
            MinimumMatches: 2)
        {
            AnyOf = ["lsass"]
        },

        new StaticYaraRule(
            "NL-YARA-005",
            "C2_Framework_CobaltStrike_Meterpreter",
            "Critical",
            "It contains traces of Cobalt Strike or Metasploit, with which attackers control a computer remotely.",
            [
                "ReflectiveLoader", "beacon.dll", "beacon.x64.dll",
                "meterpreter", "metasploit", "metsrv", "spawnto_x64"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-006",
            "Ransomware_Recovery_Inhibition",
            "Critical",
            "It deletes backups or turns off recovery, as ransomware does before it encrypts.",
            [
                "vssadmin delete shadows", "vssadmin.exe delete shadows",
                "wbadmin delete catalog", "wmic shadowcopy delete",
                "bcdedit /set", "recoveryenabled no"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-007",
            "HTML_Smuggling_Dropper",
            "High",
            "The page builds a file in the browser, which gets it past filters for downloads.",
            [
                "atob(", "Blob(", "createObjectURL", "msSaveOrOpenBlob", "Uint8Array"
            ],
            MinimumMatches: 2,
            OnlyForTypes: [HtmlType, SvgType, WebArchiveType]),

        new StaticYaraRule(
            "NL-YARA-008",
            "PE_Process_Injection_APIs",
            "High",
            "It uses functions that place code inside another running program.",
            [
                "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext"
            ],
            MinimumMatches: 2)
        {
            // Debuggers and the runtime of .NET use the others
            AnyOf = ["WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection"]
        },

        new StaticYaraRule(
            "NL-YARA-009",
            "Reverse_Shell_Payload",
            "Critical",
            "It opens a command line on this computer to someone on the network.",
            [
                "/dev/tcp/", "bash -i >&",
                "mkfifo /tmp/", "socat exec:"
            ],
            MinimumMatches: 1,
            RegexPattern: ReverseShellRegex()),

        new StaticYaraRule(
            RuleAboutName,
            "Double_Extension_Lure_Filename",
            "High",
            "Its name makes a program or script look like a document.",
            [],
            MinimumMatches: 1,
            RegexPattern: DoubleExtensionRegex(),
            MatchAgainstFileNameOnly: true),

        new StaticYaraRule(
            "NL-YARA-011",
            "Defense_Evasion_AMSI_ETW_Tampering",
            "Critical",
            "It tries to switch off or get around Microsoft Defender or Windows logging.",
            [
                "AmsiScanBuffer", "amsiInitFailed", "EtwEventWrite",
                "DisableRealtimeMonitoring", "Set-MpPreference", "Add-MpPreference"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-012",
            "Persistence_ScheduledTask_Or_RunKey",
            "Medium",
            "It arranges to be started again after a restart.",
            [
                "schtasks /create", "CurrentVersion\\Run", "New-ScheduledTask",
                "CurrentVersion\\RunOnce"
            ],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-013",
            "PDF_Active_Content",
            "Medium",
            "The PDF runs a script, starts a program or carries another file.",
            ["/JavaScript", "/JS (", "/JS(", "/Launch", "/EmbeddedFile"],
            MinimumMatches: 1,
            OnlyForTypes: [PdfType]),

        new StaticYaraRule(
            "NL-YARA-014",
            "Office_Macro_Project",
            "High",
            "The Office document contains macros.",
            ["_VBA_PROJECT", "vbaProject.bin", "xl/macrosheets/", LegacyOffice.MacroSheet, LegacyOffice.Macros, "macrosPresent=\"yes\""],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-015",
            "Office_Equation_Editor_Object",
            "High",
            "It contains an Equation Editor object, which exploits for CVE-2017-11882 and CVE-2018-0802 use.",
            ["Equation.3"],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-016",
            "Office_Remote_Template_Or_Object",
            "High",
            "The Office document loads a template, object, frame or data from another server when it is opened.",
            [],
            MinimumMatches: 1,
            RegexPattern: ExternalPartRegex()),

        new StaticYaraRule(
            "NL-YARA-017",
            "Archive_Contains_Script_Or_Shortcut",
            "High",
            "The archive delivers a script, shortcut or another file that makes Windows do something with a double click.",
            [],
            MinimumMatches: 1,
            RegexPattern: ArchivedScriptRegex()),

        new StaticYaraRule(
            "NL-YARA-018",
            "Archive_Contains_Program",
            "Medium",
            "The archive delivers a program, installer or disk image.",
            [],
            MinimumMatches: 1,
            RegexPattern: ArchivedProgramRegex()),

        new StaticYaraRule(
            "NL-YARA-019",
            "Archive_Password_Protected",
            "Medium",
            "The archive is protected with a password, which keeps mail filters from reading it.",
            ["archive entry is encrypted"],
            MinimumMatches: 1),

        new StaticYaraRule(
            "NL-YARA-020",
            "Office_DDE_Command",
            "High",
            "The document starts another program when its fields are updated (DDE).",
            [],
            MinimumMatches: 1,
            RegexPattern: OfficeDdeRegex()),

        new StaticYaraRule(
            "NL-YARA-021",
            "SVG_Active_Content",
            "High",
            "The picture contains a script, which runs when it is opened in a browser.",
            [],
            MinimumMatches: 1,
            RegexPattern: SvgScriptRegex(),
            OnlyForTypes: [SvgType]),

        new StaticYaraRule(
            "NL-YARA-022",
            "Shortcut_To_File_Share",
            "High",
            "The file loads something from a computer outside the organisation. Windows also sends that computer the user's password hash.",
            [],
            MinimumMatches: 1,
            RegexPattern: ShortcutTargetRegex()),

        new StaticYaraRule(
            "NL-YARA-023",
            "Shortcut_Starts_A_Command",
            "High",
            "The file tells a program of the computer to run a command, while it looks like a document or a folder.",
            [],
            MinimumMatches: 1,
            RegexPattern: ShortcutCommandRegex()),

        new StaticYaraRule(
            "NL-YARA-024",
            "Remote_Desktop_Gets_The_Drives",
            "High",
            "The file connects to a computer on the internet and gives it access to the files on this one.",
            [],
            MinimumMatches: 1,
            RegexPattern: RemoteDesktopRegex()),

        new StaticYaraRule(
            "NL-YARA-025",
            "Registry_File_Starts_A_Program",
            "High",
            "The file changes settings of Windows so that a program is started or a protection is off.",
            [],
            MinimumMatches: 1,
            RegexPattern: RegistryCommandRegex(),
            OnlyForTypes: [WindowsFile.Registry]),

        new StaticYaraRule(
            "NL-YARA-026",
            "Link_Starts_A_Tool_Of_Windows",
            "High",
            "A link does not open a page but a tool of Windows, which can show files of the attacker or install a program.",
            [],
            MinimumMatches: 1,
            RegexPattern: ToolLinkRegex()),

        new StaticYaraRule(
            LoadingScript,
            "Script_Loads_And_Starts",
            "High",
            "The script fetches something from another computer and runs it, or uses a tool of Windows to start something unnoticed.",
            [],
            MinimumMatches: 1,
            RegexPattern: LoadingScriptRegex()),

        new StaticYaraRule(
            "NL-YARA-028",
            "PDF_Starts_A_Program",
            "High",
            "The PDF starts a program.",
            [],
            MinimumMatches: 1,
            RegexPattern: PdfLaunchRegex(),
            OnlyForTypes: [PdfType]),

        new StaticYaraRule(
            "NL-YARA-029",
            "Profile_Takes_Over_A_Device",
            "High",
            "The file gives a server control over an iPhone, an iPad or a Mac, or sends its traffic there.",
            [],
            MinimumMatches: 1,
            RegexPattern: ProfileRegex(),
            OnlyForTypes: [UnixFile.PropertyList])
    ];

    private const string InvokeExpression = "Invoke-Expression";

    [GeneratedRegex(@"(?<=[\s""'])[\-/\u2013-\u2015]enc(?:o(?:d(?:e(?:d(?:c\w{0,10})?)?)?)?)?[ \t]+[""']?(?:[A-Za-z0-9+][A-Za-z0-9+/=]{3,}|[$%!(][\w%{(])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EncodedCommandRegex();

    /// <summary>Whole words, because "-noautoopen" is an option of other programs.</summary>
    [GeneratedRegex(@"(?:(?<![\w\-.])|(?<=_xlnm\.)|(?<=;N))(?:Auto_?Open|Document_Open|Workbook_Open|AutoExec)(?![\w.]|[""']?\s{0,10}[:=])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AutomaticMacroRegex();

    /// <summary>Told to write all of the memory of a program to a file.</summary>
    [GeneratedRegex(@"\bprocdump(?:64a?)?(?:\.exe)?[""']? (?:[^\r\n]{0,200}? )?-m[a-z]{1,2}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MemoryDumpRegex();

    /// <summary>A connection whose other end gets a command line.</summary>
    [GeneratedRegex(@"(?<![\w\-])(?:nc|ncat|netcat)(?:\.exe)?(?: -\w{1,10}| [\w.\-]{1,100}){0,6}? -\w{0,5}[ec] ?[""']?(?:(?:[\w/.\\:]{0,100}[/\\])?(?:(?:ba|z|da|k|c)?sh|cmd|powershell|pwsh)\b|[$%]\{?\w)|Sockets\.TCPClient\b(?:(?!Sockets\.TCPClient)[\s\S]){0,3000}?\b(?:GetStream|IEX|Invoke-Expression|cmd\.exe|/bin/(?:ba)?sh)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ReverseShellRegex();

    [GeneratedRegex(@"^script loads: .+$", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex LoadingScriptRegex();

    /// <summary>The names and strings of the action follow its kind. Old catalogues open their other documents this way.</summary>
    [GeneratedRegex(@"/Launch(?![\w\-])(?:(?!endobj|/Launch).){0,1000}?(?:/Win(?![\w\-])|\.(?:exe|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|lnk|dll)\b)(?:(?!endobj|/Launch).){0,200}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex PdfLaunchRegex();

    /// <summary>Programs as text that Windows, a server or another system runs.</summary>
    [GeneratedRegex(@"\.(?:py|pyw|pl|rb|php[0-9]?|phtml|ahk|au3|lua|applescript|scpt|desktop|jspx?|aspx?|ashx|asmx|cgi|groovy|tcl|r|gypi?)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OtherLanguage();

    /// <summary>The first element, after a declaration, comments and a document type. Pages contain drawings as well.</summary>
    [GeneratedRegex(@"\A\uFEFF?(?>\s+|<\?[^>]*>|<!--.*?-->|<![A-Za-z](?>[^>\[]*)(?:\[[^\]]*\][^>]*)?>)*<(?:\w+:)?(svg|html)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex PageRoot();

    [GeneratedRegex(@"<(?:!doctype|html|head|body|script|form|iframe|meta|a|svg|\w+:svg)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Markup();

    [GeneratedRegex(@"<script\b|\bon(?:load|error|click|begin|mouse\w{2,5}|focus\w{0,2})\s*=|javascript:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SvgScriptRegex();

    [GeneratedRegex(@"^shortcut command: .+$", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex ShortcutCommandRegex();

    [GeneratedRegex(@"^remote desktop gets the drives: .+$", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex RemoteDesktopRegex();

    [GeneratedRegex(@"^profile takes over: .+$", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex ProfileRegex();

    [GeneratedRegex(@"^registry command: .+$", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex RegistryCommandRegex();

    [GeneratedRegex(@"(?:^|[""'=(]\s*|external \w+: |address (?:of a link|that is loaded): |URI:)(?:search-ms|ms-msdt|ms-officecmd|ms-appinstaller):[^\s""'<>]{3,200}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex ToolLinkRegex();

    [GeneratedRegex(@"^external (?:attachedTemplate|oleObject|frame|query|addIn): .{0,300}", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex ExternalPartRegex();

    /// <summary>What marks a line for a rule says no more than the description of the rule.</summary>
    [GeneratedRegex(@"^(?:archive entry|office field|shortcut command|shortcut to a file share|script loads|remote desktop gets the drives|registry command|external (?=\w+: ))(?:: )?", RegexOptions.CultureInvariant)]
    private static partial Regex LineLabel();

    [GeneratedRegex(@"^internal (?:attachedTemplate|oleObject|frame): ", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex InternalTarget();

    [GeneratedRegex(@"^shortcut to a file share: [^\r\n]{0,200}", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex ShortcutTargetRegex();

    /// <summary>A browser loads the style of an XML file as soon as it opens it, and other programs its document type.</summary>
    [GeneratedRegex(@"(?:<\?xml-stylesheet\b[^>]{0,500}?\bhref\s*=\s*|<!DOCTYPE\s+[^\s>\[]{1,200}\s+(?:SYSTEM|PUBLIC\s+(?:""[^""<]{0,500}""|'[^'<]{0,500}'))\s*)[""']([^""']{3,500})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StyleSheet();

    /// <summary>What only XML has: other prefixes, letters as numbers, abbreviations and text that is taken as it is.</summary>
    [GeneratedRegex(@"\bxmlns:|&#|<!ENTITY|<!ATTLIST|<!\[CDATA\[", RegexOptions.CultureInvariant)]
    private static partial Regex PlainXmlPart();

    /// <summary>Paths in an Internet shortcut can have forward slashes as well.</summary>
    [GeneratedRegex(@"^(?:URL|IconFile|WorkingDirectory)[ \t]*=[ \t]*([^\r\n]{3,500})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex ShortcutTarget();

    [GeneratedRegex(@"<(/?)[A-Za-z_][\w.\-]{0,40}:", RegexOptions.CultureInvariant)]
    private static partial Regex PrefixedTag();

    [GeneratedRegex(@"^office field: .+$", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex OfficeDdeRegex();

    [GeneratedRegex(@"^archive entry: .*\.(?:js|jse|vbs|vbe|ws|wsf|wsh|wsc|sct|hta|lnk|ps1|bat|cmd|scr|pif|com|cpl|chm|url|website|scf|msc|reg|rdp|iqy|slk|pyw|jnlp|diagcab|library-ms|search-ms|searchconnector-ms|settingcontent-ms|appref-ms|application|appinstaller|ahk|a3x|shb|shs|gadget|terminal|inetloc|fileloc|mobileconfig)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex ArchivedScriptRegex();

    [GeneratedRegex(@"^archive entry: .*\.(?:exe|dll|ocx|msi|msp|msix|msixbundle|appx|appxbundle|jar|iso|img|vhdx?|xll|wll|one|onepkg|dmg|pkg|mpkg|apk|xapk|ipa)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex ArchivedProgramRegex();

    /// <summary>In the archive of a program, all of these are ordinary. Nobody has a reason to send one on its own.</summary>
    [GeneratedRegex(@"^archive entry: .*\.(?:au3|command|tool|csh|ksh|scptd?|applescript|workflow|webloc|desktop|vb|psc[12]|msh[12]?|vsmacros|pyzw?|py[co]|hlp|inf|ins|isp|job|prf|xbap)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex AttachedScriptRegex();

    /// <summary>Also databases and projects, which can start programs as soon as they are opened.</summary>
    [GeneratedRegex(@"^archive entry: .*\.(?:ms[tu]|cab|sys|drv|class|deb|rpm|flatpak|snap|appimage|run|crx|xpi|vsix|oxt|odb|air|aab|md[abew]|mdz|accd[abe]|ad[ep]|(?:cs|vb|fs|vcx)proj|sln)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex AttachedProgramRegex();

    [GeneratedRegex(@"(?:\.(?:pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png)|\uFFFD[^.\uFFFD]{0,300})\.(?:exe|scr|bat|cmd|ps1|vbs|vbe|js|jse|lnk|hta|msi|com|pif|iso|img)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DoubleExtensionRegex();
}
