using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>Emails: who sent it, where its links really go, and what is attached.</summary>
public sealed partial class StaticArtifactAnalyzer
{
    private const string EmailType = "Email Message";
    private const string OutlookEmailType = "Outlook Email Message";
    private const int MaxAttachments = 50;
    private const int MaxSenders = 10;
    private const int MaxNesting = 3;
    private const int TypeProbeLength = 8192;

    // Room for a greeting. Phishing puts its whole text into the picture, where filters do not read it.
    private const int MaxTextOfPictureEmail = 100;

    /// <summary>True for the source of an email, judging by its first lines.</summary>
    public static bool LooksLikeEmail(string text) => EmailParser.LooksLikeEmail(text.Length > TypeProbeLength ? text[..TypeProbeLength] : text);

    /// <summary>How much of a text is read as its reader sees it. Whoever forwards something writes a few words above it at most.</summary>
    private const int MaxSeen = 20_000;

    private StaticArtifactAnalysisResult AnalyzeEmail(
        string fileName,
        string detectedType,
        long size,
        ParsedEmail email,
        (string Sha256, string Sha1, string Md5) hashes,
        double entropy,
        DateTimeOffset analyzedAt,
        int depth,
        AnalysisBudget budget)
    {
        var steps = new Steps(_onError);
        var html = steps.Run(() => HtmlReader.Read(email.Html), HtmlReader.Read(string.Empty));
        var links = html.Links.Select(link => link with { Target = LinkWrappers.Unwrap(link.Target) }).ToList();
        var shownSenders = email.Headers.Where(h => h.Name.Equals("From", StringComparison.OrdinalIgnoreCase)).SelectMany(h => SendersIn(h.Value))
            .GroupBy(s => s.Address, StringComparer.OrdinalIgnoreCase).Select(g => (Name: string.Join(' ', g.Select(s => s.Name).Distinct(StringComparer.Ordinal)), Address: g.Key)).Take(MaxSenders).ToList();

        // Mail programs differ in whom they show when there are several. So the stranger counts, and the others are what it calls itself.
        (string Name, string Address) sender = shownSenders.OrderBy(s => WellKnownDomains.IsWithin(DomainOf(s.Address), budget.OwnDomains)).FirstOrDefault((string.Empty, string.Empty));
        sender = shownSenders.Count > 1 ? (string.Join(' ', shownSenders.Where(s => s.Address != sender.Address).Select(s => s.Address).Append(sender.Name)), sender.Address) : sender;

        // An answer goes to all of them, so a familiar one must not hide another
        var replies = email.Headers.Where(h => h.Name.Equals("Reply-To", StringComparison.OrdinalIgnoreCase)).SelectMany(h => SendersIn(h.Value, ';')).Select(r => r.Address)
            .Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxSenders).ToList();

        // Only the topmost result was written by the receiving server. The sender may have added others below it. The server also
        // repeats what the sender says of itself, and "dmarc=pass@evil.example" is an address. So a result counts where one
        // begins, but one that failed counts everywhere.
        var checks = email.Header("Authentication-Results");
        var checksOfServer = WithoutRemarks(checks);
        var authentication = string.Join(' ', ResultOfCheck().Matches(checksOfServer).Select(m => m.Groups["result"].Value)
            .Concat(AuthenticationResult().Matches(checks).Select(m => m.Value).Where(r => r.EndsWith("fail", StringComparison.OrdinalIgnoreCase)))
            .Select(r => r.ToLowerInvariant()).Distinct(StringComparer.Ordinal));

        // Outlook can show a text that behaves like a document, with fields and objects in it
        var rich = email.RichText ?? OfficeContents.None;
        links.AddRange(rich.Links.Select(link => link with { Target = LinkWrappers.Unwrap(link.Target) }));

        // Anyone can write a recipient into an email, so a file on a server of theirs is only something that was not read
        // All of them have to be in one organisation, so an additional one does not help
        var recipients = EmailAddress().Matches($"{email.All("To")}\n{email.All("Cc")}").Select(m => PhishingInspector.GetRegistrableDomain(DomainOf(m.Value))).Where(d => d.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxAttachments).ToList();
        recipients = recipients.Count == 1 ? recipients : [];
        string[] ours = [.. budget.OwnDomains, .. recipients];

        // An attacker can write to an address at the site that the email leads to. Only what is configured is certain.
        var certainlyOurs = budget.OwnDomains.Count > 0 ? budget.OwnDomains : ours;
        var shares = html.Shares.Concat(html.Links.Select(l => l.Target)).Where(a => NetworkShare.IsExternal(a, budget.OwnDomains, isPage: true))
            .Concat(rich.Links.Select(l => l.Target).Concat(ListedAddresses(rich.Listing, OfficeText.LoadedAddress)).Concat(ListedAddresses(rich.Listing, OfficeText.LinkedAddress)).Where(a => NetworkShare.IsExternal(a, budget.OwnDomains)))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToLookup(a => NetworkShare.IsExternal(a, recipients));
        var unclear = new List<string>();

        // Whoever attaches an email can have written the results of its checks
        var isTrusted = budget.TrustsHeaders;

        // Exchange does not sign what stays in the organisation. It takes this header out of everything that comes from outside,
        // and other servers leave it as the sender wrote it. The first line about the way of the email is the receiving server's.
        var isInternal = isTrusted && email.Header("X-MS-Exchange-Organization-AuthAs").Trim().Equals("Internal", StringComparison.OrdinalIgnoreCase) && ServerOfExchange().IsMatch(ReceivingServer().Match(WithoutRemarks(email.Header("Received"))).Value) &&
            !authentication.Contains("fail", StringComparison.Ordinal) && !authentication.Contains("pass", StringComparison.Ordinal);

        // A gateway that changes an email breaks its signature. Exchange then takes the word of the gateway, when an administrator
        // has told it to, and writes that behind the failed checks.
        var isVouchedFor = isTrusted && authentication.Contains("dmarc=fail", StringComparison.Ordinal) && authentication.Contains("compauth=pass", StringComparison.Ordinal) && !authentication.Contains("compauth=fail", StringComparison.Ordinal) && AcceptedSeal().IsMatch(checks);

        // The server says whom it has checked, and that can be another one than the one who is shown
        var isAboutSender = sender.Address.Length == 0 || !CheckedSender().Matches(checksOfServer).Any(m => OrganisationOf(m.Groups["domain"].Value) != OrganisationOf(DomainOf(sender.Address)));
        var isConfirmed = shownSenders.Count < 2 && isAboutSender && (isInternal || (isTrusted && !authentication.Contains("dmarc=fail", StringComparison.Ordinal) &&
            (authentication.Contains("dmarc=pass", StringComparison.Ordinal) || authentication.Contains("dmarc=bestguesspass", StringComparison.Ordinal) || IsSignedBy(checksOfServer, DomainOf(sender.Address)))));
        var isFromUs = isConfirmed && (WellKnownDomains.IsWithin(DomainOf(sender.Address), budget.OwnDomains) || (isInternal && budget.OwnDomains.Count == 0));

        // An email that comes back, or that a partner attaches, says of itself that it is from here. That is no proof, and no fraud either.
        var saysItIsConfirmed = !isTrusted && (authentication.Contains("pass", StringComparison.Ordinal) || email.Header("X-MS-Exchange-Organization-AuthAs").Length > 0) && !authentication.Contains("fail", StringComparison.Ordinal);
        var saysItIsFromUs = !isTrusted && WellKnownDomains.IsWithin(DomainOf(sender.Address), budget.OwnDomains) && !authentication.Contains("fail", StringComparison.Ordinal);
        const int maxWords = 2_000_000;
        var words = steps.Run(() => string.Join('\n', ((string[])[email.Subject, html.Text, email.PlainText]).Select(text => ReadableText.Unwrapped(ReadableText.Of(text[..Math.Min(text.Length, maxWords)])))), string.Empty);
        var commands = words.Replace("^", string.Empty, StringComparison.Ordinal).Replace("`", string.Empty, StringComparison.Ordinal);
        var isRequest = steps.Run(() => RunRequest().IsMatch(words), true);

        // A page can write a command in pieces, and the command line passes over some signs
        var named = steps.Run(() => EvaluateRules([EmailType], fileName, $"{email.PlainText}\n{email.Html}", LineEnd().Replace(commands, " ")).ToList(), []);
        var matches = steps.Run(() => EvaluateRules([EmailType], fileName, rich.Listing, string.Join('\n', links.Select(l => l.Target).Distinct(StringComparer.Ordinal))).ToList(), [])
            // Nothing in the text of an email runs. Colleagues and newsletters write about commands, and only some senders want them to be run.
            .UnionBy(named.Where(m => isRequest || !IsAboutCommands(m.RuleId)), m => m.RuleId)
            .Concat(steps.Run(() => CheckSender(sender, replies, authentication, BrandImpersonation.WithNamesOf(budget.OwnDomains), budget.OwnDomains, ours, isConfirmed || saysItIsConfirmed, isFromUs || saysItIsFromUs, isVouchedFor, unclear).ToList(), []))
            .Concat(steps.Run(() => CheckLinks(links, ours, isConfirmed || saysItIsConfirmed ? DomainOf(sender.Address) : null, unclear).ToList(), []))
            .Concat(CheckAttachmentNames(email.Attachments))
            .Concat(CheckReminder(email.ReminderSound))
            .Concat(CheckForm(html))
            .Concat(CheckShares(shares[true]))
            .ToList();
        budget.PictureProblems = PictureProblem.None;
        var codesInPage = steps.Run(() => ReadCodesInPage(email.Html, budget).Concat(ReadCodes(CodeDrawing.InText(email.PlainText, budget), budget)).Distinct(StringComparer.Ordinal).ToList(), []);
        var pictureProblems = DescribeProblems(budget.PictureProblems, "in the email").ToList();
        var hasPicture = codesInPage.Count > 0 || email.Html.Contains("<img", StringComparison.OrdinalIgnoreCase) || email.Attachments.Any(a => a.Message is null && DetectFileType(a.Name, a.Content) == ImageType);
        var shown = email.Html.Length > 0 ? $"{html.Text} {string.Join(' ', html.Links.Select(l => l.Text))}" : email.PlainText;
        string? hiddenHtmlText = null;
        var asSeen = email.Html.Length > 0
            ? steps.Run(() => HtmlReader.ReadShown(email.Html, MaxSeen, out hiddenHtmlText), string.Empty)
            : email.PlainText[..Math.Min(email.PlainText.Length, MaxSeen)];
        var mayShowCode = hasPicture || email.Attachments.Count > 0 || email.Html.Contains("<svg", StringComparison.OrdinalIgnoreCase);
        var asksToScan = mayShowCode ? ScanRequest().Match(ReadableText.Of($"{email.Subject}\n{shown}")) : Match.Empty;
        if (asksToScan.Success)
        {
            matches.Add(new YaraRuleMatch(
                "NL-MAIL-007", "Email_Asks_To_Scan_A_Code", "Medium",
                "The email asks its reader to scan a code. Its address opens on a phone, outside the protection of the computer.", [asksToScan.Value.Trim()]));
        }

        if (email.HasDirectionOverride
            || email.Attachments.Any(a => CaseExplainer.HasDirectionOverride(a.Name))
            || links.Any(l => CaseExplainer.HasDirectionOverride(l.Target)))
        {
            matches.Add(new YaraRuleMatch(
                "NL-MAIL-017", "Email_Uses_Direction_Override", "High",
                "The email uses suspicious Unicode text-direction override or unbalanced/misplaced isolate characters to disguise a sender name, subject, link, or attachment name.",
                ["Unicode BiDi override/isolate"]));
        }

        // The texts of the links are behind the others there, and here, they are where they stand
        var (readings, cutWord) = email.Html.Length > 0 ? steps.Run(() => HtmlReader.ReadInOrder(email.Html, Lures.MaxText), ([], null)) : ([], null);
        string[] inOrder = [.. readings.Select(reading => $"{email.Subject}\n{reading}")];
        var letter = new Lures.Readings($"{email.Subject}\n{shown.AsSpan(0, Math.Min(shown.Length, Lures.MaxText))}", inOrder);

        // An email can say something else as plain text
        var both = new Lures.Readings(words, null);
        matches.AddRange(steps.Run(() => Lures.InEmail(letter, links.Select(l => l.Target), DomainOf(sender.Address), isFromUs || saysItIsFromUs).ToList(), []));
        if (!isFromUs && !saysItIsFromUs && steps.Run(() => Lures.DescribeCall(letter, DomainOf(sender.Address)), null) is { } call)
        {
            unclear.Add(call);
        }

        if (saysItIsFromUs)
        {
            unclear.Add($"The attached email names a sender in your organisation. Whoever attached it can have written that, so a forged one {AnalysisGap.Marker}.");
        }

        const int maxFindingSubject = 180;
        var summarySubject = email.Subject;
        if (summarySubject.Length > maxFindingSubject)
        {
            var cut = maxFindingSubject;
            if (char.IsHighSurrogate(summarySubject[cut - 1]))
            {
                cut--;
            }

            summarySubject = $"{summarySubject[..cut]}… ({summarySubject.Length} chars)";
        }
        var findings = new List<string> { $"Email from {email.All("From")}, subject \"{summarySubject}\". Sender checks: {(isInternal && isFromUs ? "none, because Exchange marked it as sent inside the organisation" : authentication.Length == 0 ? "none recorded" : isTrusted ? authentication : $"{authentication}, which whoever attached the email can have written")}." };
        findings.AddRange(matches.Select(Describe));
        if (named.Where(m => matches.TrueForAll(known => known.RuleId != m.RuleId)).SelectMany(m => m.MatchedIndicators).Distinct(StringComparer.OrdinalIgnoreCase).Take(3).ToList() is { Count: > 0 } mentioned)
        {
            // Somebody can ask for it in a picture, or in words that are not known here
            var canBeRun = !isFromUs && steps.Run(() => named.Exists(m => m.MatchedIndicators.Any(command => IsReadyToRun(commands, command, IsAboutPrograms(m.RuleId)))), true);
            findings.Add($"The text names commands that attackers use ('{string.Join("', '", mentioned.Select(i => ArchiveInspector.Printable(i.Trim())))}'). Nothing in the text of an email runs by itself, and no request to run them was recognised{(canBeRun ? $", so one {AnalysisGap.Marker}" : string.Empty)}.");
        }

        else if (!isFromUs && !matches.Exists(m => IsAboutCommands(m.RuleId)) && steps.Run(() => CommandWindow().Matches(words).Take(MaxWindows).Any(m => !SecretRequest.IsAboutAttackersAt(words, m.Index)), true))
        {
            findings.Add($"The email asks its reader to open the window for commands or to paste something into it, as attackers do. What is to be run was not recognised, so something {AnalysisGap.Marker}.");
        }

        if (!isFromUs && matches.TrueForAll(m => m.RuleId != "NL-MAIL-014") && steps.Run(() => Lures.NamesNewBankAccount(letter) || Lures.NamesNewBankAccount(both), true))
        {
            findings.Add($"The email has a bank account in it and says that one is new or has changed, so a fraud {AnalysisGap.Marker}. Call the sender under a number that you already have.");
        }

        if (!isFromUs && cutWord is not null)
        {
            findings.Add($"The email hides something inside of its words ('{ArchiveInspector.Printable(cutWord)}'), which a filter reads and a person does not, so what it wants {AnalysisGap.Marker}.");
        }

        if (!isFromUs && steps.Run(() => Lures.AsksForSecret(letter) || Lures.AsksForSecret(both), true))
        {
            findings.Add($"The email asks its reader to send a password or a code, which nobody else needs, so the theft of an account {AnalysisGap.Marker}.");
        }

        if (html.Text.Length > maxWords || email.PlainText.Length > maxWords || shown.Length > Lures.MaxText)
        {
            findings.Add($"The email has more text than is searched, so something in it {AnalysisGap.Marker}.");
        }

        findings.AddRange(unclear.Distinct(StringComparer.Ordinal).Take(3));
        var ownScore = matches.Sum(match => ScoreOf(match.Severity));
        var reasons = new List<RiskReason>();
        if (matches.Count(match => match.RuleId.StartsWith("NL-MAIL-", StringComparison.Ordinal) && match.Severity == "High") > 1)
        {
            // Each has an innocent explanation on its own, such as a mailing list or a click counter. Two together do not.
            reasons.Add(new RiskReason(15, "Several strong signs of phishing occur together."));
        }

        if (rich.Evasion is { } evasion)
        {
            reasons.Add(new RiskReason(25, evasion));
        }

        // Mail programs do not open these, but whoever wrote one had a reason to
        var hiddenPages = steps.Run(() => EncodedText.Decode(string.Join('\n', links.Select(l => l.Target).Where(t => t.StartsWith("data:", StringComparison.OrdinalIgnoreCase)))), new HiddenText(string.Empty, true));
        if (hiddenPages.HoldsPage)
        {
            reasons.Add(new RiskReason(20, "A link in the email holds a whole page in encoded text, which keeps its address from filters."));
        }

        ownScore += reasons.Sum(r => r.Points);
        findings.AddRange(reasons.Select(r => r.Text));

        if (shares[false].FirstOrDefault() is { } ownShare)
        {
            findings.Add($"A link opens a file on a server that seems to belong to the recipient ('{ArchiveInspector.Printable(ownShare)}'), so what that is {AnalysisGap.Marker}.");
        }

        var originalSender = steps.Run(() => FindOriginalSender(email.Subject, asSeen) ?? FindOriginalSender(email.Subject, shown[..Math.Min(shown.Length, MaxSeen)]), null);
        if (originalSender is { Sender: var original })
        {
            // Someone who reports an email this way passes every check
            findings.Add($"The email is a forward. The checks are about {(sender.Address.Length > 0 ? ArchiveInspector.Printable(sender.Address) : "whoever sent it on")}, not about the original sender{(original.Length > 0 ? $" '{original}'" : string.Empty)}, so a forged one {AnalysisGap.Marker}. Ask for the original as an attachment.");
        }

        // A draft or an appointment has no sender yet
        const int maxSender = 2000;
        if (sender.Address.Length == 0 && !isInternal && (email.Header("Received").Length > 0 || checks.Length > 0))
        {
            findings.Add($"The email does not have the address of its sender, as every ordinary one does, so a forged one {AnalysisGap.Marker}.");
        }
        else if (email.Headers.Any(h => h.Name.Equals("From", StringComparison.OrdinalIgnoreCase) && h.Value.Length > maxSender))
        {
            findings.Add($"The line with the sender is much longer than in any ordinary email, so another name in it {AnalysisGap.Marker}.");
        }
        else if (shownSenders.Count > 1)
        {
            findings.Add($"The email names {shownSenders.Count} senders ('{string.Join("', '", shownSenders.Select(s => ArchiveInspector.Printable(s.Address)))}'), and mail programs differ in which one they show, so a false name {AnalysisGap.Marker}.");
        }
        else if (isTrusted && !isAboutSender)
        {
            findings.Add($"Your mail server has checked another sender than '{ArchiveInspector.Printable(sender.Address)}', who is shown, so a false name {AnalysisGap.Marker}.");
        }

        if (email.Lines("Subject").Skip(1).Any())
        {
            findings.Add($"The email has more than one subject, and mail programs differ in which one they show, so what its recipient sees {AnalysisGap.Marker}.");
        }

        if (IsEncryptedText(email.PlainText))
        {
            findings.Add($"The text of the email is encrypted with PGP, so its content {AnalysisGap.Marker}.");
        }

        if (email.IsContradictory)
        {
            findings.Add($"The email describes one of its parts in two ways, and every mail program picks another one, so what its recipient sees {AnalysisGap.Marker}.");
        }

        if (email.HasUnrecognizedEncoding)
        {
            findings.Add($"The email uses a transfer encoding or character set that is not recognised here, so its content {AnalysisGap.Marker}.");
        }

        if (rich.Gap is { } richGap)
        {
            findings.Add(richGap);
        }

        budget.Passwords = [.. budget.Passwords.Concat(steps.Run(() => ArchivePasswords.FindIn($"{email.Subject}\n{shown.AsSpan(0, Math.Min(shown.Length, Lures.MaxText))}"), [])).Distinct(StringComparer.Ordinal)];
        var attachments = new List<StaticArtifactAnalysisResult>();
        var riskOfAttachments = 0;
        var analysed = 0;
        var isTooSlow = false;
        // Compute transport-trusted inferred colleague status before checking IsShapedLikeReport so non-empty-body
        // FW:/boilerplate report heuristics apply only to confirmed colleagues (never letting an external or forged sender
        // suppress the forged-sender warning or hide a malicious outer body from CaseReport).
        var transportDomain = isTrusted && budget.OwnDomains.Count == 0
            ? TransportReportingDomain(email, checksOfServer)
            : null;
        var inferredColleague = !isFromUs && isConfirmed && transportDomain is not null &&
            WellKnownDomains.IsWithin(DomainOf(sender.Address), [transportDomain]);
        var isConfirmedColleague = isFromUs || inferredColleague;
        var attachedSubject = depth == 0 && email.Attachments.Count == 1 && isConfirmedColleague &&
            !string.IsNullOrWhiteSpace(asSeen) && ForwardPrefix().IsMatch(email.Subject)
            ? steps.Run(() => PeekAttachedSubject(email.Attachments[0]), null)
            : null;
        var isReport = depth == 0 && email.Attachments.Count == 1 &&
            IsShapedLikeReport(email, sender.Address, asSeen, attachedSubject, isConfirmedColleague);

        // Without DMARC, everybody can write the address of a colleague. What never left the organisation has no result, and a failed one was named above.
        if (isTrusted && !isConfirmed && !isReport && shownSenders.Count == 1 && isAboutSender && WellKnownDomains.IsWithin(DomainOf(sender.Address), ours) &&
            CheckedFromOutside().IsMatch(authentication) && !authentication.Contains("dmarc=fail", StringComparison.Ordinal) && !authentication.Contains("compauth=fail", StringComparison.Ordinal))
        {
            findings.Add($"'{ArchiveInspector.Printable(sender.Address)}' is an address of the recipient's own organisation, but your mail server did not find that the email came from there, so a forged sender {AnalysisGap.Marker}. Ask them in another way.");
        }

        var reporter = budget.Reporter;
        var reporterName = budget.ReporterName;
        var reporterNameGreetingOnly = budget.ReporterNameGreetingOnly;
        budget.Reporter = isReport ? sender.Address : null;
        // Trust full prose display-name scrubbing only for a verified colleague on a configured OwnDomain (or internal Exchange).
        // When Defender:ProtectedDomains is unset, allow greeting-only normalization only when an authenticated outer-report sender
        // matches a transport-trusted receiving server domain (topmost Authentication-Results authserv-id or Received: by/for) —
        // never sender-controlled To/Cc headers.
        budget.ReporterName = isReport && (isFromUs || inferredColleague) ? sender.Name : null;
        budget.ReporterNameGreetingOnly = isReport && !isFromUs && inferredColleague;
        budget.TrustsHeaders = isTrusted && (isFromUs || (isReport && WellKnownDomains.IsWithin(DomainOf(sender.Address), budget.OwnDomains) && !CheckedFromOutside().IsMatch(authentication)));
        foreach (var attachment in depth < MaxNesting ? email.Attachments.Take(MaxAttachments) : [])
        {
            if (budget.IsUsedUp)
            {
                isTooSlow = budget.IsOutOfTime;
                break;
            }

            analysed++;
            budget.FilesLeft--;
            var result = attachment.Message is null
                // An object is no file, so what is in it counts as one level like any attachment
                ? Analyze(attachment.Name, attachment.Content, attachment.Object is null ? depth + 1 : depth, budget, attachment.Object)
                : AnalyzeEmail(SafeName(attachment.Name), OutlookEmailType, size: 0, attachment.Message, (string.Empty, string.Empty, string.Empty), entropy: 0, analyzedAt, depth + 1, budget);
            if (result is { DetectedFileType: ImageType, Verdict: ThreatVerdict.Benign, QrCodes: null } && PictureName().IsMatch(result.FileName))
            {
                // Logos and signatures. A script can start like a picture, so one with another name is listed.
                continue;
            }

            if (result.Findings.FirstOrDefault(f => f.StartsWith(PageInspector.OnlySendsOn, StringComparison.Ordinal)) is { } sentOn)
            {
                // A link would do the same, but filters see it and look at what is behind it
                var match = new YaraRuleMatch(
                    "NL-MAIL-015", "Email_Attaches_A_Redirect", "High", "An attached page has no content of its own and only sends its reader on to another site.", [result.FileName]);
                matches.Add(match);
                findings.Add($"{Describe(match)} {sentOn}");
                ownScore += ScoreOf(match.Severity);
            }

            attachments.Add(result with { ContainedIn = fileName });
            findings.Add($"Attachment {result.FileName} ({result.DetectedFileType}): {result.Verdict}, risk {RiskScores.Display(result.RiskScore, result.Verdict)}.");
            riskOfAttachments = Math.Max(riskOfAttachments, result.RiskScore);
        }

        budget.TrustsHeaders = isTrusted;
        budget.Reporter = reporter;
        budget.ReporterName = reporterName;
        budget.ReporterNameGreetingOnly = reporterNameGreetingOnly;
        findings.AddRange(DescribeCodes(codesInPage));
        findings.AddRange(pictureProblems);
        var linksInCodes = codesInPage.Concat(attachments.Where(a => a.Email is null).SelectMany(a => a.WithAttachments()).SelectMany(a => a.QrCodes ?? []))
            .SelectMany(LinksOf).Distinct(StringComparer.Ordinal).ToList();
        var allCodes = codesInPage.Concat(attachments.Where(a => a.Email is null).SelectMany(a => a.WithAttachments()).SelectMany(a => a.QrCodes ?? [])).ToList();
        matches.AddRange(AddRules([.. allCodes.Select(Lures.FindDeviceLink).OfType<string>().Take(1).Select(device => new YaraRuleMatch(
                "NL-MAIL-011", "Email_Asks_For_A_Device_Code", "High", "A QR code in the email adds another device to an account. Whoever sent it can read and write there, without a password.", [device])),
            .. Lures.InEmail(new Lures.Readings(string.Empty, null), linksInCodes, DomainOf(sender.Address), isFromUs)]));
        var hasCode = codesInPage.Count > 0 || attachments.Exists(a => a.Email is null && a.WithAttachments().Any(b => b.QrCodes is not null));
        var redirects = linksInCodes.Where(link => RedirectOfKnownSite().IsMatch(link) && Uri.TryCreate(link, UriKind.Absolute, out var uri) && uri.SafeHost() == HostOfLink(link)).Select(HostOfLink).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var foreignHosts = linksInCodes.Select(HostOfLink).Where(host => host.Length > 0 && (redirects.Contains(host) || !WellKnownDomains.IsKnownService(host)) && !WellKnownDomains.HaveSameOwner(host, DomainOf(sender.Address)) && !WellKnownDomains.IsOfOrganisation(host, certainlyOurs)).ToList();
        if (foreignHosts.Find(host => redirects.Contains(host) || WellKnownDomains.HoldsWorkOfOthers(host) || WellKnownDomains.SendsOn(host)) is { } platform && !isFromUs)
        {
            findings.Add($"A QR code in the email opens a page at '{ArchiveInspector.Printable(platform)}', where anyone can put something or send visitors on, so what is behind it {AnalysisGap.Marker}.");
        }

        if (foreignHosts.Find(host => !WellKnownDomains.HoldsWorkOfOthers(host)) is { } foreignHost)
        {
            matches.AddRange(AddRules([new YaraRuleMatch(
                "NL-MAIL-016", "Email_Shows_A_Code_For_Another_Site", "Medium", "A QR code in the email opens a site of somebody else than its sender. A link in the text would have been checked on the way.", [foreignHost])]));
        }

        List<YaraRuleMatch> AddRules(IEnumerable<YaraRuleMatch> added)
        {
            var isNew = added.Where(rule => matches.TrueForAll(m => m.RuleId != rule.RuleId)).ToList();
            findings.AddRange(isNew.Select(Describe));
            ownScore += isNew.Sum(rule => ScoreOf(rule.Severity));
            return isNew;
        }

        if (email.IsIncomplete || email.Attachments.Count > analysed)
        {
            // On a busy server, this happens to an ordinary email as well, and then the numbers would lead nowhere
            string finding;
            if (isTooSlow && !email.IsIncomplete && email.Attachments.Count <= MaxAttachments)
            {
                var skipped = email.Attachments.Skip(analysed)
                    .Select(a => ArchiveInspector.Printable(a.Name))
                    .Where(n => n.Length > 0)
                    .Distinct(StringComparer.Ordinal)
                    .ToList();
                var listed = skipped.Count == 0
                    ? string.Empty
                    : skipped.Count <= 5
                        ? $" ({string.Join(", ", skipped)})"
                        : string.Create(CultureInfo.InvariantCulture, $" ({string.Join(", ", skipped.Take(5))}, and {skipped.Count - 5} more)");
                finding = $"The analysis ran out of time before it had read all attachments{listed}, so something {AnalysisGap.Marker}. Upload the email again when the server has less to do, or upload the unread attachments separately.";
            }
            else
            {
                finding = $"The email has more parts than are analysed (at most {MaxAttachments} attachments and {MaxNesting} levels of forwarded emails), so something {AnalysisGap.Marker}.";
            }

            findings.Add(finding);

            // Padding an email until the analysis gives up must not make it look harmless
            var missing = ScoreOf("High") - ownScore;
            if (missing > 0)
            {
                ownScore += missing;
                reasons.Add(new RiskReason(missing, finding));
            }
        }

        if (email.Unread is { Count: > 0 } unread)
        {
            findings.Add($"The content of {(unread.Count == 1 ? "an attachment" : $"{unread.Count} attachments")} is not in the email ({ArchiveInspector.Printable(string.Join(", ", unread.Take(5)))}), so something in it {AnalysisGap.Marker}.");
        }

        if (asksToScan.Success && !hasCode)
        {
            findings.Add($"The email asks to scan a code, and none was found in its pictures, so the address in it {AnalysisGap.Marker}.");
        }
        else if (hasPicture && links.All(l => IsToKnownSite(l.Target)) && shown.Count(ch => !char.IsWhiteSpace(ch)) < MaxTextOfPictureEmail)
        {
            findings.Add($"The email relies on a picture. {(hasCode ? "Only the QR code in it was" : "No QR code was found in it, and text in pictures is not")} read, so something in it {AnalysisGap.Marker}.");
        }

        // Recipients and the organisation's own mail servers are in the headers too. They are not indicators, and neither is
        // a forged address: its domain belongs to another victim.
        var results = authentication.Split(' ');
        var isForged = results.Contains("dmarc=fail") || results.Contains("compauth=fail") || results.Contains("spf=fail");
        var origin = string.Join('\n', isForged ? string.Empty : $"{sender.Address}\n{ReadAddress(email.Header("Return-Path")).Address}", string.Join('\n', replies),
            string.Join('\n', SenderIpAddress().Matches($"{email.Header("Authentication-Results")}\n{email.Header("Received-SPF")}\n{email.Header("X-Forefront-Antispam-Report")}")
                .Select(m => m.Groups["ip"].Value)));
        var addressees = EmailAddress().Matches($"{email.All("To")}\n{email.All("Cc")}\n{email.All("Delivered-To")}").Select(m => m.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // An email to many people can name its own sender as the recipient
        string[] senders = [.. ((string[])[sender.Address, .. replies]).Where(a => a.Length > 0 && !WellKnownDomains.IsWithin(DomainOf(a), budget.OwnDomains))];
        addressees.ExceptWith(senders);
        // Nor is the colleague who reports an email, also in a greeting in that email
        if ((isReport && attachments is [{ Email: not null }] ? sender.Address : reporter) is { } colleague && WellKnownDomains.IsWithin(DomainOf(colleague), budget.OwnDomains))
        {
            addressees.Add(colleague);
        }

        var notIndicators = certainlyOurs.Except(senders.Select(a => PhishingInspector.GetRegistrableDomain(DomainOf(a))), StringComparer.OrdinalIgnoreCase).ToList();
        bool IsOfRecipient(ExtractedIoc ioc) => ioc.Type switch
        {
            IocType.Email => addressees.Contains(ioc.Value),
            IocType.Domain => notIndicators.Contains(ioc.Value, StringComparer.OrdinalIgnoreCase),
            _ => false
        };
        var iocs = IndicatorLimits.Merge([
            steps.Run(() => _iocExtractor.Extract($"{string.Join('\n', AddressInSubject().Matches(email.Subject).Select(m => m.Value))}\n{WrappedAddress().Replace(email.PlainText, m => LineEnd().Replace(m.Value, string.Empty))}\n{html.Text}\n{rich.Text}\n{hiddenPages.Text}\n{string.Join('\n', links.Select(l => l.Target).Concat(codesInPage.SelectMany(LinksOf)).Distinct(StringComparer.Ordinal))}\n{origin}", isMessage: true).Where(ioc => !WellKnownDomains.IsInfrastructure(HostOf(ioc)) && !IsOfRecipient(ioc)).ToList(), []),
            .. attachments.Select(a => a.CarvedIocs)]);

        if (html.HasMoreLinks || IndicatorLimits.IsReached(iocs) || iocs.Count > budget.IndicatorsLeft)
        {
            iocs = iocs.GetRange(0, Math.Min(iocs.Count, budget.IndicatorsLeft));
            findings.Add($"The email contains more links or indicators than are kept, so some {AnalysisGap.Marker}.");
        }

        findings.AddRange(steps.Findings);
        budget.IndicatorsLeft -= iocs.Count;
        var riskScore = Math.Clamp(Math.Max(ownScore, riskOfAttachments), 0, 100);
        return new StaticArtifactAnalysisResult(
            fileName, size, hashes.Sha256, hashes.Sha1, hashes.Md5, detectedType, entropy, IsHighEntropy: false,
            matches, iocs, findings, riskScore, VerdictOf(riskScore, findings, attachments), analyzedAt,
            new EmailSummary(email.All("From"), replies.Count > 0 ? string.Join(", ", replies) : null, email.Subject, authentication)
            {
                Text = BeginningOf(asSeen),
                HiddenText = hiddenHtmlText is null ? null : BeginningOf(hiddenHtmlText, maxLength: 2_000, includeEllipsisInLimit: true),
                IsReport = isReport && attachments is [{ Email: not null }] ? true : null,
                Fingerprint = depth > 1 ? null : steps.Run(() => EmailFingerprint.Of(email, shown, links, reporter, reporterName, reporterNameGreetingOnly), null),
                IsFromColleague = isFromUs ? true : null,
                HasUnprovenChecks = !isTrusted && authentication.Length > 0 ? true : null,
                MessageId = MessageId().Match(email.Header("Message-ID")) is { Success: true } id ? id.Value : null,
                SenderAddress = sender.Address.Length > 0 ? sender.Address : null,
                Recipients = steps.Run(() => RecipientsOf(email), null),
                Forwarded = originalSender is null ? null : new ForwardedEmail(EmailAddress().Match(originalSender.Value.Sender) is { Success: true } writer ? writer.Value : null, originalSender.Value.Subject is { Length: > 0 } quoted ? quoted : ForwardedSubject().Replace(email.Subject, string.Empty).Trim()),
            },
            Attachments: attachments,
            Reasons: reasons.Count > 0 ? reasons : null)
        {
            QrCodes = codesInPage.Count > 0 ? codesInPage : null
        };
    }

    private static string? RecipientsOf(ParsedEmail email)
    {
        const int most = 10;
        const int maxText = 200;
        string[] fields = [.. ((string[])[email.All("To"), email.All("Cc")]).Select(f => f.Trim()).Where(f => f.Length > 0)];
        var addresses = fields.SelectMany(f => EmailAddress().Matches(f)).Select(m => m.Value).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (addresses.Count > 0)
        {
            return $"{string.Join(", ", addresses.Take(most))}{(addresses.Count > most ? $" and {addresses.Count - most} more" : string.Empty)}";
        }

        // Outlook keeps the names only, and an email to a hidden list says so
        var text = string.Join(", ", fields);
        return text.Length > maxText ? $"{text[..maxText]}…" : text.Length > 0 ? text : null;
    }

    private static string? BeginningOf(string text, int maxLength = 4000, bool includeEllipsisInLimit = false)
    {
        var trimmed = EmptyLines().Replace(string.Concat(text.AsSpan(0, Math.Min(text.Length, maxLength * 2)).ToString().Where(ch => ch == '\n' || !char.IsControl(ch))), "\n\n").Trim();
        if (trimmed.Length == 0)
        {
            return null;
        }

        if (trimmed.Length <= maxLength)
        {
            return trimmed;
        }

        var cut = includeEllipsisInLimit ? Math.Max(0, maxLength - 1) : maxLength;
        return $"{trimmed[..cut]}…";
    }

    private const int MaxQuotedSubject = 1000;

    /// <summary>Returns who wrote an email that somebody has forwarded as text, and its subject, or null for any other email.</summary>
    private static (string Sender, string Subject)? FindOriginalSender(string subject, string text)
    {
        const int maxLength = 100;

        // A long list of recipients can be between the two
        const int maxLinesBetween = 80;
        if (!ForwardedSubject().IsMatch(subject) && (ReplySubject().IsMatch(subject) || !ForwardedText().IsMatch(text)))
        {
            return null;
        }

        (int Line, string Label, string Sender)? from = null;
        (int Line, string Subject)? about = null;
        var number = 0;
        foreach (var line in text.AsSpan().EnumerateLines())
        {
            number++;
            var start = line[..Math.Min(line.Length, 2 * maxLength)].ToString();
            if (from is null && QuotedSender().Match(start) is { Success: true } sender)
            {
                from = (number, sender.Groups["label"].Value, sender.Groups["sender"].Value.Trim(' ', '*'));
            }
            else if (QuotedSubject().Match(start) is { Success: true } label)
            {
                about = (number, line[..Math.Min(line.Length, MaxQuotedSubject)].ToString()[label.Length..].Trim(' ', '*', '\u00A0'));
            }

            if (from is { } found && about is { } quoted && Math.Abs(found.Line - quoted.Line) <= maxLinesBetween)
            {
                // Finns write this in front of a reply, and Danes and Norwegians in front of a forward
                var isReply = subject.TrimStart().StartsWith("VS", StringComparison.OrdinalIgnoreCase) && found.Label.StartsWith("Lähettäjä", StringComparison.OrdinalIgnoreCase);
                return isReply ? null : (ArchiveInspector.Printable(found.Sender.Length > maxLength ? $"{found.Sender[..maxLength]}…" : found.Sender), quoted.Subject);
            }
        }

        return null;
    }

    [GeneratedRegex(@"[ \t\u00A0]*\n(?:[ \t\u00A0]*\n)+", RegexOptions.CultureInvariant)]
    private static partial Regex EmptyLines();

    /// <summary>What mail programs write in front of the subject of a forwarded email, in some 20 languages, also behind the mark that a gateway adds.</summary>
    [GeneratedRegex(@"^\s*(?:(?:[\[(*{<][^\])*}>\r\n]{1,40}[\])*}>]{1,3}|EXT(?:ERN(?:AL)?)?\s?[:-])[\s:-]{0,5}){0,3}(?:FW|FWD|WG|TR|RV|I|ENC|DOORST|VS|VB|VL|PD|ПД|TRS|İLT|ΠΡΘ|转发|轉寄|転送|전달)\s{0,3}[:\uFF1A]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ForwardedSubject();

    /// <summary>An older email further down in a conversation can have been forwarded, but this one was written to its recipient.</summary>
    [GeneratedRegex(@"^\s*(?:[\[(*{<][^\])*}>\r\n]{1,40}[\])*}>]{1,3}\s{0,5}){0,3}(?:RE|AW|SV|ANTW|RES|RIF|R|ODP|YNT|ΑΠ|回复|答复|回覆|返信)(?:\[\d{1,3}\])?\s{0,3}[:\uFF1A]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ReplySubject();

    [GeneratedRegex(@"--\s?(?:Forwarded message|Weitergeleitete Nachricht|Message transféré|Mensaje reenviado|Messaggio inoltrato|Doorgestuurd bericht|Mensagem encaminhada)\s?--|\bBegin forwarded message:|\bAnfang der weitergeleiteten Nachricht:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ForwardedText();

    /// <summary>The line of a quoted email that names its sender.</summary>
    [GeneratedRegex(@"^[\s>|*]{0,20}(?<label>From|Von|De|Da|Van|Från|Fra|Od|Kimden|Gönderen|Lähettäjä|От|Από|发件人|寄件者|寄件人|差出人|送信者|보낸 사람)\s?\*?\s?[:\uFF1A]\s?\*?\s?(?<sender>\S.*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex QuotedSender();

    [GeneratedRegex(@"^[\s>|*]{0,20}(?:Subject|Betreff|Objet|Asunto|Oggetto|Onderwerp|Ämne|Emne|Assunto|Temat|Konu|Aihe|Тема|Θέμα|主题|主題|主旨|件名|제목)\s?\*?\s?[:\uFF1A]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex QuotedSubject();

    private static string HostOfLink(string link) => Uri.TryCreate(LinkWrappers.Unwrap(link), UriKind.Absolute, out var uri) ? LinkWrappers.Destination(uri).SafeHost() : string.Empty;

    /// <summary>
    /// The email that a user has reported: Outlook and other tools send it to the security team as the only attachment of a
    /// message of their own, which says nothing itself. Not for the notice that an email was not delivered.
    /// </summary>
    public static StaticArtifactAnalysisResult? FindReportedEmail(StaticArtifactAnalysisResult result) => result is { Email.IsReport: true, Attachments: [{ Email: not null } original] } ? original : null;

    public const string NotConfirmed = " (unverified sender)";

    /// <summary>Who has reported it, or null when this is no report. Anyone can write to a mailbox, and with any name.</summary>
    public static CaseReporter? FindReporter(StaticArtifactAnalysisResult result)
    {
        const int maxText = 500;
        if (FindReportedEmail(result) is null)
        {
            return null;
        }

        var text = WordsOfReporter(result.Email!, FindReportedEmail(result)!.Email!);
        return new CaseReporter(
            NameOfReporter(result.Email!),
            result.Email!.IsFromColleague is true,
            text is not { Length: > 0 } ? null : text.Length > maxText ? $"{text[..maxText]}…" : text)
        {
            Address = result.Email.SenderAddress,
            ReportedInteraction = text is { Length: > 0 } ? ReporterInteraction.WasReported(text) : null
        };
    }

    public static string NameOfReporter(EmailSummary report)
    {
        const int maxLength = 200;
        ArgumentNullException.ThrowIfNull(report);
        return ArchiveInspector.Printable(report.From[..Math.Min(report.From.Length, maxLength)]);
    }

    public static string Describe(CaseReporter reporter)
    {
        ArgumentNullException.ThrowIfNull(reporter);
        return $"Reported by {reporter.Name}{(reporter.IsConfirmed ? string.Empty : NotConfirmed)}{(reporter.Message is null ? string.Empty : $": \u201C{reporter.Message}\u201D")}";
    }

    /// <summary>What somebody has written with a report, in its subject or below it. Null when a program or standard reporting subject made all of it.</summary>
    public static string? WordsOfReporter(EmailSummary report, EmailSummary original)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(original);
        var subject = PrefixOfReport().Replace(report.Subject, string.Empty).Trim();
        var isMadeByProgram = subject.Length == 0 ||
            NumbersOfReport().IsMatch(report.Subject) ||
            BoilerplateReportSubject().IsMatch(subject) ||
            subject.Equals(PrefixOfReport().Replace(original.Subject, string.Empty).Trim(), StringComparison.OrdinalIgnoreCase);
        var words = string.Join('\n', ((string?[])[isMadeByProgram ? null : report.Subject.Trim(), report.Text?.Trim()]).Where(t => t is { Length: > 0 }));
        return words.Length > 0 ? words : null;
    }

    [GeneratedRegex(@"^\s*[123]\s?\|", RegexOptions.CultureInvariant)]
    private static partial Regex NumbersOfReport();

    [GeneratedRegex(@"^(?:\s*(?:FW|FWD|WG|TR|RV|(?:Not )?(?:Junk|Phish(?:ing)?|Spam)(?: report)?|Reported?(?:\s+(?:Junk|Phish(?:ing)?|Spam))?)\s?:)+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PrefixOfReport();

    /// <summary>Generic subjects people or mail clients write when forwarding a suspicious message without adding a personal note.</summary>
    [GeneratedRegex(@"^(?:(?:possible|potential|suspected|suspicious|reported|report)\s+)?(?:phish(?:ing)?|spam|junk|scam|suspicious)(?:\s+(?:e-?mail|message|report|alert))?[.!?]*$|^reported\s+(?:e-?mail|message)[.!?]*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BoilerplateReportSubject();

    /// <summary>What Outlook and other tools write in front: 1 for junk, 2 for something harmless and 3 for phishing, with numbers behind it.</summary>
    [GeneratedRegex(@"^\s*(?:[123]\s?\||(?:Not )?(?:Junk|Phish(?:ing)?|Spam)(?: report)?\s?:|Reported(?:\s+(?:Junk|Phish(?:ing)?|Spam))?\s?:)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SubjectOfReport();

    [GeneratedRegex(@"^\s*(?:FW|FWD|WG|TR|RV)\s?:", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ForwardPrefix();

    /// <summary>True for the message with which Outlook, reporting buttons, or a confirmed colleague forwarding as attachment sends an email to the security team.</summary>
    private static bool IsShapedLikeReport(ParsedEmail email, string sender, string text, string? attachedSubject = null, bool isConfirmedColleague = false)
    {
        if (SystemMailbox().IsMatch(sender) || email.Header("Content-Type").Contains("multipart/report", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(text) || SubjectOfReport().IsMatch(email.Subject))
        {
            return true;
        }

        // Only confirmed colleagues forwarding a suspicious email as an attachment with a short note (e.g. "I clicked this link!")
        // qualify via the FW:/boilerplate subject heuristic, so external/forged senders cannot suppress forged-sender checks or
        // hide an outer body from CaseReport.
        if (isConfirmedColleague && text.Length <= 1500)
        {
            var strippedOuter = PrefixOfReport().Replace(email.Subject, string.Empty).Trim();
            if (BoilerplateReportSubject().IsMatch(strippedOuter))
            {
                return true;
            }

            if (attachedSubject is { Length: > 0 } && ForwardPrefix().IsMatch(email.Subject))
            {
                var strippedInner = PrefixOfReport().Replace(attachedSubject, string.Empty).Trim();
                if (strippedOuter.Length > 0 && strippedOuter.Equals(strippedInner, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>Reads the Subject header of a single attached .msg or .eml without re-parsing the whole body (up to 64 KiB of headers for real Exchange/gateway chains).</summary>
    private static string? PeekAttachedSubject(EmailAttachment attachment)
    {
        if (attachment.Message is { } msg)
        {
            return msg.Subject;
        }

        if (attachment.Content.Length == 0)
        {
            return null;
        }

        var headLen = Math.Min(attachment.Content.Length, 65_536);
        var head = Encoding.Latin1.GetString(attachment.Content, 0, headLen);
        if (EmailParser.LooksLikeEmail(head))
        {
            var blank = head.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (blank < 0)
            {
                blank = head.IndexOf("\n\n", StringComparison.Ordinal);
            }

            var headerBlock = blank > 0 ? head[..blank] : head;
            return EmailParser.Parse(Encoding.Latin1.GetBytes($"{headerBlock}\r\n\r\n"))?.Subject;
        }

        if (CompoundFile.Open(attachment.Content) is { } compound)
        {
            return OutlookMessage.ReadSubject(compound);
        }

        return null;
    }

    /// <summary>Many domains sign their emails and have no rule for those that are not signed. DMARC would accept the same.</summary>
    private static bool IsSignedBy(string results, string domain) =>
        domain.Length > 0 && SigningDomain().Matches(results).Select(m => DomainOf(m.Groups["identity"].Value))
            .Any(signer => PhishingInspector.GetRegistrableDomain(signer) == PhishingInspector.GetRegistrableDomain(domain) && (WellKnownDomains.IsWithin(signer, [domain]) || WellKnownDomains.IsWithin(domain, [signer])));

    /// <summary>The first name of the signer counts, and what follows can be anything that the signer has written.</summary>
    [GeneratedRegex(@"(?:^|;)\s*(?:dkim=pass\b(?!\S{0,400}@)(?:(?!header\.)[^;]){0,300}\bheader\.[di]=|spf=pass\b(?:(?!smtp\.)[^;]){0,300}\bsmtp\.mailfrom=)(?<identity>[^;\s]{1,500})(?=\s|$|;(?!\S{0,400}@))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SigningDomain();

    /// <summary>Only what comes from outside is checked. For the rest, Exchange writes that there was nothing to check.</summary>
    [GeneratedRegex(@"\bspf=|=(?!none\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CheckedFromOutside();

    /// <summary>LinkedIn and others pass their visitors on to any address.</summary>
    [GeneratedRegex(@"^https?://(?:[\w-]{1,20}\.)?(?:linkedin\.com/(?:slink|redir)\b|google\.com/(?:url|amp)\b|youtube\.com/redirect\b|facebook\.com/(?:l\.php|flx/)|bing\.com/ck/)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RedirectOfKnownSite();

    private const int MaxWindows = 1_000;

    /// <summary>"Press Win+R", "open the terminal and paste", "paste this into PowerShell", whatever comes then.</summary>
    [GeneratedRegex(@"\bWin(?:dows)?(?:[- ](?:logo[- ]?)?(?:key|taste|toets))?\s?\+\s?[RX]\b(?!&)|\b(?:Win(?:dows)?[- ](?:logo[- ]?)?(?:key|taste|toets)|(?:touche|tecla|tasto) Windows)\s(?:and|und|en|et|y|e)\s(?:press |the )?R\b|\bWin(?:dows)?[- ](?:logo[- ]?)?key\b[^.\n]{0,40}\bpress R\b|" +
        @"\b(?:open|start|launch)\b[^.\n]{0,40}\b(?:terminal|powershell|command prompt|cmd)\b[^.\n]{0,80}\b(?:paste|commands?|copy|run)\b|\bpaste\b[^.\n]{0,60}\b(?:into|in|to)\b[^.\n]{0,30}\b(?:terminal|powershell|command prompt|cmd|console|run (?:box|dialog|window))\b|\b(?:insert|enter|type)\b[^.\n]{0,60}\b(?:into|in|to)\b[^.\n]{0,30}\b(?:powershell|command prompt|cmd|run (?:box|dialog|window))\b|" +
        @"\b(?:Terminal|Eingabeaufforderung|PowerShell|invite de commandes|s\u00EDmbolo del sistema|prompt dei comandi|opdrachtprompt)\b[^.\n]{0,60}\b(?:f\u00FCgen|einf\u00FCgen|collez|coller|pegue|pegar|incolla|incollare|plak|plakken)\b|" +
        @"\b(?:open|start|launch)\b[^.\n]{0,40}\b(?:terminal|powershell|command prompt|cmd|run (?:dialog|box|window))\b[^\n]{0,60}\bpaste\b|\b(?:f\u00FCgen|geben|kopieren)\b[^.\n]{0,60}\b(?:Eingabeaufforderung|PowerShell|Terminal)\b[^.\n]{0,20}\bein\b|\bWindows-?Taste\b[^.\n]{0,40}\bR\b|\bBefehl\b[^.\n]{0,40}\b(?:PowerShell|Eingabeaufforderung|Terminal)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CommandWindow();

    /// <summary>Not for those that know the names of tools, which are in every report about an attack.</summary>
    private static bool IsAboutPrograms(string ruleId) => IsAboutCommands(ruleId) && ruleId is not ("NL-YARA-004" or "NL-YARA-005" or "NL-YARA-008");

    /// <summary>For a text that is shown like an email: whether it asks to run something, and whether something in it can be run.</summary>
    private (bool IsRequest, bool CanBeRun) ReadRequest(string text)
    {
        var words = ReadableText.Unwrapped(ReadableText.Of(text));
        var commands = words.Replace("^", string.Empty, StringComparison.Ordinal).Replace("`", string.Empty, StringComparison.Ordinal);
        var isRequest = RunRequest().IsMatch(words);
        return (isRequest, CommandWindow().IsMatch(words) || EvaluateRules([EmailType], string.Empty, words, commands).Where(m => IsAboutCommands(m.RuleId)).ToList() is { Count: > 0 } named &&
            (isRequest || named.Exists(m => m.MatchedIndicators.Any(command => IsReadyToRun(commands, command, IsAboutPrograms(m.RuleId))))));
    }

    /// <summary>True for a command with something to work on, and not for a name in a sentence.</summary>
    private static bool IsReadyToRun(string text, string command, bool isProgram)
    {
        const int maxPlaces = 100;
        var name = command.Trim().Split((char[]?)null, 2)[0];
        for (int at = 0, count = 0; name.Length > 0 && count < maxPlaces && (at = text.IndexOf(name, at, StringComparison.OrdinalIgnoreCase)) >= 0; at += name.Length, count++)
        {
            var end = at + name.Length;
            var rest = text.AsSpan(end, Math.Min(100, text.Length - end));

            // The names of tools are in every report about an attack, and those of programs are alone in a line when they are to be run
            if ((isProgram ? Parameter() : Option()).IsMatch(rest) || (isProgram && (at == 0 || text[at - 1] == '\n') && EndOfCommand().IsMatch(rest)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>An option, a path, an address or the name of a file behind a command.</summary>
    [GeneratedRegex(@"^(?:\.exe)?[""']?\s{1,5}(?:[-/]{1,2}\w|[\\""'$%~@&|{]|https?:|\S{0,60}[^\s.,;:!?)][.,\\/:]\w)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Parameter();

    /// <summary>
    /// What a server has written into a header itself. The name that the sender has given itself, and its address, can be in a
    /// remark or in quotes, with nearly every sign in them. What is not closed goes to the end.
    /// </summary>
    private static string WithoutRemarks(string header)
    {
        var kept = new StringBuilder(header.Length);
        for (var i = 0; i < header.Length; i++)
        {
            if (header[i] is '(' or '"' or '<')
            {
                i = EndOfRemark(header, i);
                kept.Append(' ');
            }
            else
            {
                kept.Append(header[i]);
            }
        }

        return kept.ToString();
    }

    /// <summary>Remarks can have others in them, and a backslash takes the meaning of the next sign (RFC 5322, section 3.2).</summary>
    private static int EndOfRemark(string header, int start)
    {
        var depth = 1;
        for (var i = start + 1; i < header.Length; i++)
        {
            switch ((header[start], header[i]))
            {
                case (_, '\\'):
                    i++;
                    break;
                case ('(', '('):
                    depth++;
                    break;
                case ('(', ')') when --depth == 0:
                case ('"', '"'):
                case ('<', '>'):
                    return i;
                case ('<', '"'):
                    i = EndOfRemark(header, i);
                    break;
            }
        }

        return header.Length;
    }

    [GeneratedRegex(@"^(?:\.exe)?[""']?\s{1,5}[-/]{1,2}\w", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Option();

    [GeneratedRegex(@"^(?:\.exe)?[ \t]*(?:\r?\n|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EndOfCommand();

    /// <summary>What the line says about the server that wrote it.</summary>
    [GeneratedRegex(@"(?:^|\s)by\s+(?<host>[^\s;]+)(?:\s+with\s+[^;]{1,40})?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ReceivingServer();

    /// <summary>Envelope recipient recorded by the receiving mail server in the topmost Received header ("for &lt;mailbox@domain&gt;").</summary>
    [GeneratedRegex(@"(?:^|\s)for\s+<?(?<addr>[^\s<>""(),:;\[\]\\@]{1,128}@(?<domain>[\w.\-]{1,253}))>?(?=[\s;]|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ReceivedForRecipient();

    private static readonly HashSet<string> SharedMailRelayDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "outlook.com", "office365.com", "microsoft.com", "google.com", "gmail.com", "mimecast.com",
        "pphosted.com", "proofpoint.com", "messagelabs.com", "barracudanetworks.com", "amazonaws.com",
        "yahoodns.net", "icloud.com", "fastmail.com", "protonmail.ch", "zoho.com"
    };

    /// <summary>
    /// Extracts the receiving organisation's registrable domain strictly from headers prepended by the receiving mail server
    /// (topmost <c>Authentication-Results</c> authserv-id, topmost <c>Received: ... for &lt;mailbox@domain&gt;</c>, or
    /// topmost <c>Received: by &lt;host&gt;</c>), rejecting shared multi-tenant relay domains. Never reads sender-controlled
    /// To/Cc or optional pass-through headers such as Delivered-To.
    /// </summary>
    private static string? TransportReportingDomain(ParsedEmail email, string checksOfServer)
    {
        static string? AcceptableDomain(string hostOrDomain)
        {
            var domain = PhishingInspector.GetRegistrableDomain(hostOrDomain.TrimEnd('.'));
            return domain.Length > 0 && !SharedMailRelayDomains.Contains(domain) && !WellKnownDomains.IsMailbox(domain) ? domain : null;
        }

        var semi = checksOfServer.IndexOf(';');
        if (semi > 0)
        {
            var authServId = checksOfServer[..semi].Trim();
            if (!authServId.Contains(' ') && !authServId.Contains('=') && AcceptableDomain(authServId) is { } authDomain)
            {
                return authDomain;
            }
        }

        var rawReceived = email.Header("Received");
        if (rawReceived.Length > 0)
        {
            // Keep angle brackets intact when matching "for <mailbox@domain>" strictly AFTER the "by <host>" clause,
            // while stripping parenthesized comments and quoted strings.
            var cleanedReceived = WithoutParenCommentsAndQuotes(rawReceived);
            if (ReceivingServer().Match(cleanedReceived) is { Success: true } byMatch)
            {
                var hostGroup = byMatch.Groups["host"];
                var afterHost = cleanedReceived[(hostGroup.Index + hostGroup.Length)..];
                var dateSep = afterHost.IndexOf(';');
                var afterBy = dateSep >= 0 ? afterHost[..dateSep] : afterHost;
                if (ReceivedForRecipient().Match(afterBy) is { Success: true } forMatch &&
                    AcceptableDomain(forMatch.Groups["domain"].Value) is { } forDomain)
                {
                    return forDomain;
                }

                if (AcceptableDomain(hostGroup.Value) is { } receivedDomain)
                {
                    return receivedDomain;
                }
            }
        }

        return null;
    }

    private static string WithoutParenCommentsAndQuotes(string header)
    {
        var kept = new StringBuilder(header.Length);
        var parenDepth = 0;
        var inQuote = false;
        for (var i = 0; i < header.Length; i++)
        {
            var ch = header[i];
            if (ch == '\\' && (parenDepth > 0 || inQuote) && i + 1 < header.Length)
            {
                i++;
            }
            else if (parenDepth == 0 && ch == '"')
            {
                inQuote = !inQuote;
                kept.Append(' ');
            }
            else if (!inQuote && ch == '(')
            {
                parenDepth++;
                kept.Append(' ');
            }
            else if (!inQuote && ch == ')' && parenDepth > 0)
            {
                parenDepth--;
            }
            else if (parenDepth == 0 && !inQuote)
            {
                kept.Append(ch);
            }
        }

        return kept.ToString();
    }

    [GeneratedRegex(@"\.(?:prod\.outlook\.com|protection\.outlook\.com|outlook\.office365\.com|prod\.(?:partner\.)?outlook\.cn|office365\.us)\b|\bwith\s+(?:Microsoft\s+SMTP\s+Server|mapi)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ServerOfExchange();

    // Almost every newsletter names one of these, behind a link that counts clicks
    private static readonly string[] ProfilesInNewsletters = ["youtube.com", "youtu.be", "linkedin.com", "facebook.com", "instagram.com", "x.com", "twitter.com", "tiktok.com", "vimeo.com", "wikipedia.org"];

    private static bool IsAboutCommands(string ruleId) =>
        ruleId is "NL-YARA-001" or "NL-YARA-002" or MacroRule or "NL-YARA-004" or "NL-YARA-005" or "NL-YARA-006" or "NL-YARA-008" or "NL-YARA-009" or "NL-YARA-011" or "NL-YARA-012" or LoadingScript;

    /// <summary>"Press Win+R and paste this", "run the following command", also in other languages.</summary>
    [GeneratedRegex(@"\bWin(?:dows)?(?:[- ](?:logo[- ]?)?(?:key|taste))?\s?\+\s?[RX]\b|\bWin(?:dows)?[- ](?:logo[- ]?)?(?:key|taste)\b[^.\n]{0,40}\bR\b|\b(?:run|execute|paste|type|enter|copy|launch|start|open)\b[^.\n]{0,80}\b(?:commands?|powershell|terminal|cmd|console|prompt|run (?:box|dialog|window)|script)\b|\b(?:run|execute|paste|launch)\s{1,3}(?:this|it|these|them|the\s{1,3}(?:following|line|code|lines|commands?|text below))\b|\bf(?:\u00FC|ue)hren Sie\b[^.\n]{0,60}\baus\b|\b(?:Befehl|commande|comando|opdracht|polecenie)\b[^.\n]{0,60}\b(?:ausf(?:\u00FC|ue)hren|einf(?:\u00FC|ue)gen|kopieren|ex\u00E9cute[rz]?|collez|copiez|ejecut\w{1,4}|peg\w{1,3}|eseg\w{1,5}|incoll\w{1,3}|uitvoeren|plakken|cole|execute|wklej|uruchom)\b|\b(?:f(?:\u00FC|ue)hren|kopieren|f(?:\u00FC|ue)gen|ex\u00E9cutez|collez|copiez|ejecute|pegue|esegua|incolli|copie|execute|cole|wklej|uruchom)\b[^.\n]{0,60}\b(?:Befehl|commande|comando|opdracht|polecenie)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RunRequest();

    private static bool IsToKnownSite(string target) => !Uri.TryCreate(target, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || WellKnownDomains.Contains(uri.SafeHost());

    private static IEnumerable<YaraRuleMatch> CheckSender(
        (string Name, string Address) sender, List<string> replies, string authentication, IReadOnlyList<Brand> brands, IReadOnlyCollection<string> ownDomains, IReadOnlyCollection<string> ours,
        bool isConfirmed, bool isFromUs, bool isVouchedFor, List<string> unclear)
    {
        var domain = DomainOf(sender.Address);
        var results = authentication.Split(' ');
        var isForged = !isVouchedFor && (results.Contains("dmarc=fail") || results.Contains("compauth=fail"));
        if (isForged)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-001", "Email_Sender_Forged", "High",
                "The sender's domain failed authentication.", [.. new[] { domain }.Where(d => d.Length > 0), .. results.Where(r => r.EndsWith("=fail", StringComparison.Ordinal))]);
        }

        if (domain.Length == 0)
        {
            yield break;
        }

        if (isVouchedFor)
        {
            unclear.Add($"The checks of the sender '{ArchiveInspector.Printable(sender.Address)}' failed. Exchange accepted that, because a server that it trusts has changed the email and says that it was real. NineLives cannot check that, so a forged one {AnalysisGap.Marker}.");
        }
        else if (isForged)
        {
            // Said already
        }
        else if (!results.Contains("dkim=pass") && !results.Contains("dmarc=pass") && (results.Contains("spf=fail") || results.Contains("spf=softfail")))
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-001", "Email_Sender_Not_Confirmed", "Medium",
                "The message was sent by a server that the domain does not list.", [domain, .. results.Where(r => r.StartsWith("spf=", StringComparison.Ordinal))]);
        }

        var root = PhishingInspector.GetRegistrableDomain(domain);
        var namedAddress = EmailAddress().Match(sender.Name).Value;
        var match = BrandImpersonation.Find(domain, root, string.Empty, brands);

        // One letter turns shorter names into ordinary words, such as "health" and "healthy"
        const int minNameToImitate = 7;

        // A service that writes for somebody names them, and answers go to them. For the names that attackers use, that is no excuse.
        var writesFor = isConfirmed && namedAddress.Length > 0 && ((replies.Contains(namedAddress, StringComparer.OrdinalIgnoreCase) && replies.TrueForAll(r => r.Equals(namedAddress, StringComparison.OrdinalIgnoreCase) || PhishingInspector.GetRegistrableDomain(DomainOf(r)) == root)) || sender.Name.Contains(" via ", StringComparison.OrdinalIgnoreCase)) && DomainOf(namedAddress) is var namedDomain &&
            !WellKnownDomains.IsWithin(namedDomain, ours) && !BrandImpersonation.IsOfKnownBrand(PhishingInspector.GetRegistrableDomain(namedDomain));

        // "Microsoft Outlook" is the name with which Exchange says that an email was not delivered
        var isBounce = isConfirmed && SystemMailbox().IsMatch(sender.Address) && ownDomains.Any(own => WellKnownDomains.IsWithin(domain, [PhishingInspector.GetRegistrableDomain(own).Split('.')[0] + BrandImpersonation.TenantEnding]));

        // Teams of the organisation are called after the products that they look after
        var imitated = (isBounce || isFromUs ? null : BrandImpersonation.FindInDisplayName(sender.Name, root))
            ?? (match.Match is BrandMatch.Host or BrandMatch.Lookalike && !(match.IsOwn && match.Match == BrandMatch.Host) || (match is { IsOwn: true, Match: BrandMatch.Typo } && match.Brand.IndexOf('.', StringComparison.Ordinal) >= minNameToImitate) ? match.Brand : null)
            ?? ownDomains.FirstOrDefault(own => !WellKnownDomains.IsWithin(domain, [own]) && $".{domain}".Contains($".{own}.", StringComparison.OrdinalIgnoreCase) && !root.StartsWith($"{own}.", StringComparison.OrdinalIgnoreCase))
            ?? (namedAddress.Length > 0 && !writesFor && PhishingInspector.GetRegistrableDomain(DomainOf(namedAddress)) != root ? namedAddress : null);
        if (imitated is not null)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-002", "Email_Sender_Imitates_Someone", "High",
                "The sender poses as a brand or an address that did not send this message.", [$"{imitated} from {domain}"]);
        }
        else if (match.Match is BrandMatch.Typo or BrandMatch.Host)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-002", "Email_Sender_Resembles_Someone", "Medium",
                "The sender's domain resembles one that it does not belong to.", [$"{domain} resembles {match.Brand}"]);
        }

        if (imitated is null && writesFor && !isFromUs && (!WellKnownDomains.IsKnownService(domain) || WellKnownDomains.IsMailbox(domain)) && PhishingInspector.GetRegistrableDomain(DomainOf(namedAddress)) != root)
        {
            unclear.Add($"'{ArchiveInspector.Printable(domain)}' writes in the name of '{ArchiveInspector.Printable(namedAddress)}', as some services do. Anyone can write that, so a false name {AnalysisGap.Marker}.");
        }

        // Surveys and payrolls come like this, and so do most attempts to pose as the IT department
        if (imitated is null && !isFromUs && !WellKnownDomains.IsOfOrganisation(domain, ownDomains) && !(isConfirmed && WellKnownDomains.IsKnownService(domain) && !WellKnownDomains.IsMailbox(domain)) &&
            BrandImpersonation.FindOwnInDisplayName(sender.Name, root, brands) is { } ownName && PosesAsOrganisation(sender.Name, ownName, ownDomains))
        {
            unclear.Add($"The sender calls itself '{ArchiveInspector.Printable(sender.Name)}', with the name of your organisation ('{ownName}'), and writes from '{ArchiveInspector.Printable(domain)}'. Anyone can write that, so a false name {AnalysisGap.Marker}.");
        }

        var elsewhere = replies.Select(DomainOf).Where(d => PhishingInspector.GetRegistrableDomain(d) != root).Distinct(StringComparer.Ordinal).ToList();
        if (elsewhere.Count > 0 && !(WellKnownDomains.Contains(domain) && isConfirmed))
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-004", "Email_Replies_Go_Elsewhere", "Low",
                "Replies go to another domain than the sender's. Newsletters do this too.", [.. elsewhere.Select(d => $"{domain} to {d}")]);
        }
    }

    /// <summary>
    /// The name of a company is often an ordinary word, as in "Tech Summit 2026". So it has to stand alone, with one of the
    /// departments that write to everybody, or as an address.
    /// </summary>
    private static bool PosesAsOrganisation(string name, string ownName, IReadOnlyCollection<string> ownDomains)
    {
        var letters = BrandImpersonation.ReadLetters(name);
        var own = BrandImpersonation.ReadLetters(ownName);
        return letters.Trim(' ', '"', '\'') == own || ownDomains.Any(domain => letters.Contains(BrandImpersonation.ReadLetters(domain), StringComparison.Ordinal)) ||
            (WholeWords().Matches(letters).Any(word => word.Value == own) && (Department().IsMatch(name) || Department().IsMatch(letters)));
    }

    [GeneratedRegex(@"[\p{L}\p{N}]{1,100}", RegexOptions.CultureInvariant)]
    private static partial Regex WholeWords();

    [GeneratedRegex(@"\b(?:IT|ICT|HR|RH|CEO|CFO|help ?-?desk|service ?-?desk|support|admin\w{0,12}|security|sicherheit|payroll|lohn\w{0,20}|gehalt\w{0,20}|personal(?:abteilung|wesen)|human resources|ressources humaines|recursos humanos|risorse umane|accounts?|accounting|finance|buchhaltung|comptabilit\w{1,3}|contabil\w{1,6}|management|gesch\u00E4ftsf\u00FChrung|benefits|compliance|legal|team|notifications?|mail(?:box|er)?|voicemail|portal|intranet)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Department();

    /// <summary>
    /// What a person takes the text of a link for, who sees neither that its letters are wide ones nor that one of them is
    /// Cyrillic. A site can have such letters in its name, so they are only read as others where that gives a well-known one.
    /// </summary>
    private static string AsRead(string text, IReadOnlyCollection<string> ownDomains)
    {
        if (Ascii.IsValid(text))
        {
            return text;
        }

        var plain = ReadableText.Of(text);
        return !Ascii.IsValid(plain) && BrandImpersonation.ReadLetters(plain) is var similar && SiteInText().Match(similar) is { Success: true } site && (WellKnownDomains.Contains(site.Value) || WellKnownDomains.IsWithin(site.Value, ownDomains)) ? similar : plain;
    }

    [GeneratedRegex(@"\b(?:[a-z0-9\-]{1,63}\.){1,10}[a-z]{2,24}\b", RegexOptions.CultureInvariant)]
    private static partial Regex SiteInText();

    /// <param name="confirmedSender">The domain of the sender, when the receiving server found that the message is from there.</param>
    /// <param name="unclear">Gets what cannot be found out about a link.</param>
    private IEnumerable<YaraRuleMatch> CheckLinks(IReadOnlyList<HtmlLink> links, IReadOnlyCollection<string> ownDomains, string? confirmedSender, List<string> unclear)
    {
        const int maxText = 300;
        const int maxAddress = 500;
        var deceptive = new List<string>();
        var namesKnownSite = false;
        foreach (var link in links)
        {
            foreach (var text in (link.FullText is null || link.FullText == link.Text ? [link.Text] : new[] { link.Text, link.FullText }).Select(text => AsRead(text, ownDomains)))
            {
                // A single word that is an address, or a full address between a few others. "Read more at contoso.com" is not
                // a promise about where the link goes.
                var address = text.Contains(' ') || text.Contains('@') ? text.Length <= maxText ? FullAddress().Match(text).Value : string.Empty : text;
                if (address.Length == 0 || _iocExtractor.Extract(address[..Math.Min(address.Length, maxAddress)]).FirstOrDefault(i => i.Type == IocType.Domain) is not { } shown ||
                    !Uri.TryCreate(link.Target, UriKind.Absolute, out var target) || target.Scheme is not ("http" or "https"))
                {
                    continue;
                }

                var host = LinkWrappers.Destination(target).SafeHost();
                if (WellKnownDomains.HaveSameOwner(shown.Value, target.SafeHost()) || WellKnownDomains.HaveSameOwner(shown.Value, host))
                {
                    continue;
                }

                // The address of the organisation alone is in the signatures that others quote, with links that count clicks. Its
                // newsletters count them as well, and some of its pages are on a platform.
                var isOwnPage = WellKnownDomains.IsWithin(shown.Value, ownDomains) && !ownDomains.Contains(HomePage().Replace(address, "$1"), StringComparer.OrdinalIgnoreCase) &&
                    !(confirmedSender is not null && WellKnownDomains.HaveSameOwner(confirmedSender, shown.Value)) &&
                    !WellKnownDomains.IsOfOrganisation(host, ownDomains);
                if (isOwnPage && LinkWrappers.NamedDomain(target) is { } named && WellKnownDomains.HaveSameOwner(shown.Value, named))
                {
                    // Anyone can write another domain there
                    isOwnPage = false;
                    unclear.Add($"Mimecast has replaced a link to '{shown.Value}' and tells only the domain behind it, so where it leads {AnalysisGap.Marker}.");
                }

                deceptive.Add($"{shown.Value} opens {host}");
                if ((isOwnPage || WellKnownDomains.Contains(shown.Value)) && !(confirmedSender is not null && !WellKnownDomains.IsMailbox(confirmedSender) && WellKnownDomains.HaveSameOwner(confirmedSender, shown.Value) && WellKnownDomains.IsMailingService(host)))
                {
                    namesKnownSite |= !WellKnownDomains.IsMailingService(host);
                    if (WellKnownDomains.IsMailingService(host) && !WellKnownDomains.IsWithin(shown.Value, ProfilesInNewsletters))
                    {
                        unclear.Add($"A link that names '{shown.Value}' goes through a service that counts clicks ('{host}'), and whoever pays for it decides where it leads, so another site behind it {AnalysisGap.Marker}.");
                    }
                }

                break;
            }
        }

        if (deceptive.Count > 0)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-003", "Email_Link_Shows_Another_Site", namesKnownSite ? "High" : "Medium",
                "The link text shows one site but opens another. Newsletters do this to count clicks.",
                deceptive.Distinct(StringComparer.Ordinal).Take(5).ToList());
        }
    }

    [GeneratedRegex(@"^(?:postmaster|mailer-daemon|MicrosoftExchange[0-9a-f]{32})@", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SystemMailbox();

    [GeneratedRegex(@"\bhttps?://[^\s<>""']{4,}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FullAddress();

    [GeneratedRegex(@"^(?:https?://)?(?:www\.)?([^/]+)/?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HomePage();

    private static IEnumerable<YaraRuleMatch> CheckAttachmentNames(IReadOnlyList<EmailAttachment> attachments)
    {
        // Strip invisible/zero-width/BiDi controls BEFORE matching so trailing ZWSP/BOM cannot evade extension rules.
        var listing = string.Join('\n', attachments.Select(a => $"archive entry: {CaseExplainer.WithoutInvisibleForIdentifier(a.Name).TrimEnd(' ', '.')}"));
        List<string> Named(Regex names, Regex others) => names.Matches(listing)
            .Concat(others.Matches(listing))
            .Select(m => ArchiveInspector.Printable(m.Value["archive entry: ".Length..]))
            .Take(5)
            .ToList();

        if (Named(ArchivedScriptRegex(), AttachedScriptRegex()) is { Count: > 0 } scripts)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-005", "Email_Attaches_Script_Or_Shortcut", "High",
                "The email delivers a script, shortcut or settings file, which does something as soon as it is opened.", scripts);
        }

        if (Named(ArchivedProgramRegex(), AttachedProgramRegex()) is { Count: > 0 } programs)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-006", "Email_Attaches_Program", "Medium",
                "The email delivers a program, an installer, an application for a phone, a disk image, or a database or project that can start programs.", programs);
        }
    }

    private static IEnumerable<YaraRuleMatch> CheckShares(IEnumerable<string> addresses)
    {
        if (addresses.Take(5).Select(ArchiveInspector.Printable).ToList() is { Count: > 0 } shares)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-009", "Email_Links_To_A_File_On_A_Server", "High",
                "A link or picture opens a file on a computer outside the organisation instead of a page. That sends the user's password hash there.", shares);
        }
    }

    private static IEnumerable<YaraRuleMatch> CheckForm(HtmlContents html)
    {
        if (html.AsksForPassword)
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-010", "Email_Asks_For_A_Password", "High",
                "The email itself has a field for a password. Mail programs send what is entered there, and no genuine service asks for it that way.",
                [html.FormTargets.FirstOrDefault(t => t.Length > 0) is { } target ? ArchiveInspector.Printable(target) : "password field"]);
        }
    }

    private static IEnumerable<YaraRuleMatch> CheckReminder(string? sound)
    {
        if (sound is not null && RtfDocument.IsRemote(sound))
        {
            yield return new YaraRuleMatch(
                "NL-MAIL-008", "Email_Reminder_Loads_A_Sound_From_A_Server", "High",
                "Outlook loads the sound for the reminder from another computer as soon as the message arrives. That sends the user's password hash there (CVE-2023-23397).",
                [ArchiveInspector.Printable(sound)]);
        }
    }

    /// <summary>Splits <c>"Name" &lt;address&gt;</c>.</summary>
    /// <summary>A server writes a domain with other letters in the notation of the internet.</summary>
    private static string OrganisationOf(string domain)
    {
        try
        {
            return PhishingInspector.GetRegistrableDomain(new IdnMapping().GetAscii(domain.Trim('.')));
        }
        catch (ArgumentException)
        {
            return domain;
        }
    }

    /// <summary>One or more senders, separated by commas, which can also be in names, remarks and brackets.</summary>
    /// <param name="alsoBetween">Another sign that separates them. Outlook writes a semicolon.</param>
    private static List<(string Name, string Address)> SendersIn(string header, char alsoBetween = ',')
    {
        var senders = new List<(string Name, string Address)>();
        for (int i = 0, start = 0; i <= header.Length; i++)
        {
            if (i < header.Length && header[i] is '(' or '"' or '<')
            {
                i = EndOfRemark(header, i);
            }

            // A part without an address is the beginning of a name, such as "PayPal, Inc."
            if ((i >= header.Length || header[i] == ',' || header[i] == alsoBetween) && ReadAddress(header[Math.Min(start, header.Length)..Math.Min(i, header.Length)]) is { Address.Length: > 0 } sender)
            {
                senders.Add(sender);
                start = i + 1;
            }
        }

        // Something that is not closed can hide all of it
        return senders.Count > 0 || ReadAddress(header) is not { Address.Length: > 0 } only ? senders : [only];
    }

    private static (string Name, string Address) ReadAddress(string header)
    {
        var open = header.LastIndexOf('<');
        var address = open < 0 ? AddressInHeader().Match(header) : AddressInHeader().Match(header, open);
        var end = open < 0 ? address.Index + address.Length : header.IndexOf('>', open) + 1;

        // Mail programs also show a remark, and what stands behind the address
        return ($"{header[..(open < 0 ? address.Index : open)].Trim(' ', '"')} {(end > 0 ? header[end..] : string.Empty)}".Trim(), address.Value);
    }

    /// <summary>Unlike in a text, everything up to the bracket belongs to it. Half of "r&amp;d@contoso.com" is somebody else.</summary>
    [GeneratedRegex(@"(?<![^\s<>""(),:;\[\]\\@])[^\s<>""(),:;\[\]\\@]{1,128}@[\w.\-]{1,253}", RegexOptions.CultureInvariant)]
    private static partial Regex AddressInHeader();

    /// <summary>RFC 5322 has angle brackets around it, and 998 is the length of a line.</summary>
    [GeneratedRegex(@"<[^<>\s]{1,996}>", RegexOptions.CultureInvariant)]
    private static partial Regex MessageId();

    private static string DomainOf(string address) => address[(address.LastIndexOf('@') + 1)..].ToLowerInvariant();

    /// <summary>In angle brackets, an address can go on in the next line.</summary>
    [GeneratedRegex(@"<https?://[^\s<>]{1,1000}(?:\r?\n[^\s<>]{1,1000}){1,10}>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WrappedAddress();

    [GeneratedRegex(@"\r?\n", RegexOptions.CultureInvariant)]
    private static partial Regex LineEnd();

    /// <summary>A bounced message names its recipients there, who are no indicators.</summary>
    [GeneratedRegex(@"\bhttps?:[\\/]{1,4}\S{4,2000}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AddressInSubject();

    [GeneratedRegex(@"\.(?:png|jpe?g|gif|bmp|tiff?|webp|ico)$|^[^.]*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PictureName();

    /// <summary>In some 15 languages. A ticket also has a code, but only somebody else is to scan it.</summary>
    [GeneratedRegex(@"\b(?:scan(?:ning|nen|ne[zr]?|n)?|escane(?:e|a|ar|ie|ando)|scansion(?:a|are|ando)|digitali[sz]e|skann?(?:a|er|aa|ować|uj)|zeskanuj|naskenujte|отсканируйте|сканируйте|taratın|tarayın)\b[^.\n]{0,60}(?:\bQR|\bcod|\bkod|\bkód|\bкод|\bphone|\bsmartphone|\bmobile|\bcamera|\bhandy|\btelefon|\btéléphone|\bteléfono)|\b(?:use|open|via|verwenden|nutzen|utilisez|usa|using|with)\b[^.\n]{0,30}\bQR\b|\bQR[ -]?code\b[^.\n]{0,30}\b(?:below|attached|above|with your|unten|ci-dessous)\b|(?:扫描|扫一扫|掃描|スキャン|読み取)[^。\n]{0,30}(?:码|碼|コード|QR)|(?:QR|二维码|二維碼)[^。\n]{0,30}(?:扫|掃|スキャン|読み取)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScanRequest();

    /// <summary>Exchange writes it at the end, where nothing that the sender chooses can stand. 130 is a trusted ARC seal.</summary>
    [GeneratedRegex(@"(?:^|;)\s*compauth=pass\s{1,10}\(?reason=130\)?[\s;]{0,10}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AcceptedSeal();

    [GeneratedRegex(@"\b(?:spf|dkim|dmarc|compauth)=[a-z]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuthenticationResult();

    /// <summary>The domain in "From" that DMARC was about.</summary>
    [GeneratedRegex(@"(?:^|;)\s*dmarc=(?:pass|bestguesspass)\b[^;]{0,300}?\sheader\.from=(?:[^\s;@]{1,128}@)?(?<domain>[\w.\-]{1,253})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CheckedSender();

    [GeneratedRegex(@"(?:^|;)\s*(?<result>(?:spf|dkim|dmarc|compauth)=[a-z]+)(?!\S{0,400}@)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ResultOfCheck();

    [GeneratedRegex(@"(?:sender IP is |client-ip=|\bCIP:)(?<ip>[0-9a-f.:]{3,45})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SenderIpAddress();

    /// <summary>With an equals sign, because mailing services write the address of the recipient into their own.</summary>
    [GeneratedRegex(@"(?<![\w.+\-=])[\w.+\-=]{1,128}@[\w.\-]{1,253}", RegexOptions.CultureInvariant)]
    private static partial Regex EmailAddress();
}
