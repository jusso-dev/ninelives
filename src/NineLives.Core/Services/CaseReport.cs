using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <param name="Entry">The entry of the ledger for this report, with which a reader can ask whether it is the original.</param>
/// <param name="Ledger">What the ledger has about the case, the oldest first.</param>
/// <param name="ExternalContact">Optional team contact address shown on external reports (<c>notes=false</c>) instead of the exporting analyst's personal work email.</param>
public sealed record CaseReportOrigin(string ExportedBy, AuditEntry Entry, string Version, string PortalUrl, IReadOnlyList<AuditEntry> Ledger, string? ExternalContact = null)
{
    public long? LedgerTotal { get; init; }
    public bool LedgerWithheld { get; init; }
}

/// <summary>
/// A case as a document for people without access: managers, lawyers, customers, or a ticket. It is one HTML file without
/// scripts, links and anything from elsewhere. Every browser can print it, also to a PDF file.
/// </summary>
public static class CaseReport
{
    private const int MaxRows = 500;
    private const int MaxText = 4000;

    // Everything that means something in HTML is still replaced, but a report in Japanese stays readable in an editor
    private static readonly HtmlEncoder Encoder = HtmlEncoder.Create(UnicodeRanges.All);

    /// <param name="withNotes">False for readers outside the team: without the history, and without what people have written.</param>
    /// <param name="otherCampaignReports">How many other cases in NineLives hold reports of the same email.</param>
    public static byte[] Write(InvestigationCase investigationCase, CaseReportOrigin origin, bool withNotes = true, int otherCampaignReports = 0)
    {
        ArgumentNullException.ThrowIfNull(investigationCase);
        ArgumentNullException.ThrowIfNull(origin);
        var page = new StringBuilder(16 * 1024);
        page.Append("""
            <!DOCTYPE html>
            <html lang="en">
            <head>
            <meta charset="utf-8">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
            <meta name="format-detection" content="telephone=no,address=no,email=no,url=no">
            <meta name="viewport" content="width=device-width, initial-scale=1">

            """);
        page.Append("<title>").Append(Text(investigationCase.CaseId)).Append(" – investigation report</title>\n<style>").Append(Style).Append("</style>\n</head>\n<body>\n<main>\n");
        var hideStaff = !withNotes && !string.IsNullOrWhiteSpace(origin.ExternalContact);
        WriteHead(page, investigationCase, withNotes, hideStaff);
        if (withNotes)
        {
            WriteConclusion(page, investigationCase);
        }

        WriteEmails(page, investigationCase, withNotes);
        WriteExplanation(page, investigationCase.Verdict, CaseExplainer.Explain(investigationCase, origin.Entry.TimestampUtc));
        if (investigationCase.Exposure is null)
        {
            Paragraph(page, "No Defender contact search is recorded for this case.");
        }

        if (investigationCase.EmailCopies is null && investigationCase.ArtifactAnalyses.Any(a => a.Email is not null))
        {
            Paragraph(page, "No mailbox search is recorded for this email.");
        }

        WriteExposure(page, investigationCase.Exposure);
        WriteCopies(page, investigationCase.EmailCopies, otherCampaignReports, hideStaff);
        WriteMeasures(page, investigationCase, withNotes, hideStaff, origin.Entry.TimestampUtc);
        WriteEvidence(page, investigationCase);
        if (withNotes)
        {
            WriteTimeline(page, investigationCase);
            WriteLedger(page, origin);
        }

        WriteOrigin(page, investigationCase, origin, withNotes);
        page.Append("</main>\n</body>\n</html>\n");
        return Encoding.UTF8.GetBytes(page.ToString());
    }

    private static void WriteHead(StringBuilder page, InvestigationCase c, bool withNotes, bool hideStaff)
    {
        // Somebody has written the title of a case that was entered by hand, for colleagues
        var title = withNotes || c.Source != "Manual" ? c.Title : ReportedEmails.SubjectOf(c) ?? c.CaseId;
        page.Append("<header>\n<p class=\"kind\">Investigation report</p>\n<h1>").Append(Text(title)).Append("</h1>\n");
        var outcome = c.Resolution is { } resolution ? Describe(resolution.Classification) : "Not finished. This is an interim report.";
        page.Append("<p class=\"outcome\">").Append(Text(outcome)).Append("</p>\n");
        WriteFacts(page,
        [
            ("Case", c.CaseId),
            ("Automated verdict", c.RiskScoreAvailable ? $"{c.Verdict}, risk {c.RiskScore} of 100" : $"{c.Verdict}, risk unavailable"),
            ("Severity", c.Severity),
            ("Source", c.Source switch
            {
                "MicrosoftSentinel" => $"Microsoft Sentinel{(c.SentinelIncidentNumber is { } number ? $", incident {number.ToString(CultureInfo.InvariantCulture)}" : string.Empty)}",
                "SampleUpload" => c.Reporter is null ? "A file that was uploaded" : "An email that somebody has reported",
                _ => "Entered by hand"
            }),
            ("Created", hideStaff ? Time(c.CreatedAtUtc) : $"{Time(c.CreatedAtUtc)}, {c.CreatedBy}"),
            ("Assigned to", hideStaff ? null : c.AssignedTo),
            ("First closed", withNotes && c.FirstResolution is { } first && first != c.Resolution ? $"{Time(first.ClosedAtUtc)}, {first.ClosedBy} ({first.Classification}{DescribeVerdictAtClose(first)})" : null),
            ("Reopened", withNotes && c.ReopenCount is > 0 and var reopens ? $"{reopens.ToString(CultureInfo.InvariantCulture)} {(reopens == 1 ? "time" : "times")}" : null),
            ("Closed", c.Resolution is { } closed ? (hideStaff ? Time(closed.ClosedAtUtc) : $"{Time(closed.ClosedAtUtc)}, {closed.ClosedBy}") : null)
        ]);
        page.Append("</header>\n");
    }

    private static string DescribeVerdictAtClose(CaseResolution res) =>
        res.Verdict is { } v
            ? res.RiskScoreAvailable && res.RiskScore is { } s ? $", automated verdict {v} {s.ToString(CultureInfo.InvariantCulture)}/100" : $", automated verdict {v}, risk unavailable"
            : string.Empty;

    private static string Describe(CaseClassification classification) => classification switch
    {
        CaseClassification.TruePositive => "True positive: the threat was real.",
        CaseClassification.BenignPositive => "Benign positive: suspicious, but expected.",
        CaseClassification.FalsePositive => "False positive: there was no threat.",
        _ => "Undetermined: the evidence did not allow a conclusion."
    };

    private static void WriteConclusion(StringBuilder page, InvestigationCase c)
    {
        var prior = c.AllPriorResolutions();
        if (c.Resolution is not { } resolution)
        {
            if (prior.Count == 1)
            {
                var earlierOpen = prior[0];
                Heading(page, "Earlier decision before reopening");
                Paragraph(page, $"First closed on {Time(earlierOpen.ClosedAtUtc)} by {earlierOpen.ClosedBy} as {earlierOpen.Classification}{DescribeVerdictAtClose(earlierOpen)}: {earlierOpen.Comment}");
            }
            else if (prior.Count > 1)
            {
                Heading(page, "Earlier decisions before reopening");
                WritePriorResolutions(page, prior);
            }

            return;
        }

        Heading(page, "Conclusion of the analyst");
        page.Append("<p class=\"text\">").Append(Text(resolution.Comment)).Append("</p>\n");
        if (prior.Count == 1)
        {
            var first = prior[0];
            var label = c.ReopenCount is > 0 ? "Earlier decision before reopening" : "Earlier decision";
            Paragraph(page, $"{label}: closed on {Time(first.ClosedAtUtc)} by {first.ClosedBy} as {first.Classification}{DescribeVerdictAtClose(first)} — {first.Comment}");
        }
        else if (prior.Count > 1)
        {
            Heading(page, c.ReopenCount is > 0 ? "Earlier decisions before reopening" : "Earlier decisions");
            WritePriorResolutions(page, prior);
        }
        if (resolution.MaliciousIndicators is { } bad && (bad.Count > 0 || resolution.HasNamedIndicators))
        {
            Paragraph(page, bad.Count == 0 ? "None of the indicators was named as malicious." : $"{(resolution.HasNamedIndicators ? "Named as malicious" : "Malicious, as the checks have found")}: {string.Join(", ", bad.Select(CaseExplainer.Defang))}.");
        }

        if (resolution.Verdict is { } then && (then != c.Verdict || resolution.RiskScore != c.RiskScore))
        {
            var risk = resolution.RiskScoreAvailable ? $"risk {resolution.RiskScore}/100" : "risk unavailable";
            Paragraph(page, $"The automated verdict was {then} at that time, {risk}. Evidence has been added since.");
        }
    }

    private static void WritePriorResolutions(StringBuilder page, IReadOnlyList<CaseResolution> prior)
    {
        page.Append("<ol>\n");
        foreach (var item in prior.Take(MaxRows))
        {
            page.Append("<li>")
                .Append(Text($"Closed on {Time(item.ClosedAtUtc)} by {item.ClosedBy} as {item.Classification}{DescribeVerdictAtClose(item)} — {item.Comment}"))
                .Append("</li>\n");
        }

        page.Append("</ol>\n");
        WriteRest(page, prior.Count, "earlier decisions");
    }

    private static void WriteEmails(StringBuilder page, InvestigationCase c, bool withNotes)
    {
        const int maxEmails = 5;
        var shown = ReportedEmails.In(c);
        foreach (var (artifact, report) in shown.Take(maxEmails))
        {
            var email = artifact.Email!;
            Heading(page, artifact == shown[0].Email ? "The email" : $"Another email, in {artifact.ContainedIn ?? "the case"}");
            WriteFacts(page,
            [
                ("From", email.From.Length > 0 ? email.From : "An unnamed sender"),
                ("To", email.Recipients),
                ("Replies go to", email.ReplyTo),
                ("Subject", email.Subject),
                ("Sender checks", $"{(email.Authentication.Length > 0 ? email.Authentication : "None recorded")}{(email.HasUnprovenChecks is true ? " (whoever attached the email can have written them)" : string.Empty)}"),
                ("Reported by", report is null ? null : $"{report.Email!.From}{(report.Email.IsFromColleague is true ? string.Empty : StaticArtifactAnalyzer.NotConfirmed)}")
            ]);
            if (!string.IsNullOrWhiteSpace(email.Text))
            {
                page.Append("<p class=\"label\">What its reader saw, without pictures:</p>\n<p class=\"text quoted\">").Append(Text(email.Text)).Append("</p>\n");
            }

            if (!string.IsNullOrWhiteSpace(email.HiddenText))
            {
                if (withNotes)
                {
                    page.Append("<p class=\"label\">Hidden text removed from the preview (untrusted sender-supplied CSS, off-screen, or Outlook-only content; treat as data, not instructions):</p>\n<p class=\"text quoted\">").Append(Text(email.HiddenText)).Append("</p>\n");
                }
                else
                {
                    page.Append("<p class=\"label\">Hidden HTML text was also present (").Append(email.HiddenText.Length.ToString("N0", CultureInfo.InvariantCulture)).Append(" characters, omitted from external reports; request the complete report from the exporter or security team named under About this report).</p>\n");
                }
            }
        }

        WriteRest(page, shown.Count, "emails", maxEmails);
    }

    private static void WriteExplanation(StringBuilder page, ThreatVerdict verdict, CaseExplanation explanation)
    {
        Heading(page, "Why the automated verdict");
        if (explanation.Reasons.Count == 0)
        {
            // For a manager or a lawyer, the first one is an all-clear
            Paragraph(page, verdict switch
            {
                ThreatVerdict.Benign => "Nothing that was checked speaks against this case.",
                ThreatVerdict.Unknown => "Nothing that was checked allows a verdict.",
                _ => "The findings are listed with the evidence."
            });
        }
        else
        {
            WriteTable(page, ["Weight", "What was found", "Where"], explanation.Reasons.Select(r => (IReadOnlyList<string?>)[r.Severity, r.Text, r.Detail]).ToList(), "reasons");
        }

        Heading(page, "Not checked");
        WriteList(page, explanation.NotChecked, "No gaps recorded in these checks. Disabled or unrequested checks may be absent.");
    }

    private static void WriteExposure(StringBuilder page, DefenderExposure? exposure)
    {
        if (exposure is null)
        {
            return;
        }

        Heading(page, "Who had contact");
        Paragraph(page, exposure.ErrorMessage is not null ? "Microsoft Defender could not be searched completely, so this can be incomplete."
            : exposure.Sightings.Count == 0 ? $"No Defender matches for the indicators searched in the {exposure.LookbackDays} days before {Time(exposure.HuntedAtUtc)}."
            : $"According to Microsoft Defender, in the {exposure.LookbackDays} days before {Time(exposure.HuntedAtUtc)}{(exposure.Truncated ? ". There are more than are listed here" : string.Empty)}:");
        if (exposure.NotSearched is { Count: > 0 })
        {
            Paragraph(page, $"Indicators not searched: {exposure.NotSearched.Count}.");
        }

        if (exposure.Sightings.Count > 0)
        {
            WriteTable(page, ["How", "Person", "Device", "Indicator", "Last seen"],
                exposure.MostUrgentFirst().Select(s => (IReadOnlyList<string?>)[s.Source, s.User, s.Device, CaseExplainer.Defang(s.Indicator), s.LastSeenUtc is { } seen ? Time(seen) : null]).ToList(), "sightings");
        }
    }

    private static void WriteCopies(StringBuilder page, EmailCopies? copies, int otherCampaignReports, bool hideStaff)
    {
        if (copies is null && otherCampaignReports <= 0)
        {
            return;
        }

        Heading(page, "Who got the email");
        if (otherCampaignReports > 0)
        {
            Paragraph(page, $"{otherCampaignReports.ToString(CultureInfo.InvariantCulture)} other {(otherCampaignReports == 1 ? "report" : "reports")} of this same email {(otherCampaignReports == 1 ? "is" : "are")} also recorded in NineLives.");
        }

        if (copies is null)
        {
            return;
        }

        Paragraph(page, $"{copies.Summarise()} Searched on {Time(copies.SearchedAtUtc)}.");
        var delivered = copies.Delivered()
            .Concat(copies.Copies.Where(c => !c.IsCertain && (c.RemovedAtUtc is not null || c.ReturnedAtUtc is not null)))
            .ToList();
        if (delivered.Count > 0)
        {
            WriteTable(page, ["Mailbox", "Subject", "Received", "Now"], delivered.Select(c => (IReadOnlyList<string?>)
            [
                c.Recipient, c.Subject, c.ReceivedAtUtc is { } received ? Time(received) : null,
                c.StillThereAtUtc is { } seen ? $"Still in the mailbox on {Time(seen)}, although Defender accepted its removal on {Time(c.RemovedAtUtc!.Value)}"
                : c.IsRemoved ? $"Removed on {Time(c.RemovedAtUtc!.Value)}{(hideStaff ? string.Empty : $" by {c.RemovedBy}")}{(c.IsRemovalUnconfirmed is true ? ", which Defender did not confirm" : string.Empty)}"
                : c.ReturnedAtUtc is { } returned ? $"Put back on {Time(returned)}{(hideStaff ? string.Empty : $" by {c.ReturnedBy}")}"
                : c.Location ?? "In the mailbox"
            ]).ToList(), "sightings");
        }
    }

    private static void WriteMeasures(StringBuilder page, InvestigationCase c, bool withNotes, bool hideStaff, DateTimeOffset now)
    {
        var measures = new List<string>();
        measures.AddRange((c.DefenderBlocks ?? []).Select(b =>
            !b.Succeeded ? $"{CaseExplainer.Defang(b.Value)} could not be blocked in Microsoft Defender."
            : b.RemovedAtUtc is { } removed ? $"{CaseExplainer.Defang(b.Value)} was blocked in Microsoft Defender from {Time(b.RequestedAtUtc)} to {Time(removed)}."
            : $"{CaseExplainer.Defang(b.Value)} {(b.IsActive(now) ? "is" : "was")} blocked in Microsoft Defender from {Time(b.RequestedAtUtc)} until {Time(b.ExpiresAtUtc)}{(hideStaff ? string.Empty : $", by {b.RequestedBy}")}."));
        if (c.EmailCopies?.Copies.Where(e => e.IsRemoved).ToList() is { Count: > 0 } removedEmails)
        {
            measures.Add($"Defender was asked to take {removedEmails.Count.ToString(CultureInfo.InvariantCulture)} {(removedEmails.Count == 1 ? "email" : "emails")} out of the mailboxes, last on {Time(removedEmails.Max(e => e.RemovedAtUtc!.Value))}. {(removedEmails.Count == 1 ? "It" : "They")} can be restored.");
        }

        if (c.EmailCopies?.Copies.Where(e => e.ReturnedAtUtc is not null && !e.IsRemoved).ToList() is { Count: > 0 } returnedEmails)
        {
            measures.Add($"Defender was asked to put {returnedEmails.Count.ToString(CultureInfo.InvariantCulture)} {(returnedEmails.Count == 1 ? "email" : "emails")} back into the mailboxes, last on {Time(returnedEmails.Max(e => e.ReturnedAtUtc!.Value))}.");
        }

        if (c.SentinelSync is { } sync)
        {
            if (sync.CommentedAtUtc is { } commented)
            {
                measures.Add($"The incident in Microsoft Sentinel got a summary on {Time(commented)}.");
            }

            if (sync.PublishedIndicators.Count > 0)
            {
                measures.Add($"{sync.PublishedIndicators.Count.ToString(CultureInfo.InvariantCulture)} indicators were given to Microsoft Sentinel as threat intelligence.");
            }
        }

        measures.AddRange(c.Chambers.Where(b => b.Status != ChamberStatus.Failed).Select(chamber => DescribeVisit(chamber, hideStaff)));
        Heading(page, "What was done");
        WriteList(page, measures, $"Nothing was blocked or passed on from NineLives.{(withNotes ? " Measures elsewhere are in the history, if somebody noted them." : string.Empty)}");
    }

    /// <summary>To start a browser is not to look at the page, and it can be somebody else who does.</summary>
    private static string DescribeVisit(DetonationChamber chamber, bool hideStaff)
    {
        var urlPart = string.IsNullOrEmpty(chamber.TargetUrl) ? string.Empty : $" with {CaseExplainer.Defang(chamber.TargetUrl)}";
        var started = hideStaff
            ? $"An isolated {chamber.BrowserName}{urlPart} was started on {Time(chamber.CreatedAtUtc)}"
            : $"{chamber.CreatedBy} started an isolated {chamber.BrowserName}{urlPart} on {Time(chamber.CreatedAtUtc)}";
        var ended = chamber.BurnedAtUtc is { } end ? $" It ended on {Time(end)}." : string.Empty;
        return chamber.OpenedBy switch
        {
            null => $"{started}.{ended}",
            [] => $"{started}. Nobody opened it.{ended}",
            var openings when hideStaff => $"{started}. Opened on {string.Join(" and on ", openings.Select(o => Time(o.AtUtc)))}.{ended}",
            var openings => $"{started}. Opened by {string.Join(" and by ", openings.Select(o => $"{o.Person} on {Time(o.AtUtc)}"))}.{ended}"
        };
    }

    private static void WriteEvidence(StringBuilder page, InvestigationCase c)
    {
        if (c.PhishingInspections.Count > 0)
        {
            Heading(page, "Links that were opened");
            WriteTable(page, ["Address", "Led to", "Verdict", "What was found"], c.PhishingInspections.Select(i => (IReadOnlyList<string?>)
            [
                CaseExplainer.Defang(i.OriginalUrl), i.FinalUrl is null || i.FinalUrl == i.OriginalUrl ? null : CaseExplainer.Defang(i.FinalUrl),
                !string.IsNullOrWhiteSpace(i.BlockedReason) ? "Not opened"
                    : i.Verdict is ThreatVerdict.Suspicious or ThreatVerdict.Malicious ? i.Verdict.ToString()
                    : PhishingInspector.IsPersonalActionSkipped(i) ? "Not opened"
                    : i.HttpStatusCode == 0 ? "No answer"
                    : i.Verdict.ToString(), string.Join("\n", i.Findings)
            ]).ToList(), "links");
        }

        if (c.ArtifactAnalyses.Count > 0)
        {
            Heading(page, "Files");
            WriteTable(page, ["Name", "Type and size", "Verdict", "SHA-256"], c.ArtifactAnalyses.Select(a => (IReadOnlyList<string?>)
            [
                a.ContainedIn is null ? a.FileName : $"{a.FileName} (in {a.ContainedIn})", $"{a.DetectedFileType}, {a.SizeBytes.ToString("N0", CultureInfo.InvariantCulture)} bytes", a.Verdict.ToString(), a.Sha256
            ]).ToList(), "files");
        }

        if (c.AttackTechniques.Count > 0)
        {
            Heading(page, "MITRE ATT&CK techniques");
            WriteTable(page, ["Technique", "Seen in"], c.AttackTechniques.Select(t => (IReadOnlyList<string?>)[$"{t.Id} {t.Name}", string.Join("; ", t.Evidence)]).ToList(), "techniques");
        }

        if (c.ExtractedIocs.Count > 0)
        {
            Heading(page, "Indicators");
            Paragraph(page, "Extracted indicators, including those considered harmless.");
            WriteTable(page, ["Type", "Value"], c.ExtractedIocs.Select(i => (IReadOnlyList<string?>)[CaseExplainer.TypeName(i.Type), CaseExplainer.Defang(i.Value)]).ToList(), "indicators");
        }
    }

    private static void WriteTimeline(StringBuilder page, InvestigationCase c)
    {
        Heading(page, "History");
        WriteTable(page, ["Time", "Who", "What"],
        [
            [Time(c.CreatedAtUtc), c.CreatedBy, "Created the case"],
            .. (c.Activity ?? []).Select(a => (IReadOnlyList<string?>)[Time(a.AtUtc), a.Actor, a.Comment is null ? InWords(a.Summary) : $"{InWords(a.Summary)}\n{a.Comment}"])
        ], "entries");
    }

    private static string InWords(string summary) => summary switch
    {
        "Finished automated triage: Unknown, risk 0/100" => "Finished automated triage: Unknown, risk unavailable",
        "Closed as TruePositive" => "Closed as true positive",
        "Closed as BenignPositive" => "Closed as benign positive",
        "Closed as FalsePositive" => "Closed as false positive",
        "Closed as Undetermined" => "Closed as undetermined",
        _ => summary
    };

    private static void WriteLedger(StringBuilder page, CaseReportOrigin origin)
    {
        const int shownHash = 16;
        if (origin.LedgerWithheld)
        {
            Paragraph(page, "Ledger entries excluded. The exporter did not have audit read permission.");
            return;
        }

        var entries = origin.Ledger;
        if (entries.Count == 0)
        {
            return;
        }

        Heading(page, "Entries in the audit ledger");
        Paragraph(page, "Case reads are excluded. Search the audit ledger for the case ID to review access.");
        var matching = origin.LedgerTotal ?? entries.Count;
        var printed = Math.Min(MaxRows, entries.Count);
        Paragraph(page, $"{matching} matching entries. Selected the latest {entries.Count}. Showing the first {printed} of those, oldest first.");
        if (matching > printed)
        {
            Paragraph(page, $"{matching - printed} omitted. In Audit ledger, search for the case ID and export CSV in shorter date ranges until all entries are covered.");
        }

        Paragraph(page, "Each entry of the ledger has the hash of the one before it, so that a later change to one of them can be found. The entries say who did what and when, and not whether the rest of the case is right.");
        WriteTable(page, ["Number", "Time", "Who", "What", "Hash (beginning)"], entries.Take(printed).Select(e => (IReadOnlyList<string?>)
        [
            e.SequenceId.ToString(CultureInfo.InvariantCulture), Time(e.TimestampUtc), e.Actor,
            $"{e.Action}{(e.Outcome == "Success" ? string.Empty : $" ({e.Outcome})")}{(DescribeChange(e) is { Length: > 0 } change ? $"\n{change}" : string.Empty)}",
            e.EntryHash[..Math.Min(e.EntryHash.Length, shownHash)]
        ]).ToList(), "ledger");
    }

    /// <summary>The most important details of an entry as the ledger has them. What somebody has written is in the history.</summary>
    private static string DescribeChange(AuditEntry entry)
    {
        if (entry.Action != "case.update")
        {
            return string.Empty;
        }

        using var details = JsonDocument.Parse(entry.DetailsJson);
        return string.Join(", ", new[] { "status", "classification", "assignedTo", "severity" }
            .Select(name => (Name: name, Value: details.RootElement.TryGetProperty(name, out var value) ? value.GetString() : null))
            .Where(d => d.Value is not null).Select(d => $"{d.Name}: {(d.Value!.Length > 0 ? d.Value : "none")}"));
    }

    private static void WriteOrigin(StringBuilder page, InvestigationCase c, CaseReportOrigin origin, bool withNotes)
    {
        Heading(page, "About this report");
        var contact = !withNotes && !string.IsNullOrWhiteSpace(origin.ExternalContact)
            ? origin.ExternalContact.Trim()
            : origin.ExportedBy;
        if (!withNotes)
        {
            Paragraph(page, $"The history of the case and the notes of the analysts are left out. The exporter chose to exclude history, including ledger entries. Any earlier decisions before reopening and raw hidden HTML text from emails are also left out. To request a report with history, contact {contact} or the security team and cite case {c.CaseId} and audit ledger entry {origin.Entry.SequenceId.ToString(CultureInfo.InvariantCulture)}.");
        }

        Paragraph(page, "All times are in UTC. Addresses are written so that nobody opens them by accident: “hxxp” stands for “http”, “mailto[:]” for “mailto:”, and “[.]” for a dot.");
        WriteFacts(page,
        [
            ("Exported", $"{Time(origin.Entry.TimestampUtc)}, {contact}"),
            ("Entry in the audit ledger", $"{origin.Entry.SequenceId.ToString(CultureInfo.InvariantCulture)}, {origin.Entry.EntryHash}"),
            ("The case in NineLives", $"{origin.PortalUrl.TrimEnd('/')}/cases/{c.CaseId}"),
            ("NineLives", origin.Version)
        ], isPlain: true);
    }

    private static void Heading(StringBuilder page, string text) => page.Append("<h2>").Append(Text(text)).Append("</h2>\n");

    private static void Paragraph(StringBuilder page, string text) => page.Append("<p>").Append(Text(text)).Append("</p>\n");

    private static void WriteFacts(StringBuilder page, IReadOnlyList<(string Name, string? Value)> facts, bool isPlain = false)
    {
        page.Append("<dl>\n");
        foreach (var (name, value) in facts.Where(f => !string.IsNullOrWhiteSpace(f.Value)))
        {
            page.Append("<dt>").Append(Text(name)).Append("</dt><dd>").Append(isPlain ? Encoder.Encode(value!) : Text(value)).Append("</dd>\n");
        }

        page.Append("</dl>\n");
    }

    private static void WriteList(StringBuilder page, IReadOnlyList<string> items, string otherwise)
    {
        if (items.Count == 0)
        {
            Paragraph(page, otherwise);
            return;
        }

        page.Append("<ul>\n");
        foreach (var item in items.Take(MaxRows))
        {
            page.Append("<li>").Append(Text(item)).Append("</li>\n");
        }

        page.Append("</ul>\n");
        WriteRest(page, items.Count, "points");
    }

    private static void WriteTable(StringBuilder page, IReadOnlyList<string> headings, IReadOnlyList<IReadOnlyList<string?>> rows, string what)
    {
        // A column that no row uses only takes the space of the others
        var used = Enumerable.Range(0, headings.Count).Where(i => rows.Any(r => !string.IsNullOrWhiteSpace(r[i]))).ToList();
        page.Append("<table class=\"").Append(what).Append("\">\n<thead><tr>");
        foreach (var i in used)
        {
            page.Append("<th scope=\"col\" class=\"c").Append(i.ToString(CultureInfo.InvariantCulture)).Append("\">").Append(Text(headings[i])).Append("</th>");
        }

        page.Append("</tr></thead>\n<tbody>\n");
        foreach (var row in rows.Take(MaxRows))
        {
            page.Append("<tr>");
            foreach (var i in used)
            {
                page.Append("<td>").Append(Text(row[i])).Append("</td>");
            }

            page.Append("</tr>\n");
        }

        page.Append("</tbody>\n</table>\n");
        WriteRest(page, rows.Count, what);
    }

    private static void WriteRest(StringBuilder page, int count, string what, int shown = MaxRows)
    {
        if (count > shown)
        {
            Paragraph(page, $"{(count - shown).ToString("N0", CultureInfo.InvariantCulture)} more {what} are in the case.");
        }
    }

    /// <summary>Whoever has sent the evidence has written most of the text, so nothing in it may work or mislead.</summary>
    private static string Text(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        var text = CaseExplainer.WithoutInvisible(value.Trim());
        return Encoder.Encode(CaseExplainer.DefangText(text.Length <= MaxText ? text : $"{text[..MaxText]}…")).Replace("&#xA;", "\n", StringComparison.Ordinal);
    }

    private static string Time(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

    private const string Style = """

        :root { color-scheme: light; }
        * { box-sizing: border-box; }
        body { margin: 0; background: #fff; color: #1a1d21; font: 10.5pt/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
        main { max-width: 190mm; margin: 0 auto; padding: 14mm 10mm 20mm; }
        h1 { margin: 0 0 2mm; font-size: 19pt; line-height: 1.25; overflow-wrap: anywhere; }
        h2 { margin: 9mm 0 2mm; padding-bottom: 1mm; border-bottom: 0.3mm solid #c9ced6; font-size: 12.5pt; break-after: avoid; }
        p { margin: 0 0 2mm; }
        .kind { color: #59616b; }
        .outcome { margin: 4mm 0; padding: 3mm 4mm; border-left: 1.2mm solid #1a1d21; background: #f2f4f7; font-size: 12pt; font-weight: 600; }
        .label { color: #59616b; }
        .text { white-space: pre-wrap; overflow-wrap: anywhere; }
        .quoted { padding: 3mm 4mm; border: 0.3mm solid #c9ced6; break-inside: avoid; }
        dl { display: grid; grid-template-columns: 42mm 1fr; gap: 1mm 4mm; margin: 0 0 3mm; }
        dt { color: #59616b; }
        dd { margin: 0; overflow-wrap: anywhere; }
        ul { margin: 0 0 2mm; padding-left: 5mm; }
        li { overflow-wrap: anywhere; }
        table { width: 100%; margin: 0 0 3mm; border-collapse: collapse; font-size: 9.5pt; }
        th { text-align: left; font-weight: 600; color: #59616b; }
        th, td { padding: 1.2mm 3mm 1.2mm 0; border-bottom: 0.2mm solid #dfe3e8; vertical-align: top; overflow-wrap: anywhere; white-space: pre-line; }
        .reasons .c0, .indicators .c0 { width: 24mm; }
        .reasons .c2 { width: 62mm; }
        .links .c0, .links .c1 { width: 48mm; }
        .links .c2, .files .c2 { width: 25mm; }
        .files .c1 { width: 38mm; }
        .files .c3 { width: 48mm; }
        .techniques .c0 { width: 62mm; }
        .sightings .c4, .entries .c0 { width: 32mm; }
        .entries .c1 { width: 45mm; }
        .ledger .c0 { width: 16mm; }
        .ledger .c1 { width: 32mm; }
        .ledger .c4 { width: 33mm; }
        table { table-layout: fixed; }
        thead { display: table-header-group; }
        tr { break-inside: avoid; }
        @page { size: A4; margin: 16mm 14mm; }
        @media print { main { max-width: none; padding: 0; } }
        @media (max-width: 600px) { dl { grid-template-columns: 1fr; gap: 0; } dd { margin-bottom: 2mm; } }

        """;
}
