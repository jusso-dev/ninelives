using System.Text;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;

namespace NineLives.Orchestrator.Defender;

/// <summary>
/// Builds the advanced hunting query that finds the emails of a case in the mailboxes of the organisation. Like in
/// <see cref="DefenderHuntingQuery"/>, what an attacker has written is only ever placed inside <c>dynamic([...])</c>.
/// </summary>
internal static class EmailCopiesQuery
{
    public const int MaxRows = 500;
    private const int MaxTermsPerKind = 100;
    private const string IntraOrganisation = "Intra-org";

    /// <summary>Where Defender says an email is when no mailbox of the organisation has it.</summary>
    private static readonly string[] OutsideOfMailboxes = ["quarantine", "failed", "dropped", "on-premises", "external"];

    /// <summary>
    /// The suspicious emails of the case. What a colleague has written around one to report it is not among them, because it
    /// would lead to the report in the mailbox of the security team.
    /// </summary>
    public static (IReadOnlyList<EmailSummary> Emails, IReadOnlyList<DefenderSkippedIndicator> Skipped) Choose(InvestigationCase investigationCase, IIndicatorPolicy indicatorPolicy)
    {
        var emails = new List<EmailSummary>();
        var skipped = new List<DefenderSkippedIndicator>();
        foreach (var artifact in investigationCase.ArtifactAnalyses)
        {
            if (artifact.Email is not { } email)
            {
                continue;
            }

            var isAroundAnother = investigationCase.ArtifactAnalyses.Any(a => a.Email is not null && a.ContainedIn == artifact.FileName);
            if (email.IsReport is true || (isAroundAnother && (email.IsFromColleague is true || IsOurs(email.SenderAddress, indicatorPolicy))))
            {
                continue;
            }

            if (email.Forwarded is { } original)
            {
                skipped.Add(new(email.Subject, original.Sender is null || original.Subject.Length == 0
                    ? "a forward in which the address of the original sender is missing"
                    : "a forward, so only the sender and the subject of the original were searched for"));
            }
            else if (email.MessageId is null)
            {
                skipped.Add(new(email.Subject, "an email without a message ID, so only its sender and subject were searched for"));
            }

            emails.Add(email);
        }

        return (emails, skipped);
    }

    /// <summary>Returns null when the case has nothing that could find an email.</summary>
    public static string? Build(InvestigationCase investigationCase, IReadOnlyList<EmailSummary> emails, IIndicatorPolicy indicatorPolicy)
    {
        var messageIds = emails.Where(e => e.Forwarded is null).Select(e => e.MessageId).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxTermsPerKind).ToList();
        var origins = emails.Select(e => e.Forwarded is { } original ? (Sender: original.Sender, original.Subject, IsColleague: false) : (Sender: e.SenderAddress, e.Subject, IsColleague: e.IsFromColleague is true))

            // Whoever forges an address of the organisation picks a subject that many real emails have
            .Where(o => o.Sender is { Length: > 0 } && !string.IsNullOrWhiteSpace(o.Subject) && (o.IsColleague || !IsOurs(o.Sender, indicatorPolicy)))
            .Take(MaxTermsPerKind).ToList();
        var bad = DefenderHuntingQuery.BadValues(investigationCase);
        var files = investigationCase.ArtifactAnalyses.Where(a => a.Email is null && a.Sha256.Length > 0 && bad.Contains(a.Sha256)).Select(a => a.Sha256).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxTermsPerKind).ToList();
        var webTerms = DefenderHuntingQuery.WebTerms([.. investigationCase.ExtractedIocs.Where(ioc => DefenderHuntingQuery.IsAmong(ioc, bad))], indicatorPolicy);

        var legs = new List<string>();
        if (messageIds.Count > 0)
        {
            legs.Add($"(EmailEvents\n| where InternetMessageId in~ (messageIds)\n| project NetworkMessageId, Match = \"{EmailMatch.Message}\")");
        }

        if (origins.Count > 0)
        {
            legs.Add($"(EmailEvents\n| where SenderFromAddress in~ (senders) and strcat(SenderFromAddress, \" \", Subject) in~ (origins)\n| project NetworkMessageId, Match = \"{EmailMatch.Sender}\")");
        }

        if (files.Count > 0)
        {
            legs.Add($"(EmailAttachmentInfo\n| where SHA256 in~ (sha256s)\n| project NetworkMessageId, Match = \"{EmailMatch.Attachment}\")");
        }

        if (webTerms.Count > 0)
        {
            legs.Add($"(EmailUrlInfo\n| where Url has_any (webTerms)\n| project NetworkMessageId, Match = \"{EmailMatch.Link}\")");
        }

        return legs.Count == 0 ? null : new StringBuilder()
            .Append("let messageIds = ").Append(DefenderHuntingQuery.DynamicLiteral(messageIds)).Append(";\n")
            .Append("let senders = ").Append(DefenderHuntingQuery.DynamicLiteral([.. origins.Select(o => o.Sender!)])).Append(";\n")
            .Append("let origins = ").Append(DefenderHuntingQuery.DynamicLiteral([.. origins.Select(o => $"{o.Sender} {o.Subject}")])).Append(";\n")
            .Append("let sha256s = ").Append(DefenderHuntingQuery.DynamicLiteral(files)).Append(";\n")
            .Append("let webTerms = ").Append(DefenderHuntingQuery.DynamicLiteral(webTerms)).Append(";\n")
            .Append("union isfuzzy=true\n")
            .AppendJoin(",\n", legs)
            .Append(
                $"""

                | summarize Matches = strcat_array(make_set(Match), " ") by NetworkMessageId
                | join kind=inner (EmailEvents | where EmailDirection != "Outbound") on NetworkMessageId
                | summarize arg_max(Timestamp, Matches, InternetMessageId, SenderFromAddress, Subject, EmailDirection, DeliveryLocation, LatestDeliveryLocation) by NetworkMessageId, RecipientEmailAddress
                | extend Location = iff(isempty(LatestDeliveryLocation), DeliveryLocation, LatestDeliveryLocation),
                    Rank = case(Matches has_any ("{EmailMatch.Message}", "{EmailMatch.Attachment}"), 0, Matches has "{EmailMatch.Link}", 1, 2)
                | sort by Rank asc, Timestamp desc
                | take {MaxRows + 1}
                | project NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject, Timestamp, Location, Matches, InternetMessageId, EmailDirection
                """)
            .ToString();
    }

    /// <summary>
    /// Whether this can only be an email of the case. The message ID alone is no proof: its sender chooses it, and can choose
    /// the one of a harmless email that they want to see removed.
    /// </summary>
    public static bool IsCertain(IReadOnlyList<EmailSummary> emails, IReadOnlyList<string> matchedBy, string? messageId, string sender, string subject, string? direction) =>
        matchedBy.Contains(EmailMatch.Attachment) || (matchedBy.Contains(EmailMatch.Message) && emails.Any(e =>
            e.Forwarded is null && string.Equals(e.MessageId, messageId, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(e.SenderAddress, sender, StringComparison.OrdinalIgnoreCase) &&

            IsSameSubject(e.Subject.Trim(), subject.Trim()) &&
            (e.IsFromColleague is true || !string.Equals(direction, IntraOrganisation, StringComparison.OrdinalIgnoreCase))));

    /// <summary>A gateway can write "[EXTERNAL]" in front of it.</summary>
    private static bool IsSameSubject(string one, string other) => one.Length == 0 || other.Length == 0
        ? one.Length == other.Length
        : one.EndsWith(other, StringComparison.OrdinalIgnoreCase) || other.EndsWith(one, StringComparison.OrdinalIgnoreCase);

    public static bool IsInMailbox(string? location) => !OutsideOfMailboxes.Any(l => location?.Contains(l, StringComparison.OrdinalIgnoreCase) is true);

    private static bool IsOurs(string? address, IIndicatorPolicy indicatorPolicy) => address is not null && indicatorPolicy.IsProtectedHost(address[(address.LastIndexOf('@') + 1)..]);
}
