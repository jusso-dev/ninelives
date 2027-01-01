using System.Text;
using System.Text.RegularExpressions;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Services;

namespace NineLives.Orchestrator.Defender;

/// <summary>
/// Builds the advanced hunting query that finds the emails of a case in the mailboxes of the organisation. Like in
/// <see cref="DefenderHuntingQuery"/>, what an attacker has written is only ever placed inside <c>dynamic([...])</c>.
/// </summary>
internal static partial class EmailCopiesQuery
{
    public const int MaxRows = 500;
    private const string IntraOrganisation = "Intra-org";

    /// <summary>Where Defender says an email is when no mailbox of the organisation has it.</summary>
    private static readonly string[] OutsideOfMailboxes = ["quarantine", "failed", "dropped", "on-premises", "external"];

    /// <param name="Email">One of the suspicious emails of the case.</param>
    /// <param name="CanBeCertain">
    /// False for an email that somebody outside has attached to another one, and for the one around it: a harmless email of a
    /// partner can be in there, and nothing says which of the two is meant.
    /// </param>
    public sealed record Target(EmailSummary Email, bool CanBeCertain);

    /// <summary>
    /// What a colleague has written around an email to report it is left out, because it would lead to the report in the mailbox
    /// of the security team. Only what the receiving server has confirmed counts as a colleague. Everybody can write the address.
    /// </summary>
    public static (IReadOnlyList<Target> Targets, IReadOnlyList<DefenderSkippedIndicator> Skipped) Choose(InvestigationCase investigationCase)
    {
        var artifacts = investigationCase.ArtifactAnalyses;
        var targets = new List<Target>();
        var skipped = new List<DefenderSkippedIndicator>();
        foreach (var artifact in artifacts)
        {
            if (artifact.Email is not { } email)
            {
                continue;
            }

            var isAroundAnother = artifacts.Any(a => a.Email is not null && a.ContainedIn == artifact.FileName);
            var isFromColleague = email.IsFromColleague is true;
            if (isAroundAnother && isFromColleague)
            {
                continue;
            }

            var isAttachedByStranger = artifact.ContainedIn is { } parent && artifacts.Any(a => a.FileName == parent && a.Email is { IsFromColleague: not true });
            if (email.Forwarded is { } original && isFromColleague)
            {
                skipped.Add(new(email.Subject, original.Sender is null || original.Subject.Length == 0
                    ? "a forward in which the address of the original sender is missing"
                    : "a forward, so only the sender and the subject of the original were searched for"));
            }
            else if (email.MessageId is null)
            {
                skipped.Add(new(email.Subject, "an email without a message ID, so only its sender and subject were searched for"));
            }

            targets.Add(new Target(email, !isAroundAnother && !isAttachedByStranger));
        }

        return (targets, skipped);
    }

    /// <summary>Returns null when the case has nothing that could find an email.</summary>
    public static string? Build(InvestigationCase investigationCase, IReadOnlyList<Target> targets, IIndicatorPolicy indicatorPolicy, out int termsOmitted)
    {
        var omitted = 0;
        List<T> Limit<T>(IEnumerable<T> terms)
        {
            var all = terms.ToList();
            omitted += Math.Max(0, all.Count - DefenderHuntingQuery.MaxTermsPerKind);
            return [.. all.Take(DefenderHuntingQuery.MaxTermsPerKind)];
        }

        // A colleague who sends an email on has a message ID of their own
        var suspects = targets.Select(t => t.Email).Where(e => e is not { Forwarded: not null, IsFromColleague: true }).ToList();
        var messageIds = Limit(suspects.Select(e => e.MessageId).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase));
        var origins = Limit(suspects.Select(e => (Sender: e.SenderAddress, e.Subject, IsColleague: e.IsFromColleague is true))
            .Concat(targets.Select(t => t.Email.Forwarded).OfType<ForwardedEmail>().Select(f => (f.Sender, f.Subject, IsColleague: false)))

            // Whoever forges an address of the organisation picks a subject that many real emails have
            .Where(o => o.Sender is { Length: > 0 } && !string.IsNullOrWhiteSpace(o.Subject) && (o.IsColleague || !IsOurs(o.Sender, indicatorPolicy)))
            .Distinct());
        var bad = DefenderHuntingQuery.BadValues(investigationCase);
        var allMalicious = Hashes(investigationCase, file => IsMalicious(investigationCase, file));
        var maliciousFiles = Limit(allMalicious);
        var suspiciousFiles = Limit(Hashes(investigationCase, file => bad.Contains(file.Sha256) && HasBadContent(investigationCase, file)).Except(allMalicious, StringComparer.OrdinalIgnoreCase));
        var webTerms = Limit(DefenderHuntingQuery.AllWebTerms([.. investigationCase.ExtractedIocs.Where(ioc => DefenderHuntingQuery.IsAmong(ioc, bad))], indicatorPolicy));
        termsOmitted = omitted;

        var legs = new List<string>();
        if (messageIds.Count > 0)
        {
            legs.Add($"(EmailEvents\n| where InternetMessageId in~ (messageIds)\n| project NetworkMessageId, Match = \"{EmailMatch.Message}\")");
        }

        if (origins.Count > 0)
        {
            legs.Add($"(EmailEvents\n| where SenderFromAddress in~ (senders) and strcat(SenderFromAddress, \" \", Subject) in~ (origins)\n| project NetworkMessageId, Match = \"{EmailMatch.Sender}\")");
        }

        if (maliciousFiles.Count + suspiciousFiles.Count > 0)
        {
            legs.Add($"(EmailAttachmentInfo\n| where SHA256 in~ (maliciousFiles) or SHA256 in~ (suspiciousFiles)\n| project NetworkMessageId, Match = iff(SHA256 in~ (maliciousFiles), \"{EmailMatch.Attachment}\", \"{EmailMatch.SuspiciousAttachment}\"))");
        }

        if (webTerms.Count > 0)
        {
            legs.Add($"(EmailUrlInfo\n| where Url has_any (webTerms)\n| project NetworkMessageId, Match = \"{EmailMatch.Link}\")");
        }

        // Those that are already gone must not take the place of others in a list with an end
        var removed = (investigationCase.EmailCopies?.Copies ?? []).Where(c => c.IsRemoved).Select(c => $"{c.NetworkMessageId} {c.Recipient}").Take(MaxRows).ToList();
        return legs.Count == 0 ? null : new StringBuilder()
            .Append("let messageIds = ").Append(DefenderHuntingQuery.DynamicLiteral(messageIds)).Append(";\n")
            .Append("let senders = ").Append(DefenderHuntingQuery.DynamicLiteral([.. origins.Select(o => o.Sender!)])).Append(";\n")
            .Append("let origins = ").Append(DefenderHuntingQuery.DynamicLiteral([.. origins.Select(o => $"{o.Sender} {o.Subject}")])).Append(";\n")
            .Append("let maliciousFiles = ").Append(DefenderHuntingQuery.DynamicLiteral(maliciousFiles)).Append(";\n")
            .Append("let suspiciousFiles = ").Append(DefenderHuntingQuery.DynamicLiteral(suspiciousFiles)).Append(";\n")
            .Append("let webTerms = ").Append(DefenderHuntingQuery.DynamicLiteral(webTerms)).Append(";\n")
            .Append("let removed = ").Append(DefenderHuntingQuery.DynamicLiteral(removed)).Append(";\n")
            .Append("union isfuzzy=true\n")
            .AppendJoin(",\n", legs)
            .Append(
                $"""

                | summarize Matches = strcat_array(make_set(Match), " ") by NetworkMessageId
                | join kind=inner (EmailEvents | where EmailDirection != "Outbound") on NetworkMessageId
                | summarize arg_max(Timestamp, Matches, InternetMessageId, SenderFromAddress, Subject, EmailDirection, AuthenticationDetails, DeliveryLocation, LatestDeliveryLocation) by NetworkMessageId, RecipientEmailAddress
                | extend Location = iff(isempty(LatestDeliveryLocation), DeliveryLocation, LatestDeliveryLocation)
                | extend Rank = case(strcat(NetworkMessageId, " ", RecipientEmailAddress) in~ (removed), 9,
                    set_has_element(split(Matches, " "), "{EmailMatch.Attachment}") or (InternetMessageId in~ (messageIds) and strcat(SenderFromAddress, " ", Subject) in~ (origins)), 0,
                    InternetMessageId in~ (messageIds), 1,
                    strcat(SenderFromAddress, " ", Subject) in~ (origins), 2, 3)
                | sort by Rank asc, Timestamp desc
                | take {MaxRows + 1}
                | project NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject, Timestamp, Location, Matches, InternetMessageId, EmailDirection, AuthenticationDetails
                """)
            .ToString();
    }

    /// <summary>
    /// Whether this can only be an email of the case. The message ID, the sender and the subject are no proof: whoever has
    /// received a harmless email can write all three into a forged one. So the receiving server must also have come to the same
    /// result about the sender of both, and that result must say something.
    /// </summary>
    public static bool IsCertain(IReadOnlyList<Target> targets, IReadOnlyList<string> matchedBy, FoundEmail found)
    {
        var isInternal = string.Equals(found.Direction, IntraOrganisation, StringComparison.OrdinalIgnoreCase);
        return (matchedBy.Contains(EmailMatch.Attachment) && !isInternal) || (matchedBy.Contains(EmailMatch.Message) && targets.Any(t =>
            t.CanBeCertain && string.Equals(t.Email.MessageId, found.MessageId, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(t.Email.SenderAddress, found.Sender, StringComparison.OrdinalIgnoreCase) &&
            IsSameSubject(t.Email.Subject.Trim(), found.Subject.Trim()) &&
            (isInternal ? t.Email.IsFromColleague is true : DmarcOf(t.Email.Authentication) is { } result && result == DmarcOf(found.Authentication))));
    }

    /// <summary>What Defender knows about an email, for comparison with those of the case.</summary>
    public sealed record FoundEmail(string? MessageId, string Sender, string Subject, string? Direction, string? Authentication);

    public static bool IsInMailbox(string? location) => !OutsideOfMailboxes.Any(l => location?.Contains(l, StringComparison.OrdinalIgnoreCase) is true);

    /// <summary>"pass" or "fail". Anything else, such as "none", is the same for a real and a forged sender.</summary>
    private static string? DmarcOf(string? results) =>
        DmarcResult().Match(results ?? string.Empty) is { Success: true } match ? match.Groups["result"].Value.EndsWith("pass", StringComparison.OrdinalIgnoreCase) ? "pass" : "fail" : null;

    /// <summary>A gateway can write "[EXTERNAL]" in front of it.</summary>
    private static bool IsSameSubject(string one, string other) => one.Length == 0 || other.Length == 0
        ? one.Length == other.Length
        : one.EndsWith(other, StringComparison.OrdinalIgnoreCase) || other.EndsWith(one, StringComparison.OrdinalIgnoreCase);

    private static List<string> Hashes(InvestigationCase investigationCase, Func<StaticArtifactAnalysisResult, bool> isWanted) =>
        [.. investigationCase.ArtifactAnalyses.Where(a => a.Email is null && a.Sha256.Length > 0 && isWanted(a)).Select(a => a.Sha256).Distinct(StringComparer.OrdinalIgnoreCase)];

    private static bool IsMalicious(InvestigationCase investigationCase, StaticArtifactAnalysisResult file) =>
        IsKnownBad(investigationCase, file) || (file.Verdict == ThreatVerdict.Malicious && HasBadContent(investigationCase, file));

    /// <summary>The sender picks the name of a file. A harmless picture that is called "invoice.pdf.exe" is in the signature of everybody.</summary>
    private static bool HasBadContent(InvestigationCase investigationCase, StaticArtifactAnalysisResult file) =>
        IsKnownBad(investigationCase, file) || file.Reasons is { Count: > 0 } || file.MatchedRules.Any(r => r.RuleId != StaticArtifactAnalyzer.RuleAboutName);

    private static bool IsKnownBad(InvestigationCase investigationCase, StaticArtifactAnalysisResult file) =>
        (investigationCase.CyberbroReport?.EngineResults ?? []).Any(e => e.Verdict == ThreatVerdict.Malicious && string.Equals(e.Indicator, file.Sha256, StringComparison.OrdinalIgnoreCase));

    private static bool IsOurs(string? address, IIndicatorPolicy indicatorPolicy) => address is not null && indicatorPolicy.IsProtectedHost(address[(address.LastIndexOf('@') + 1)..]);

    /// <summary>"dmarc=pass" in an email, and "DMARC":"pass" in Defender.</summary>
    [GeneratedRegex("""\bdmarc"?\s?[=:]\s?"?(?<result>pass|bestguesspass|fail)\b""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DmarcResult();
}
