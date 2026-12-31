using System.Collections.Frozen;
using NineLives.Core.Models;

namespace NineLives.Core.Services;

/// <summary>
/// A link as a browser sends it, scrubbed of fragments, embedded credentials, and sensitive personal-token query
/// parameters so STIX exports, Sentinel threat intelligence, Defender blocks, firewall block lists, and audit logs
/// never leak single-use approval, password-reset, RSVP, or unsubscribe tokens to third parties.
/// </summary>
public static class SentLink
{
    private static readonly FrozenSet<string> SensitiveQueryParameters = FrozenSet.ToFrozenSet(
    [
        "token", "access_token", "access-token", "id_token", "id-token", "refresh_token", "refresh-token",
        "auth", "auth_token", "auth-token", "session", "session_token", "session-token", "session_id", "session-id", "sid",
        "sig", "signature", "hmac", "secret", "key", "api_key", "api-key", "apikey", "code", "otp", "nonce",
        "password", "passwd", "pwd", "jwt", "ticket", "state", "reset", "confirm", "magic",
        "magic_token", "magic-token", "reset_token", "reset-token", "verify_token", "verify-token",
        "verification_token", "verification-token", "confirmation_token", "confirmation-token",
        "unsubscribe_token", "unsubscribe-token", "approval_token", "approval-token",
        "x-amz-signature", "x-amz-security-token"
    ], StringComparer.OrdinalIgnoreCase);

    public static string Of(string link)
    {
        ArgumentNullException.ThrowIfNull(link);
        var scheme = link.IndexOf("://", StringComparison.Ordinal);
        if (scheme <= 0)
        {
            return link;
        }

        var start = scheme + 3;
        link = link.IndexOf('#') is >= 0 and var fragment ? link[..fragment] : link;
        if (link.Length <= start)
        {
            return link;
        }

        var end = link.AsSpan(start).IndexOfAny('/', '?', '\\') is >= 0 and var length ? start + length : link.Length;
        var user = link.AsSpan(start, end - start).LastIndexOf('@');
        if (user >= 0)
        {
            link = string.Concat(link.AsSpan(0, start), link.AsSpan(start + user + 1));
        }

        return StripSensitiveQueryParameters(link);
    }

    /// <summary>The indicators as other systems can find them. Two links to the same page are one of them.</summary>
    public static IReadOnlyList<ExtractedIoc> AsSent(IEnumerable<ExtractedIoc> indicators) =>
        [.. indicators.Select(ioc => ioc.Type == IocType.Url && Of(ioc.Value) is var sent && sent != ioc.Value ? ioc with { Value = sent, DefangedValue = CaseExplainer.Defang(sent) } : ioc)
            .DistinctBy(ioc => (ioc.Type, ioc.Value))];

    private static string StripSensitiveQueryParameters(string link)
    {
        var queryStart = link.IndexOf('?');
        if (queryStart < 0 || queryStart == link.Length - 1)
        {
            return link;
        }

        var query = link[(queryStart + 1)..];
        var parts = query.Split(['&', ';']);
        List<string>? kept = null;
        for (var i = 0; i < parts.Length; i++)
        {
            var part = parts[i];
            if (part.Length == 0)
            {
                if (kept is not null)
                {
                    continue;
                }

                continue;
            }

            var eq = part.IndexOf('=');
            var rawName = eq >= 0 ? part[..eq] : part;
            string name;
            try
            {
                name = Uri.UnescapeDataString(rawName).Trim().TrimStart('?');
            }
            catch (UriFormatException)
            {
                name = rawName.Trim().TrimStart('?');
            }

            if (SensitiveQueryParameters.Contains(name))
            {
                if (kept is null)
                {
                    kept = new List<string>(parts.Length - 1);
                    for (var j = 0; j < i; j++)
                    {
                        if (parts[j].Length > 0)
                        {
                            kept.Add(parts[j]);
                        }
                    }
                }
            }
            else
            {
                kept?.Add(part);
            }
        }

        if (kept is null)
        {
            return link;
        }

        return kept.Count == 0
            ? link[..queryStart]
            : $"{link[..queryStart]}?{string.Join('&', kept)}";
    }
}
