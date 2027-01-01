using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using NineLives.Core.Configuration;
using NineLives.Core.Models;
using NineLives.Orchestrator.Serialization;

namespace NineLives.Orchestrator.Persistence;

public sealed partial class SqliteAuditAndCaseStore
{
    private readonly NineLivesSecurityOptions _security;
    private readonly TimeProvider _clock;
    private readonly ConcurrentDictionary<string, SignedInSession> _sessions = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _activityLock = new(1, 1);

    // Existing session JSON lacks both activity fields. Enabling an idle limit starts from sign-in,
    // never from service restart. Keep any earlier deadline so a settings change cannot revive a session.
    private async Task LoadSessionPolicyAsync(SqliteConnection connection, CancellationToken ct)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT upgraded FROM session_defaults WHERE id=1";
        _security.ApplySessionDefaults(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is 1L);
        cmd.CommandText = "SELECT session_json FROM sessions WHERE expires_at_unix > $now";
        cmd.Parameters.AddWithValue("$now", _clock.GetUtcNow().ToUnixTimeSeconds());
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var session = JsonSerializer.Deserialize(reader.GetString(0), OrchestratorJsonContext.Default.SignedInSession);
            if (session is not null) _sessions[session.SessionId] = session;
        }
    }

    private SignedInSession WithActivity(SignedInSession session, DateTimeOffset now) => session with
    {
        LastActivityUtc = now,
        IdleUntilUtc = _security.SessionIdleMinutes > 0 ? now.AddMinutes(_security.SessionIdleMinutes) : null
    };

    private DateTimeOffset EndsAt(SignedInSession session)
    {
        var limit = session.SignedInAtUtc + _security.SessionLifetime(session.Roles);
        if (session.ExpiresAtUtc < limit) limit = session.ExpiresAtUtc;
        if (session.IdleUntilUtc is { } prior && prior < limit) limit = prior;
        if (_security.SessionIdleMinutes > 0)
        {
            var idle = (session.LastActivityUtc ?? session.SignedInAtUtc).AddMinutes(_security.SessionIdleMinutes);
            if (idle < limit) limit = idle;
        }
        return limit;
    }

    private bool IsActive(SignedInSession session, DateTimeOffset now) =>
        !IsSessionRevoked(session.SessionId) && EndsAt(session) > now &&
        (!_security.IsEmergencyAccount(session.Person) || _security.EmergencyAccessEnabled) &&
        !(GetSessionsEndedBefore(session.Person) is { } ended && session.SignedInAtUtc <= ended);

    public DateTimeOffset Deadline(AuthenticatedPrincipal principal) =>
        _sessions.TryGetValue(principal.SessionId, out var session) && IsActive(session, _clock.GetUtcNow())
            ? EndsAt(session) : DateTimeOffset.MinValue;

    public async Task<bool> RecordActivityAsync(AuthenticatedPrincipal principal, CancellationToken ct)
    {
        await _activityLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var now = _clock.GetUtcNow();
            if (!_sessions.TryGetValue(principal.SessionId, out var session) || !IsActive(session, now)) return false;
            if (_security.SessionIdleMinutes > 0 && now > (session.LastActivityUtc ?? session.SignedInAtUtc))
            {
                await SaveSessionAsync(WithActivity(session, now), ct, refresh: true).ConfigureAwait(false);
            }
            return true;
        }
        finally
        {
            _activityLock.Release();
        }
    }

    private async Task SaveSessionAsync(SignedInSession session, CancellationToken ct, bool refresh = false)
    {
        await using var connection = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            INSERT INTO sessions (session_id, session_json, expires_at_unix) VALUES ($session_id, $session_json, $expires_at_unix)
            ON CONFLICT(session_id) DO UPDATE SET session_json = excluded.session_json, expires_at_unix = excluded.expires_at_unix;
            """;
        var now = _clock.GetUtcNow();
        if (!refresh)
        {
            cmd.CommandText += " DELETE FROM sessions WHERE expires_at_unix <= $now_unix;";
            cmd.Parameters.AddWithValue("$now_unix", now.ToUnixTimeSeconds());
            foreach (var (id, old) in _sessions)
            {
                if (old.ExpiresAtUtc <= now) _sessions.TryRemove(id, out _);
            }
        }
        cmd.Parameters.AddWithValue("$session_id", session.SessionId);
        cmd.Parameters.AddWithValue("$session_json", JsonSerializer.Serialize(session, OrchestratorJsonContext.Default.SignedInSession));
        cmd.Parameters.AddWithValue("$expires_at_unix", session.ExpiresAtUtc.ToUnixTimeSeconds() + 1);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        _sessions[session.SessionId] = session;
    }
}
