namespace NineLives.Orchestrator;

/// <summary>
/// Serialises work per key, such as status changes to one chamber or deliveries of one Sentinel incident, so
/// concurrent requests cannot act on the same stale read. Other keys never wait: a chamber that starts slowly must
/// not hold up the quarantine of another one.
/// </summary>
internal sealed class KeyedLocks
{
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);

    public async Task<Releaser> AcquireAsync(string key, CancellationToken ct)
    {
        Entry? entry;
        lock (_entries)
        {
            if (!_entries.TryGetValue(key, out entry))
            {
                _entries[key] = entry = new Entry();
            }

            entry.Users++;
        }

        try
        {
            await entry.Turn.WaitAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            Leave(key, entry);
            throw;
        }

        return new Releaser(this, key, entry);
    }

    private void Leave(string key, Entry entry)
    {
        lock (_entries)
        {
            if (--entry.Users == 0)
            {
                _entries.Remove(key);
            }
        }
    }

    internal sealed class Entry
    {
        // Nobody asks for its wait handle, so there is nothing to dispose
        public SemaphoreSlim Turn { get; } = new(1, 1);

        public int Users { get; set; }
    }

    internal readonly struct Releaser(KeyedLocks locks, string key, Entry entry) : IDisposable
    {
        public void Dispose()
        {
            entry.Turn.Release();
            locks.Leave(key, entry);
        }
    }
}
