namespace NineLives.Orchestrator;

/// <summary>
/// Serialises status changes per chamber so concurrent requests cannot overwrite each other, for example a
/// quarantine that read "Running" saving over a burn that has just completed. Striped to stay bounded in memory
/// while keeping an emergency quarantine from waiting on an unrelated, slow burn.
/// </summary>
internal sealed class ChamberTransitionLocks : IDisposable
{
    private readonly SemaphoreSlim[] _stripes = Enumerable.Range(0, 64).Select(_ => new SemaphoreSlim(1, 1)).ToArray();

    public async Task<Releaser> AcquireAsync(string chamberId, CancellationToken ct)
    {
        var stripe = _stripes[(uint)StringComparer.Ordinal.GetHashCode(chamberId) % (uint)_stripes.Length];
        await stripe.WaitAsync(ct).ConfigureAwait(false);
        return new Releaser(stripe);
    }

    public void Dispose()
    {
        foreach (var stripe in _stripes)
        {
            stripe.Dispose();
        }
    }

    internal readonly struct Releaser(SemaphoreSlim stripe) : IDisposable
    {
        public void Dispose() => stripe.Release();
    }
}
