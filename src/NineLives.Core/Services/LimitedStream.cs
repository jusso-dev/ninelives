namespace NineLives.Core.Services;

/// <summary>Ends early at a limit, because a small archive can expand to gigabytes, and says whether it did.</summary>
internal sealed class LimitedStream(Stream inner, long limit) : Stream
{
    public long Count { get; private set; }

    public bool IsCutOff { get; private set; }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => Count;
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (Count >= limit)
        {
            IsCutOff |= inner.ReadByte() >= 0;
            return 0;
        }

        var read = inner.Read(buffer, offset, (int)Math.Min(count, limit - Count));
        Count += read;
        return read;
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
