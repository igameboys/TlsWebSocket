namespace TlsWebSocket.Net;

/// <summary>
/// 一个只读流：先吐出握手时多读到的字节（prefix），读完后继续从底层流读。
/// 用来处理「服务器在握手响应后立刻粘连了第一帧」的情况。
/// .NET Framework 没有基于 Memory 的 Stream.ReadAsync 重载，这里统一用 byte[] 版本。
/// </summary>
internal sealed class PrefixStream : Stream
{
    private readonly byte[] _prefix;
    private int _offset;
    private readonly Stream _inner;

    public PrefixStream(byte[] prefix, Stream inner)
    {
        _prefix = prefix;
        _inner = inner;
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (_offset < _prefix.Length)
        {
            int n = Math.Min(count, _prefix.Length - _offset);
            Buffer.BlockCopy(_prefix, _offset, buffer, offset, n);
            _offset += n;
            return n;
        }
        return _inner.Read(buffer, offset, count);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
    {
        if (_offset < _prefix.Length)
        {
            int n = Math.Min(count, _prefix.Length - _offset);
            Buffer.BlockCopy(_prefix, _offset, buffer, offset, n);
            _offset += n;
            return Task.FromResult(n);
        }
        return _inner.ReadAsync(buffer, offset, count, ct);
    }

    /// <summary>prefix 是否已全部消费。为 true 时调用方应直接读底层流，避免每帧多一层转发。</summary>
    internal bool Exhausted => _offset >= _prefix.Length;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
