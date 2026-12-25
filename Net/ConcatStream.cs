namespace TlsWebSocket.Net;

/// <summary>
/// 只读流：先吐出 <c>first[0..firstLen]</c>，再吐出 <c>second</c> 的全部内容，不复制任何字节。
/// 用于给 DeflateStream 喂 "压缩载荷 + 00 00 FF FF 尾巴"：
/// 旧写法 <c>[.. raw, 0x00, 0x00, 0xFF, 0xFF]</c> 会为每条消息整包复制一次，
/// 这里改成拼接视图，接收热路径上少一次与消息等长的拷贝。
/// 全部数据在内存里，Read 永不阻塞；ReadAsync 直接返回已完成任务。
/// 本类只持有调用方传入的 byte[] 引用，没有 IDisposable 成员，因此无需重写 Dispose。
/// </summary>
internal sealed class ConcatStream : Stream
{
    private readonly byte[] _first;
    private readonly int _firstLen;
    private readonly byte[] _second;
    private int _pos;

    internal ConcatStream(byte[] first, int firstLen, byte[] second)
    {
        if (firstLen < 0 || firstLen > first.Length) throw new ArgumentOutOfRangeException(nameof(firstLen));
        _first = first;
        _firstLen = firstLen;
        _second = second ?? [];
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (count <= 0) return 0;
        int n = 0;

        if (_pos < _firstLen)
        {
            n = Math.Min(count, _firstLen - _pos);
            Buffer.BlockCopy(_first, _pos, buffer, offset, n);
            _pos += n;
            offset += n;
            count -= n;
        }

        if (count > 0 && _pos >= _firstLen)
        {
            int si = _pos - _firstLen;
            if (si < _second.Length)
            {
                int m = Math.Min(count, _second.Length - si);
                Buffer.BlockCopy(_second, si, buffer, offset, m);
                _pos += m;
                n += m;
            }
        }

        return n;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        => Task.FromResult(Read(buffer, offset, count));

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
