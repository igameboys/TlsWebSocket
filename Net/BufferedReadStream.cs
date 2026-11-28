namespace TlsWebSocket.Net;

/// <summary>
/// 带预读缓冲的只读流：一次 ReadAsync 尽量读满内部缓冲，后续帧头/载荷从内存切片，
/// 把高频小帧的底层 IO 从每帧 2~3 次降到约每 ReceiveBufferSize 字节 1 次。
/// 握手时多读到的粘连字节作为初始 prefix 注入，保证首帧不丢字节（替代原 PrefixStream）。
/// 单消费者模型（与 WebSocket 相同），不做线程安全保护。
/// </summary>
internal sealed class BufferedReadStream : Stream
{
    private readonly Stream _inner;
    private readonly byte[] _buffer;
    private int _pos;
    private int _end;

    // 握手粘连字节独立保存，不受 bufferSize 限制：响应头缓冲最大 32KB，
    // 若 rest 超过预读缓冲容量，截断会造成首帧丢字节（原 PrefixStream 也不会丢）
    private readonly byte[]? _prefix;
    private int _prefixPos;

    internal BufferedReadStream(Stream inner, byte[] prefix, int bufferSize)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        if (bufferSize <= 0) bufferSize = 16 * 1024;
        _buffer = new byte[bufferSize];
        _prefix = prefix != null && prefix.Length > 0 ? prefix : null;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
    {
        if (ct.IsCancellationRequested) return Task.FromCanceled<int>(ct);

        // 优先吐出握手粘连字节（与主缓冲同样零 IO）
        if (_prefix != null && _prefixPos < _prefix.Length)
        {
            int p = Math.Min(count, _prefix.Length - _prefixPos);
            Buffer.BlockCopy(_prefix, _prefixPos, buffer, offset, p);
            _prefixPos += p;
            return Task.FromResult(p);
        }

        // 缓冲命中：纯内存拷贝，同步完成任务，零底层 IO、零状态机分配
        int available = _end - _pos;
        if (available > 0)
        {
            int n = Math.Min(count, available);
            Buffer.BlockCopy(_buffer, _pos, buffer, offset, n);
            _pos += n;
            return Task.FromResult(n);
        }

        // 缓冲为空且请求达到 1/4 缓冲容量：直通底层。
        // 阈值取 1/4 而非全额：大消息预读收益有限（16KB 只能装 4 帧），
        // 却多一次「填满缓冲再转拷」的开销；小消息才值得预读。
        // 缓冲命中分支已在前面处理，这里只在缓冲耗尽时生效。
        if (count >= _buffer.Length / 4)
            return _inner.ReadAsync(buffer, offset, count, ct);

        return FillAndReadAsync(buffer, offset, count, ct);
    }

    private async Task<int> FillAndReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
    {
        int filled = await _inner.ReadAsync(_buffer, 0, _buffer.Length, ct).ConfigureAwait(false);
        if (filled == 0) return 0;
        _pos = 0;
        _end = filled;
        int n = Math.Min(count, filled);
        Buffer.BlockCopy(_buffer, 0, buffer, offset, n);
        _pos = n;
        return n;
    }

    // 同步 Read 走同样逻辑，供非异步路径使用（当前热路径只用 ReadAsync）
    public override int Read(byte[] buffer, int offset, int count)
    {
        if (_prefix != null && _prefixPos < _prefix.Length)
        {
            int p = Math.Min(count, _prefix.Length - _prefixPos);
            Buffer.BlockCopy(_prefix, _prefixPos, buffer, offset, p);
            _prefixPos += p;
            return p;
        }

        int available = _end - _pos;
        if (available > 0)
        {
            int n = Math.Min(count, available);
            Buffer.BlockCopy(_buffer, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }
        if (count >= _buffer.Length / 4)
            return _inner.Read(buffer, offset, count);
        int filled = _inner.Read(_buffer, 0, _buffer.Length);
        if (filled == 0) return 0;
        _pos = 0;
        _end = filled;
        int m = Math.Min(count, filled);
        Buffer.BlockCopy(_buffer, 0, buffer, offset, m);
        _pos = m;
        return m;
    }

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
