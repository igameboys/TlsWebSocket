namespace TlsWebSocket.Tests;

/// <summary>
/// 内存双工流测试桩：写出 Upgrade 请求后按回调生成响应头与后续帧字节，
/// 用于在不依赖真实网络的情况下驱动 WebSocket 的握手与接收状态机。
/// </summary>
internal sealed class ScriptedStream : Stream
{
    private readonly Func<byte[], byte[]> _responseBuilder;
    private byte[] _inbound = [];
    private int _inPos;

    /// <summary>记录客户端写出的全部字节（Upgrade 请求、回 Pong/Close 帧等）。</summary>
    public MemoryStream Outbound { get; } = new();

    /// <summary>测试开关：握手完成后让后续写 IO 失败，用于验证写失败时的 Traffic 上报时机。</summary>
    public bool FailWrites { get; set; }

    /// <summary>测试开关：入站数据耗尽时阻塞读直到流被释放，模拟半开连接上的阻塞读。</summary>
    public bool BlockOnEmptyRead { get; set; }

    private readonly ManualResetEventSlim _readGate = new(false);

    /// <summary>构造测试流。</summary>
    /// <param name="responseBuilder">收到客户端写出并 Flush 后，据此生成要喂给客户端的响应字节。</param>
    public ScriptedStream(Func<byte[], byte[]> responseBuilder) => _responseBuilder = responseBuilder;

    /// <summary>只在首次 Flush（Upgrade 请求写出完毕）时填充入站响应。</summary>
    public override void Flush()
    {
        if (_inbound.Length == 0 && Outbound.Length > 0)
            _inbound = _responseBuilder(Outbound.ToArray());
    }

    /// <summary>从预置入站字节中读取，耗尽返回 0 表示对端关闭。</summary>
    public override int Read(byte[] buffer, int offset, int count)
    {
        int n = Math.Min(count, _inbound.Length - _inPos);
        if (n <= 0)
        {
            if (!BlockOnEmptyRead) return 0;
            _readGate.Wait();
            throw new IOException("流已释放，阻塞读结束");
        }
        Buffer.BlockCopy(_inbound, _inPos, buffer, offset, n);
        _inPos += n;
        return n;
    }

    /// <summary>记录客户端写出的字节；FailWrites 开启时抛 IOException 模拟半开连接写失败。</summary>
    public override void Write(byte[] buffer, int offset, int count)
    {
        if (FailWrites) throw new IOException("模拟写失败");
        Outbound.Write(buffer, offset, count);
    }

    /// <summary>同步完成写与 Flush，让测试驱动保持确定性、不引入线程池调度。</summary>
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        Write(buffer, offset, count);
        return Task.CompletedTask;
    }

    /// <summary>同步触发响应生成。</summary>
    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        Flush();
        return Task.CompletedTask;
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>释放时唤醒阻塞中的读，避免测试线程永久挂起。</summary>
    protected override void Dispose(bool disposing)
    {
        if (disposing) _readGate.Set();
        base.Dispose(disposing);
    }
}
