using System.IO;

namespace TlsWebSocket.Net;

/// <summary>
/// 带硬上限的只写缓冲：permessage-deflate 解压输出超过上限时立即抛 TooBig(1009)，
/// 避免高压缩比载荷把进程 OOM。写入路径只多一次加法与比较，且只作用于压缩消息。
/// </summary>
internal sealed class LimitedMemoryStream : Stream
{
    private readonly MemoryStream _inner;
    private readonly long _limit;

    internal LimitedMemoryStream(int capacity, long limit)
    {
        _inner = new MemoryStream(capacity);
        _limit = limit;
    }

    internal byte[] ToArray() => _inner.ToArray();

    public override void Write(byte[] buffer, int offset, int count)
    {
        // MemoryStream.Write 自身会做参数校验，这里只保留必要的长度检查以压低解压热路径开销
        if (_inner.Length + count > _limit)
            throw new WebSocketException(CloseStatusCode.TooBig,
                $"解压后消息超过上限 {_limit} 字节");

        _inner.Write(buffer, offset, count);
    }

    public override void WriteByte(byte value)
    {
        if (_inner.Length + 1 > _limit)
            throw new WebSocketException(CloseStatusCode.TooBig,
                $"解压后消息超过上限 {_limit} 字节");

        _inner.WriteByte(value);
    }

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => _inner.Length;
    public override long Position { get => _inner.Position; set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>释放内部缓冲流，遵循 Stream 的释放约定。</summary>
    /// <param name="disposing">true 表示由 Dispose() 显式调用；false 表示终结器路径。</param>
    /// <remarks>业务规则：本类仅包装一个 MemoryStream，没有非托管资源，只在显式释放路径释放 _inner。</remarks>
    protected override void Dispose(bool disposing)
    {
        if (disposing) _inner.Dispose();
        base.Dispose(disposing);
    }
}
