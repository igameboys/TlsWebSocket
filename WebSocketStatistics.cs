namespace TlsWebSocket;

/// <summary>
/// 连接级收发统计快照。由 <see cref="WebSocket.Statistics"/> 读取，每次读取都是一致的瞬时值。
/// <para>
/// 字节口径是**线上帧字节**：含帧头、扩展长度与掩码 key，与网卡上的字节数一致；
/// 压缩消息按压缩后的长度计。控制帧（ping/pong/close）计入帧数与字节数，但不计入消息数。
/// </para>
/// </summary>
public readonly struct WebSocketStatistics
{
    internal WebSocketStatistics(long bytesSent, long bytesReceived,
        long framesSent, long framesReceived, long messagesSent, long messagesReceived)
    {
        BytesSent = bytesSent;
        BytesReceived = bytesReceived;
        FramesSent = framesSent;
        FramesReceived = framesReceived;
        MessagesSent = messagesSent;
        MessagesReceived = messagesReceived;
    }

    /// <summary>已发送的线上字节数。</summary>
    public long BytesSent { get; }

    /// <summary>已接收的线上字节数。</summary>
    public long BytesReceived { get; }

    /// <summary>已发送的帧数（含控制帧）。</summary>
    public long FramesSent { get; }

    /// <summary>已接收的帧数（含控制帧）。</summary>
    public long FramesReceived { get; }

    /// <summary>已发送的消息数（一条分片消息计 1）。</summary>
    public long MessagesSent { get; }

    /// <summary>已接收的消息数（一条分片消息计 1）。</summary>
    public long MessagesReceived { get; }

    public override string ToString() =>
        $"sent {BytesSent}B/{FramesSent}f/{MessagesSent}m, recv {BytesReceived}B/{FramesReceived}f/{MessagesReceived}m";
}
