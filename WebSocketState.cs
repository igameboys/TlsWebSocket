namespace TlsWebSocket;

/// <summary>WebSocket 连接状态。</summary>
public enum WebSocketState : ushort
{
    New = 0,
    Connecting = 1,
    Open = 2,
    Closing = 3,
    Closed = 4,
}
