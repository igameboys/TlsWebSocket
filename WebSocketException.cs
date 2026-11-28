namespace TlsWebSocket;

/// <summary>WebSocket 异常，可带关闭状态码。</summary>
public class WebSocketException : Exception
{
    public WebSocketException(string message) : base(message)
    {
        Code = CloseStatusCode.Abnormal;
    }

    public WebSocketException(CloseStatusCode code, string message) : base(message)
    {
        Code = code;
    }

    public CloseStatusCode Code { get; }
}
