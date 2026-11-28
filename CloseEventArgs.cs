namespace TlsWebSocket;

/// <summary>连接关闭时的事件参数。</summary>
public class CloseEventArgs : EventArgs
{
    internal CloseEventArgs(ushort code, string reason, bool clean)
    {
        Code = code;
        Reason = reason;
        WasClean = clean;
    }

    public ushort Code { get; }
    public string Reason { get; }
    public bool WasClean { get; }
}
