namespace TlsWebSocket;

/// <summary>发生错误时的事件参数。</summary>
public class ErrorEventArgs : EventArgs
{
    internal ErrorEventArgs(Exception exception, string? message = null)
    {
        Exception = exception;
        Message = message ?? exception.Message;
    }

    public Exception Exception { get; }
    public string Message { get; }
}
