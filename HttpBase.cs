namespace TlsWebSocket;

/// <summary>HTTP 消息基类：一组首部的读写工具。</summary>
internal abstract class HttpBase
{
    protected readonly Dictionary<string, string> _headers = new(StringComparer.OrdinalIgnoreCase);

    internal string? this[string name] => _headers.TryGetValue(name, out var v) ? v : null;

    internal void SetHeader(string name, string value) => _headers[name] = value;
}
