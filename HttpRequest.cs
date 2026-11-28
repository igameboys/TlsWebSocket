using System.Text;

namespace TlsWebSocket;

/// <summary>HTTP Upgrade 请求（握手请求）。</summary>
internal sealed class HttpRequest : HttpBase
{
    private readonly string _method;
    private readonly string _path;
    private readonly string _host;

    internal HttpRequest(string method, string path, string host)
    {
        _method = method;
        _path = path;
        _host = host;
    }

    /// <summary>拼成原始 HTTP 请求文本，以 \r\n\r\n 结尾。</summary>
    internal byte[] ToBytes()
    {
        var sb = new StringBuilder();
        sb.Append(_method).Append(' ').Append(_path).Append(" HTTP/1.1\r\n");
        sb.Append("Host: ").Append(_host).Append("\r\n");
        foreach (var (k, v) in _headers)
            sb.Append(k).Append(": ").Append(v).Append("\r\n");
        sb.Append("\r\n");
        // 用 UTF-8 而非 ASCII：后者会把非 ASCII 头值静默替换成 '?'（P1-6）
        return Encoding.UTF8.GetBytes(sb.ToString());
    }
}
