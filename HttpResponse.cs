namespace TlsWebSocket;

/// <summary>HTTP Upgrade 响应（握手响应）。</summary>
internal sealed class HttpResponse
{
    internal int StatusCode { get; private set; }
    internal string StatusText { get; private set; } = "";

    /// <summary>
    /// 解析状态行和首部。headBytes 里可能只有前 count 个字节属于响应头，
    /// 用 offset/count 直接解析，省掉调用方为切出响应头而做的一次整块拷贝。
    /// </summary>
    internal static HttpResponse Parse(byte[] headBytes, int offset, int count)
    {
        string head = Encoding.ASCII.GetString(headBytes, offset, count);
        var lines = head.Split(new[] { "\r\n" }, StringSplitOptions.None);
        var resp = new HttpResponse();

        var status = lines.Length > 0
            ? lines[0].Split(new[] { ' ' }, 3, StringSplitOptions.None)
            : Array.Empty<string>();
        if (status.Length >= 2 && int.TryParse(status[1], out int code))
        {
            resp.StatusCode = code;
            resp.StatusText = status.Length >= 3 ? status[2] : "";
        }

        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0) continue;
            string name = lines[i][..colon].Trim();
            string value = lines[i][(colon + 1)..].Trim();
            // 同名头可能出现多次（Sec-WebSocket-Extensions、Set-Cookie 等）：
            // 按 RFC 7230 §3.2.2 用 ", " 合并，而不是让后一条覆盖前一条
            if (resp._headers.TryGetValue(name, out string? existing))
                resp._headers[name] = existing + ", " + value;
            else
                resp._headers[name] = value;
        }
        return resp;
    }

    private readonly Dictionary<string, string> _headers = new(StringComparer.OrdinalIgnoreCase);
    internal string? this[string name] => _headers.TryGetValue(name, out var v) ? v : null;

    /// <summary>全部响应头（大小写不敏感，重复头已按 ", " 合并）。</summary>
    internal IReadOnlyDictionary<string, string> Headers => _headers;
}
