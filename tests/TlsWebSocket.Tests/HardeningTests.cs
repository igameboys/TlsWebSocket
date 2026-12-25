using System.Text;

namespace TlsWebSocket.Tests;

/// <summary>第二轮加固测试：IDN/IPv6 主机名、头名白名单、响应头编码与解压上限。</summary>
internal static class HardeningTests
{
    /// <summary>国际化域名应转成 Punycode 写入 Host 首部，保证请求为 ASCII。</summary>
    public static void IdnHostUsesPunycode()
    {
        var stream = new ScriptedStream(req => ProtocolHelpers.BuildResponse(req));
        using var ws = WebSocket.CreateFromStream(stream, "例子.com", "/ws", isSecure: false);
        ws.ConnectAsync().GetAwaiter().GetResult();

        string request = Encoding.ASCII.GetString(stream.Outbound.ToArray());
        ProtocolHelpers.Assert(request.Contains("Host: xn--fsqu00a.com\r\n"), "IDN Host 头应为 Punycode");
    }

    /// <summary>IPv6 字面量 Host 头应保留方括号与端口。</summary>
    public static void IPv6HostKeepsBrackets()
    {
        var stream = new ScriptedStream(req => ProtocolHelpers.BuildResponse(req));
        using var ws = WebSocket.CreateFromStream(stream, "[::1]:8080", "/ws", isSecure: false);
        ws.ConnectAsync().GetAwaiter().GetResult();

        string request = Encoding.ASCII.GetString(stream.Outbound.ToArray());
        ProtocolHelpers.Assert(request.Contains("Host: [::1]:8080\r\n"), "IPv6 Host 头应保留方括号和端口");
    }

    /// <summary>自定义头名必须满足 RFC 7230 tchar 白名单，合法 token 应放行。</summary>
    public static void HeaderNameWhitelist()
    {
        using var ws = WebSocket.CreateFromStream(new ScriptedStream(_ => Array.Empty<byte>()),
            "example.com", "/ws", isSecure: false);
        ProtocolHelpers.AssertThrows<ArgumentException>(() => ws.SetUserHeader("Bad(Name)", "v"), "括号不属于 tchar");
        ProtocolHelpers.AssertThrows<ArgumentException>(() => ws.SetUserHeader("中文", "v"), "非 ASCII 不属于 tchar");
        ProtocolHelpers.AssertThrows<ArgumentException>(() => ws.SetUserHeader("Bad:Name", "v"), "冒号不属于 tchar");
        ws.SetUserHeader("X-Custom_Header!2", "v");
    }

    /// <summary>非 ASCII 响应头字节应按 ISO-8859-1 无损保留，而非被替换成 '?'。</summary>
    public static void ResponseHeaderKeepsNonAscii()
    {
        WebSocket? ws = null;
        ProtocolHelpers.AssertThrows<WebSocketException>(() =>
        {
            var stream = new ScriptedStream(_ => Encoding.GetEncoding(28591).GetBytes(
                "HTTP/1.1 403 Forbidden\r\nx-note: caf\u00E9\r\n\r\n"));
            ws = WebSocket.CreateFromStream(stream, "example.com", "/ws", isSecure: false);
            ws.ConnectAsync().GetAwaiter().GetResult();
        }, "403 应抛异常");
        ProtocolHelpers.Assert(
            ws != null && ws.ResponseHeaders.TryGetValue("x-note", out var note) && note == "caf\u00E9",
            "非 ASCII 头值应无损保留");
        ws?.Dispose();
    }

    /// <summary>解压预分配受 MaxMessageLength 约束，且小上限下仍能正常解压与拦截超限。</summary>
    public static void InflateRespectsMaxMessageLength()
    {
        byte[] small = Encoding.UTF8.GetBytes(new string('a', 80));
        byte[] big = Encoding.UTF8.GetBytes(new string('b', 200));
        byte[] frame1 = ProtocolHelpers.ServerFrame(0x1, ProtocolHelpers.DeflateRaw(small), rsv1: true);
        byte[] frame2 = ProtocolHelpers.ServerFrame(0x1, ProtocolHelpers.DeflateRaw(big), rsv1: true);
        using var ws = ProtocolHelpers.Connect(req => ProtocolHelpers.BuildResponse(req,
            "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover", frame1, frame2), out _);
        ws.MaxMessageLength = 100;

        byte[]? msg = ws.ReceiveAsync().GetAwaiter().GetResult();
        ProtocolHelpers.Assert(msg != null && msg.Length == 80, "小于上限的压缩消息应正常解压");
        var ex = ProtocolHelpers.AssertThrows<WebSocketException>(
            () => ws.ReceiveAsync().GetAwaiter().GetResult(), "超过 MaxMessageLength 应抛 1009");
        ProtocolHelpers.Assert(ex.Code == CloseStatusCode.TooBig, "应返回 1009");
    }

    /// <summary>FQDN 末尾根点应从 Host/SNI 中去除，与证书校验口径一致。</summary>
    public static void FqdnHostStripsRootDot()
    {
        var stream = new ScriptedStream(req => ProtocolHelpers.BuildResponse(req));
        using var ws = WebSocket.CreateFromStream(stream, "example.com.", "/ws", isSecure: false);
        ws.ConnectAsync().GetAwaiter().GetResult();

        string request = Encoding.ASCII.GetString(stream.Outbound.ToArray());
        ProtocolHelpers.Assert(request.Contains("Host: example.com\r\n"), "FQDN 末尾根点应去除");
    }
}
