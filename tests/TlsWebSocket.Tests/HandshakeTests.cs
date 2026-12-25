using System.Text;

namespace TlsWebSocket.Tests;

/// <summary>握手阶段测试：101 校验、响应头诊断与扩展协商。</summary>
internal static class HandshakeTests
{
    /// <summary>正常握手后接收文本消息，验证 Traffic 与统计计数。</summary>
    public static void HandshakeAndTextMessage()
    {
        byte[] text = ProtocolHelpers.ServerFrame(0x1, Encoding.UTF8.GetBytes("Hello"));
        using var ws = ProtocolHelpers.Connect(req => ProtocolHelpers.BuildResponse(req, frames: text), out _);

        string? traffic = null;
        ws.Traffic += (dir, label, data) => { if (dir == "<<<") traffic = $"{label}:{Encoding.UTF8.GetString(data)}"; };

        byte[]? msg = ws.ReceiveAsync().GetAwaiter().GetResult();
        ProtocolHelpers.Assert(msg != null && Encoding.UTF8.GetString(msg) == "Hello", "文本消息应为 Hello");
        ProtocolHelpers.Assert(traffic == "DATA:Hello", "Traffic 应上报解压后的应用数据");
        ProtocolHelpers.Assert(ws.Statistics.MessagesReceived == 1 && ws.Statistics.FramesReceived == 1,
            "收发统计应计入 1 帧 1 消息");
    }

    /// <summary>服务端返回未请求的扩展时按 1010 拒绝握手。</summary>
    public static void UnexpectedExtensionRejected()
    {
        var ex = ProtocolHelpers.AssertThrows<WebSocketException>(() =>
            ProtocolHelpers.Connect(req => ProtocolHelpers.BuildResponse(req,
                "Sec-WebSocket-Extensions: x-unknown-extension\r\n"), out _), "未请求扩展必须拒绝");
        ProtocolHelpers.Assert(ex.Code == CloseStatusCode.MandatoryExtension, "应返回 1010");
    }

    /// <summary>Sec-WebSocket-Accept 不匹配时按 1002 拒绝握手（P0-3）。</summary>
    public static void InvalidAcceptRejected()
    {
        var ex = ProtocolHelpers.AssertThrows<WebSocketException>(() =>
            ProtocolHelpers.Connect(_ => Encoding.ASCII.GetBytes(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" +
                "Connection: Upgrade\r\nSec-WebSocket-Accept: invalid\r\n\r\n"), out _),
            "Accept 不匹配必须拒绝");
        ProtocolHelpers.Assert(ex.Code == CloseStatusCode.ProtocolError, "应返回 1002");
    }

    /// <summary>握手失败（403）时仍可通过 ResponseHeaders 查看 CDN 诊断头。</summary>
    public static void Http403ExposesResponseHeaders()
    {
        WebSocket? ws = null;
        ProtocolHelpers.AssertThrows<WebSocketException>(() =>
        {
            var stream = new ScriptedStream(_ => Encoding.ASCII.GetBytes(
                "HTTP/1.1 403 Forbidden\r\ncf-ray: test-ray\r\n\r\n"));
            ws = WebSocket.CreateFromStream(stream, "example.com", "/ws", isSecure: false);
            ws.ConnectAsync().GetAwaiter().GetResult();
        }, "403 必须抛异常");
        ProtocolHelpers.Assert(ws != null && ws.ResponseHeaders.TryGetValue("cf-ray", out var ray) && ray == "test-ray",
            "失败时仍应保留响应头");
        ws?.Dispose();
    }
}
