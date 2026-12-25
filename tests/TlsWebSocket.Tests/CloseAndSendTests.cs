using System.Text;

namespace TlsWebSocket.Tests;

/// <summary>发送编码、Close 参数校验与关闭握手测试。</summary>
internal static class CloseAndSendTests
{
    /// <summary>含非法 UTF-16 代理对的文本应被拒绝，不静默替换成 U+FFFD。</summary>
    public static void StrictUtf8SendRejected()
    {
        using var ws = ProtocolHelpers.Connect(req => ProtocolHelpers.BuildResponse(req), out _);
        ProtocolHelpers.AssertThrows<ArgumentException>(
            () => ws.SendAsync("\uD800").GetAwaiter().GetResult(), "非法代理对必须拒绝");
    }

    /// <summary>保留关闭码与超长原因必须拒绝（RFC 6455 §7.4 / §5.5）。</summary>
    public static void CloseArgumentsValidated()
    {
        using var ws = ProtocolHelpers.Connect(req => ProtocolHelpers.BuildResponse(req), out _);
        ProtocolHelpers.AssertThrows<ArgumentOutOfRangeException>(
            () => ws.CloseAsync((CloseStatusCode)1006).GetAwaiter().GetResult(), "1006 是保留码");
        ProtocolHelpers.AssertThrows<ArgumentException>(
            () => ws.CloseAsync(CloseStatusCode.Normal, new string('a', 124)).GetAwaiter().GetResult(),
            "原因最多 123 字节");
    }

    /// <summary>对端正常 Close 帧应解析出状态码与原因，并以 wasClean=true 通知。</summary>
    public static void PeerCloseFrameParsed()
    {
        byte[] payload = ProtocolHelpers.Concat([0x03, 0xE8], Encoding.UTF8.GetBytes("bye"));
        byte[] close = ProtocolHelpers.ServerFrame(0x8, payload);
        using var ws = ProtocolHelpers.Connect(req => ProtocolHelpers.BuildResponse(req, frames: close), out _);
        ushort code = 0;
        string reason = "";
        bool wasClean = false;
        ws.OnClose += (_, e) => { code = e.Code; reason = e.Reason; wasClean = e.WasClean; };

        ProtocolHelpers.Assert(ws.ReceiveAsync().GetAwaiter().GetResult() == null, "Close 帧应结束接收");
        ProtocolHelpers.Assert(code == 1000 && reason == "bye" && wasClean,
            "OnClose 应报告 1000 / bye / clean");
    }

    /// <summary>Close 帧原因非合法 UTF-8 时按 1007 断开。</summary>
    public static void InvalidCloseReasonUtf8Rejected()
    {
        byte[] close = ProtocolHelpers.ServerFrame(0x8, [0x03, 0xE8, 0xFF]);
        using var ws = ProtocolHelpers.Connect(req => ProtocolHelpers.BuildResponse(req, frames: close), out _);

        var ex = ProtocolHelpers.AssertThrows<WebSocketException>(
            () => ws.ReceiveAsync().GetAwaiter().GetResult(), "非法 UTF-8 原因必须拒绝");
        ProtocolHelpers.Assert(ex.Code == CloseStatusCode.InvalidData, "应返回 1007");
    }

    /// <summary>主动 CloseAsync 成功写出 Close 帧后以 wasClean=true 通知（P1）。</summary>
    public static void ActiveCloseReportsClean()
    {
        using var ws = ProtocolHelpers.Connect(req => ProtocolHelpers.BuildResponse(req), out var stream);
        ws.WaitForPeerClose = false;
        ws.CloseTimeout = 200;
        bool wasClean = false;
        ws.OnClose += (_, e) => wasClean = e.WasClean;

        ws.CloseAsync(CloseStatusCode.Normal, "done").GetAwaiter().GetResult();
        byte[] all = stream.Outbound.ToArray();
        byte[] closeFrame = all[(all.Length - 12)..];   // 2 头 + 4 掩码 + 2 状态码 + 4 原因字节
        ProtocolHelpers.Assert(wasClean, "Close 帧写出成功应报告 wasClean=true");
        ProtocolHelpers.Assert(closeFrame[0] == 0x88 && closeFrame[1] == 0x86,
            "应写出带掩码的 Close 帧，载荷 6 字节");
    }
}
