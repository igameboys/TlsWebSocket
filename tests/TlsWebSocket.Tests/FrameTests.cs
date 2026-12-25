using System.Text;

namespace TlsWebSocket.Tests;

/// <summary>帧解析与状态机测试：RSV1 校验、分片重组、解压与控制帧回复。</summary>
internal static class FrameTests
{
    /// <summary>控制帧带 RSV1=1 时按 1002 拒绝，且 OnClose 只触发一次。</summary>
    public static void ControlFrameRsv1Rejected()
    {
        byte[] ping = ProtocolHelpers.ServerFrame(0x9, Encoding.UTF8.GetBytes("x"), rsv1: true);
        using var ws = ProtocolHelpers.Connect(req => ProtocolHelpers.BuildResponse(req, frames: ping), out _);
        int closes = 0;
        ws.OnClose += (_, _) => closes++;

        var ex = ProtocolHelpers.AssertThrows<WebSocketException>(
            () => ws.ReceiveAsync().GetAwaiter().GetResult(), "控制帧 RSV1 必须拒绝");
        ProtocolHelpers.Assert(ex.Code == CloseStatusCode.ProtocolError, "应返回 1002");
        ProtocolHelpers.Assert(closes == 1, "OnClose 应恰好触发一次");
    }

    /// <summary>续帧带 RSV1=1 时按 1002 拒绝（RFC 6455 §5.2）。</summary>
    public static void ContinuationFrameRsv1Rejected()
    {
        byte[] first = ProtocolHelpers.ServerFrame(0x1, Encoding.UTF8.GetBytes("Hel"), fin: false);
        byte[] cont = ProtocolHelpers.ServerFrame(0x0, Encoding.UTF8.GetBytes("lo"), rsv1: true);
        using var ws = ProtocolHelpers.Connect(req =>
            ProtocolHelpers.BuildResponse(req, frames: ProtocolHelpers.Concat(first, cont)), out _);

        var ex = ProtocolHelpers.AssertThrows<WebSocketException>(
            () => ws.ReceiveAsync().GetAwaiter().GetResult(), "续帧 RSV1 必须拒绝");
        ProtocolHelpers.Assert(ex.Code == CloseStatusCode.ProtocolError, "应返回 1002");
    }

    /// <summary>分片文本消息应正确重组为完整消息。</summary>
    public static void FragmentedMessageReassembled()
    {
        byte[] first = ProtocolHelpers.ServerFrame(0x1, Encoding.UTF8.GetBytes("Hel"), fin: false);
        byte[] cont = ProtocolHelpers.ServerFrame(0x0, Encoding.UTF8.GetBytes("lo"), fin: true);
        using var ws = ProtocolHelpers.Connect(req =>
            ProtocolHelpers.BuildResponse(req, frames: ProtocolHelpers.Concat(first, cont)), out _);

        byte[]? msg = ws.ReceiveAsync().GetAwaiter().GetResult();
        ProtocolHelpers.Assert(msg != null && Encoding.UTF8.GetString(msg) == "Hello", "分片应重组为 Hello");
        ProtocolHelpers.Assert(ws.Statistics.FramesReceived == 2 && ws.Statistics.MessagesReceived == 1,
            "2 帧应计为 1 条消息");
    }

    /// <summary>协商 permessage-deflate 后应正确解压 RSV1=1 的消息。</summary>
    public static void DeflateMessageInflated()
    {
        byte[] payload = ProtocolHelpers.DeflateRaw(Encoding.UTF8.GetBytes("Hello deflate"));
        byte[] frame = ProtocolHelpers.ServerFrame(0x1, payload, rsv1: true);
        using var ws = ProtocolHelpers.Connect(req =>
            ProtocolHelpers.BuildResponse(req,
                "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover", frame), out _);

        byte[]? msg = ws.ReceiveAsync().GetAwaiter().GetResult();
        ProtocolHelpers.Assert(msg != null && Encoding.UTF8.GetString(msg) == "Hello deflate",
            "压缩消息应正确解压");
    }

    /// <summary>收到 Ping 应回带掩码的 Pong 并原样回显载荷。</summary>
    public static void PongReplySent()
    {
        byte[] ping = ProtocolHelpers.ServerFrame(0x9, Encoding.UTF8.GetBytes("abc"));
        byte[] close = ProtocolHelpers.ServerFrame(0x8, [0x03, 0xE8]); // 1000 Normal
        using var ws = ProtocolHelpers.Connect(req =>
            ProtocolHelpers.BuildResponse(req, frames: ProtocolHelpers.Concat(ping, close)), out var stream);
        int requestLen = (int)stream.Outbound.Length;

        ProtocolHelpers.Assert(ws.ReceiveAsync().GetAwaiter().GetResult() == null, "收到 Close 后应返回 null");
        byte[] all = stream.Outbound.ToArray();
        byte[] pong = all[requestLen..(requestLen + 9)];   // 首个写出帧为 Pong
        ProtocolHelpers.Assert(pong.Length == 2 + 4 + 3, "Pong 应为 2 字节头 + 4 字节掩码 + 3 字节载荷");
        ProtocolHelpers.Assert(pong[0] == 0x8A && pong[1] == 0x83, "Pong 操作码 0xA 且 MASK=1、长度=3");
        byte[] echoed = new byte[3];
        for (int i = 0; i < 3; i++) echoed[i] = (byte)(pong[6 + i] ^ pong[2 + (i & 3)]);
        ProtocolHelpers.Assert(Encoding.UTF8.GetString(echoed) == "abc", "Pong 应回显 Ping 载荷");
    }
}
