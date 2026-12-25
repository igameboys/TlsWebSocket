using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace TlsWebSocket.Tests;

/// <summary>协议测试辅助：构造 101 响应、服务端帧与断言工具。</summary>
internal static class ProtocolHelpers
{
    private const string Guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    /// <summary>根据客户端 Upgrade 请求生成 101 响应，并可拼接后续帧字节。</summary>
    /// <param name="requestBytes">客户端写出的 Upgrade 请求。</param>
    /// <param name="extraHeaders">附加响应头（如 Sec-WebSocket-Extensions）。</param>
    /// <param name="frames">紧跟响应头之后的服务端帧字节。</param>
    /// <remarks>业务规则：Sec-WebSocket-Accept 必须为 Base64(SHA1(key + GUID))，否则客户端拒绝握手。</remarks>
    public static byte[] BuildResponse(byte[] requestBytes, string extraHeaders = "", params byte[][] frames)
    {
        string request = Encoding.ASCII.GetString(requestBytes);
        string? keyLine = request.Split('\n').FirstOrDefault(l => l.StartsWith("Sec-WebSocket-Key:", StringComparison.OrdinalIgnoreCase));
        Assert(keyLine != null, "Upgrade 请求缺少 Sec-WebSocket-Key");
        string key = keyLine!["Sec-WebSocket-Key:".Length..].Trim();
        string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + Guid)));
        string head = $"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                      $"Sec-WebSocket-Accept: {accept}\r\n" +
                      (extraHeaders.Length > 0 ? extraHeaders + "\r\n" : "") + "\r\n";
        return Concat(new[] { Encoding.ASCII.GetBytes(head) }.Concat(frames).ToArray());
    }

    /// <summary>构造服务端帧（不带掩码，符合 RFC 6455）。</summary>
    /// <param name="opcode">4 位操作码。</param>
    /// <param name="payload">帧载荷。</param>
    /// <param name="fin">FIN 标志。</param>
    /// <param name="rsv1">RSV1 压缩位，用于验证非法压缩位拒绝。</param>
    public static byte[] ServerFrame(byte opcode, byte[] payload, bool fin = true, bool rsv1 = false)
    {
        int headLen = payload.Length < 126 ? 2 : payload.Length <= 0xFFFF ? 4 : 10;
        var frame = new byte[headLen + payload.Length];
        frame[0] = (byte)((fin ? 0x80 : 0) | (rsv1 ? 0x40 : 0) | opcode);
        if (payload.Length < 126)
        {
            frame[1] = (byte)payload.Length;
        }
        else if (payload.Length <= 0xFFFF)
        {
            frame[1] = 126;
            frame[2] = (byte)(payload.Length >> 8);
            frame[3] = (byte)payload.Length;
        }
        else
        {
            frame[1] = 127;
            ulong len = (ulong)payload.Length;
            for (int i = 0; i < 8; i++) frame[2 + i] = (byte)(len >> (56 - i * 8));
        }
        Buffer.BlockCopy(payload, 0, frame, headLen, payload.Length);
        return frame;
    }

    /// <summary>用 BCL raw deflate 压缩数据（供 permessage-deflate 入站解压测试）。</summary>
    /// <param name="data">原始应用数据。</param>
    public static byte[] DeflateRaw(byte[] data)
    {
        using var ms = new MemoryStream();
        using (var ds = new DeflateStream(ms, CompressionLevel.Optimal, true))
            ds.Write(data, 0, data.Length);
        return ms.ToArray();
    }

    /// <summary>把多段字节拼接成单个数组。</summary>
    public static byte[] Concat(params byte[][] parts)
    {
        int total = parts.Sum(p => p.Length);
        var result = new byte[total];
        int pos = 0;
        foreach (byte[] part in parts)
        {
            Buffer.BlockCopy(part, 0, result, pos, part.Length);
            pos += part.Length;
        }
        return result;
    }

    /// <summary>以指定响应构造并连接 WebSocket（isSecure=false，纯内存流）。</summary>
    /// <param name="builder">根据 Upgrade 请求构造响应字节的回调。</param>
    /// <param name="stream">输出测试流，便于检查客户端写出的帧。</param>
    public static WebSocket Connect(Func<byte[], byte[]> builder, out ScriptedStream stream)
    {
        stream = new ScriptedStream(builder);
        var ws = WebSocket.CreateFromStream(stream, "example.com", "/ws", isSecure: false);
        ws.ConnectAsync().GetAwaiter().GetResult();
        return ws;
    }

    /// <summary>断言条件成立。</summary>
    /// <param name="condition">待检查条件。</param>
    /// <param name="message">失败说明。</param>
    public static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception("断言失败：" + message);
    }

    /// <summary>断言指定异常类型被抛出。</summary>
    /// <typeparam name="T">期望的异常类型。</typeparam>
    /// <param name="action">被测操作。</param>
    /// <param name="message">失败说明。</param>
    public static TException AssertThrows<TException>(Action action, string message) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException ex)
        {
            return ex;
        }
        throw new Exception("断言失败（未抛出 " + typeof(TException).Name + "）：" + message);
    }
}
