using TlsWebSocket.Net;

namespace TlsWebSocket;

/// <summary>
/// WebSocket 帧：负责帧的序列化(ToArray)和解析(ReadFrameAsync)。
/// 结构（RFC 6455 5.2）：FIN RSV1 RSV2 RSV3 opcode | MASK payloadLen | [扩展长度] | [掩码key] | payload
/// </summary>
internal sealed class WebSocketFrame
{
    private Fin _fin = Fin.Final;
    private Rsv _rsv1 = Rsv.Off;
    private Rsv _rsv2 = Rsv.Off;
    private Rsv _rsv3 = Rsv.Off;
    private Opcode _opcode = Opcode.Text;
    private Mask _mask = Mask.Off;
    private byte[] _maskingKey = [];
    private PayloadData _payload = new([]);

    /// <summary>构造一个待发送的帧。mask=true 时自动生成随机掩码并打上。</summary>
    internal WebSocketFrame(Fin fin, Opcode opcode, byte[] data, bool compressed, bool mask)
    {
        _fin = fin;
        _opcode = opcode;
        _rsv1 = compressed ? Rsv.On : Rsv.Off;
        // 不再在构造时 clone+mask：ToArray 复制到最终帧数组后原地掩码，
        // 把发送路径的等长整包拷贝从 2 次降到 1 次（P2-1）。data 在 ToArray 前不会被释放/改动。
        _payload = new PayloadData(data);

        if (mask)
        {
            _mask = Mask.On;
            _maskingKey = BinaryUtil.RandomBytes(4);
        }
    }

    private WebSocketFrame() { }

    // 出站帧工厂：接收路径改用静态 ReadFrameAsync 直接返回字段元组，不需要实例属性

    /// <summary>构造完整的文本帧（FIN=1）。</summary>
    internal static WebSocketFrame CreateText(byte[] data, bool mask, bool compressed = false) =>
        new(Fin.Final, Opcode.Text, data, compressed, mask);

    /// <summary>构造完整的二进制帧（FIN=1）。</summary>
    internal static WebSocketFrame CreateBinary(byte[] data, bool mask, bool compressed = false) =>
        new(Fin.Final, Opcode.Binary, data, compressed, mask);

    /// <summary>构造空载荷的 Ping 帧。</summary>
    internal static WebSocketFrame CreatePing(bool mask) =>
        new(Fin.Final, Opcode.Ping, [], false, mask);

    /// <summary>构造回显 Ping 载荷的 Pong 帧（客户端帧强制带掩码）。</summary>
    internal static WebSocketFrame CreatePong(byte[] data) =>
        new(Fin.Final, Opcode.Pong, data, false, true);

    /// <summary>构造带状态码与原因的 Close 帧。</summary>
    internal static WebSocketFrame CreateClose(ushort code, string reason) =>
        new(Fin.Final, Opcode.Close, new PayloadData(code, reason).ToArray(), false, true);

    /// <summary>把帧序列化成网络字节。客户端帧带 mask。</summary>
    internal byte[] ToArray()
    {
        var data = _payload.ToArray();
        int len = data.Length;
        int headLen = len < 126 ? 2 : len <= 0xFFFF ? 4 : 10;
        var frame = new byte[headLen + (_mask == Mask.On ? 4 : 0) + len];

        // byte 0: FIN + RSV + opcode
        int b0 = (int)_fin << 7 | (int)_rsv1 << 6 | (int)_rsv2 << 5 | (int)_rsv3 << 4 | (int)_opcode;
        frame[0] = (byte)b0;

        // byte 1: MASK + payload length
        if (len < 126)
        {
            frame[1] = (byte)((int)_mask << 7 | len);
        }
        else if (len <= 0xFFFF)
        {
            frame[1] = (byte)((int)_mask << 7 | 126);
            BinaryUtil.WriteUInt16BE(frame, 2, (ushort)len);
        }
        else
        {
            frame[1] = (byte)((int)_mask << 7 | 127);
            BinaryUtil.WriteUInt64BE(frame, 2, (ulong)len);
        }

        int pos = headLen;
        if (_mask == Mask.On)
        {
            Buffer.BlockCopy(_maskingKey, 0, frame, pos, 4);
            pos += 4;
        }
        Buffer.BlockCopy(data, 0, frame, pos, len);
        if (_mask == Mask.On)
        {
            // 在最终网络缓冲区上原地掩码，避免构造时那份 clone（P2-1）
            for (int i = 0; i < len; i++) frame[pos + i] ^= _maskingKey[i & 3];
        }
        return frame;
    }

    /// <summary>
    /// 从流里读一个完整的帧（含扩展长度、载荷），直接返回解析出的字段元组。
    /// 不再构造 WebSocketFrame / PayloadData 对象，帧头与扩展长度复用调用方传入的 scratch（至少 8 字节），
    /// 把接收热路径的固定分配从 3 个对象降到 0（P2）。
    /// 服务端帧不允许掩码（RFC 6455），因此这里没有 mask key 的读取/unmask 路径。
    /// maxFrameLength &lt;= 0 表示不限；所有长度校验都在载荷分配之前完成。
    /// </summary>
    internal static async Task<(Opcode Opcode, bool IsFinal, bool Compressed, byte[] Payload)> ReadFrameAsync(
        Stream stream, byte[] scratch, int maxFrameLength, CancellationToken ct)
    {
        await ReadExactAsync(stream, scratch, 2, ct).ConfigureAwait(false);

        Fin fin = (scratch[0] & 0x80) != 0 ? Fin.Final : Fin.More;
        Rsv rsv1 = (scratch[0] & 0x40) != 0 ? Rsv.On : Rsv.Off;
        Rsv rsv2 = (scratch[0] & 0x20) != 0 ? Rsv.On : Rsv.Off;
        Rsv rsv3 = (scratch[0] & 0x10) != 0 ? Rsv.On : Rsv.Off;
        Opcode opcode = (Opcode)(scratch[0] & 0x0F);
        Mask mask = (scratch[1] & 0x80) != 0 ? Mask.On : Mask.Off;

        long len = await ReadPayloadLengthAsync(stream, scratch, ct).ConfigureAwait(false);
        ValidateFrameHeader(opcode, fin, rsv1, rsv2, rsv3, mask, len, maxFrameLength);

        // 零载荷帧（如空 Ping/Close）复用 Array.Empty，避免每条控制帧分配空数组
        byte[] payload = len == 0 ? Array.Empty<byte>() : new byte[len];
        if (len > 0) await ReadExactAsync(stream, payload, payload.Length, ct).ConfigureAwait(false);
        return (opcode, fin == Fin.Final, rsv1 == Rsv.On, payload);
    }

    /// <summary>读取 7 位基本长度及可能的 16/64 位扩展长度。</summary>
    /// <param name="stream">已读完 2 字节基本帧头的输入流。</param>
    /// <param name="scratch">至少 8 字节的复用缓冲，用于承接扩展长度字节。</param>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>
    /// 分支：126 读 2 字节无符号长度；127 读 8 字节无符号长度。
    /// 业务规则：RFC 6455 §5.2 要求 64 位长度最高位为 0（为 1 判 1002）；
    /// 超过 int.MaxValue 判 1009，因为 .NET 数组无法承载。
    /// </remarks>
    private static async Task<long> ReadPayloadLengthAsync(Stream stream, byte[] scratch, CancellationToken ct)
    {
        long len = scratch[1] & 0x7F;
        if (len == 126)
        {
            await ReadExactAsync(stream, scratch, 2, ct).ConfigureAwait(false);
            return BinaryUtil.ReadUInt16BE(scratch);
        }
        if (len == 127)
        {
            await ReadExactAsync(stream, scratch, 8, ct).ConfigureAwait(false);
            ulong raw = BinaryUtil.ReadUInt64BE(scratch);
            // 最高位为 1 说明对端在发垃圾（典型场景是流被错位解析），不能强转成 long
            if ((raw & 0x8000_0000_0000_0000UL) != 0)
                throw new WebSocketException(CloseStatusCode.ProtocolError, "帧长度最高位必须为 0（RFC 6455 5.2）");
            if (raw > int.MaxValue)
                throw new WebSocketException(CloseStatusCode.TooBig, $"帧长度 {raw} 超过可处理上限");
            return (long)raw;
        }
        return len;
    }

    /// <summary>在分配载荷数组之前完成全部帧头合法性校验。</summary>
    /// <param name="opcode">4 位操作码。</param>
    /// <param name="fin">FIN 标志。</param>
    /// <param name="rsv1">RSV1，permessage-deflate 压缩位。</param>
    /// <param name="rsv2">RSV2，必须为 0。</param>
    /// <param name="rsv3">RSV3，必须为 0。</param>
    /// <param name="mask">MASK 位，服务端帧必须为 0。</param>
    /// <param name="len">解析出的载荷长度。</param>
    /// <param name="maxFrameLength">单帧上限，&lt;=0 表示不限。</param>
    /// <remarks>
    /// 业务规则：先校验 1009 上限再校验 1002 协议错误，避免超长畸形帧丢失 1009 语义（P1-3）；
    /// RFC 6455 §5.2/§5.5：控制帧载荷 ≤125、不可分片且 RSV1/2/3 全为 0；
    /// 续帧的 RSV1 约束由接收状态机校验。所有校验必须早于 new byte[len] 以防 OOM。
    /// </remarks>
    private static void ValidateFrameHeader(Opcode opcode, Fin fin, Rsv rsv1, Rsv rsv2, Rsv rsv3,
        Mask mask, long len, int maxFrameLength)
    {
        if (maxFrameLength > 0 && len > maxFrameLength)
            throw new WebSocketException(CloseStatusCode.TooBig, $"帧长度 {len} 超过上限 {maxFrameLength}");

        bool isControl = opcode is Opcode.Close or Opcode.Ping or Opcode.Pong;
        if (isControl)
        {
            if (len > 125)
                throw new WebSocketException(CloseStatusCode.ProtocolError, $"控制帧载荷 {len} 字节超过 125");
            if (fin != Fin.Final)
                throw new WebSocketException(CloseStatusCode.ProtocolError, "控制帧不允许分片");
        }

        // 放在长度校验之后，避免超长畸形帧被提前判成 1002 而丢失 1009 语义（P1-3）
        if (rsv2 != Rsv.Off || rsv3 != Rsv.Off || mask == Mask.On || (isControl && rsv1 == Rsv.On))
            throw new WebSocketException(CloseStatusCode.ProtocolError,
                "非法帧头：RSV2/RSV3 必须为 0，服务端帧不允许掩码，控制帧 RSV1 必须为 0");
    }

    /// <summary>精确读满 count 字节，读不到足够字节即抛 IOException。</summary>
    /// <param name="stream">输入流。</param>
    /// <param name="buf">目标缓冲。</param>
    /// <param name="count">需要读取的字节数。</param>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>
    /// 分支：预读缓冲命中时走同步 fast path，避开 Task&lt;int&gt; 分配与 async 状态机；
    /// 缓冲不足时把剩余字节交给 ReadRestAsync 异步补齐。
    /// </remarks>
    private static async Task ReadExactAsync(Stream stream, byte[] buf, int count, CancellationToken ct)
    {
        if (stream is BufferedReadStream buffered)
        {
            int syncOff = 0;
            while (syncOff < count)
            {
                ct.ThrowIfCancellationRequested();
                if (!buffered.TryRead(buf, syncOff, count - syncOff, out int sn)) break;
                if (sn == 0) throw new IOException("读取 WebSocket 数据时连接被关闭");
                syncOff += sn;
            }
            if (syncOff == count) return;
            // 未读满：buf 前缀已写入，off 从 syncOff 继续
            await ReadRestAsync(buffered, buf, syncOff, count, ct).ConfigureAwait(false);
            return;
        }

        int off = 0;
        while (off < count)
        {
            ct.ThrowIfCancellationRequested();
            int n = await stream.ReadAsync(buf, off, count - off, ct).ConfigureAwait(false);
            if (n == 0) throw new IOException("读取 WebSocket 数据时连接被关闭");
            off += n;
        }
    }

    /// <summary>从 off 开始异步补齐剩余字节。</summary>
    /// <param name="stream">输入流。</param>
    /// <param name="buf">目标缓冲。</param>
    /// <param name="off">已读取的起始偏移。</param>
    /// <param name="count">目标总字节数。</param>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>业务规则：每轮先检查取消，避免 net472 上 ReadAsync 不响应 ct 时仍继续发起读。</remarks>
    private static async Task ReadRestAsync(Stream stream, byte[] buf, int off, int count, CancellationToken ct)
    {
        while (off < count)
        {
            ct.ThrowIfCancellationRequested();
            int n = await stream.ReadAsync(buf, off, count - off, ct).ConfigureAwait(false);
            if (n == 0) throw new IOException("读取 WebSocket 数据时连接被关闭");
            off += n;
        }
    }
}
