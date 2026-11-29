using TlsWebSocket.Net;

namespace TlsWebSocket;

/// <summary>
/// WebSocket 帧：负责帧的序列化(ToArray)和解析(ReadFrame)。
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

    internal Fin Fin => _fin;
    internal Opcode Opcode => _opcode;
    internal bool IsCompressed => _rsv1 == Rsv.On;
    internal bool IsFinal => _fin == Fin.Final;
    internal bool IsControl => _opcode is Opcode.Close or Opcode.Ping or Opcode.Pong;
    internal PayloadData PayloadData => _payload;

    internal static WebSocketFrame CreateText(byte[] data, bool mask, bool compressed = false) =>
        new(Fin.Final, Opcode.Text, data, compressed, mask);

    internal static WebSocketFrame CreateBinary(byte[] data, bool mask, bool compressed = false) =>
        new(Fin.Final, Opcode.Binary, data, compressed, mask);

    internal static WebSocketFrame CreatePing(bool mask) =>
        new(Fin.Final, Opcode.Ping, [], false, mask);

    internal static WebSocketFrame CreatePong(byte[] data) =>
        new(Fin.Final, Opcode.Pong, data, false, true);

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

        long len = scratch[1] & 0x7F;
        if (len == 126)
        {
            await ReadExactAsync(stream, scratch, 2, ct).ConfigureAwait(false);
            len = BinaryUtil.ReadUInt16BE(scratch);
        }
        else if (len == 127)
        {
            await ReadExactAsync(stream, scratch, 8, ct).ConfigureAwait(false);
            ulong raw = BinaryUtil.ReadUInt64BE(scratch);
            // RFC 6455 5.2：64 位长度的最高位必须为 0。为 1 说明对端在发垃圾
            // （典型场景是流被错位解析），不能当作无符号长度硬转成 long
            if ((raw & 0x8000_0000_0000_0000UL) != 0)
                throw new WebSocketException(CloseStatusCode.ProtocolError, "帧长度最高位必须为 0（RFC 6455 5.2）");
            if (raw > int.MaxValue)
                throw new WebSocketException(CloseStatusCode.TooBig, $"帧长度 {raw} 超过可处理上限");
            len = (long)raw;
        }

        // RFC 6455 5.5：控制帧载荷 ≤125 字节且不可分片
        bool isControl = opcode is Opcode.Close or Opcode.Ping or Opcode.Pong;
        if (isControl)
        {
            if (len > 125)
                throw new WebSocketException(CloseStatusCode.ProtocolError, $"控制帧载荷 {len} 字节超过 125");
            if (fin != Fin.Final)
                throw new WebSocketException(CloseStatusCode.ProtocolError, "控制帧不允许分片");
        }

        // 上限校验必须早于 new byte[len]：否则 len 很大时会抛 OutOfMemory/Overflow
        if (maxFrameLength > 0 && len > maxFrameLength)
            throw new WebSocketException(CloseStatusCode.TooBig, $"帧长度 {len} 超过上限 {maxFrameLength}");

        // 放在长度校验之后，避免超长畸形帧被提前判成 1002 而丢失 1009 语义（P1-3）
        if (rsv2 != Rsv.Off || rsv3 != Rsv.Off || mask == Mask.On)
            throw new WebSocketException(CloseStatusCode.ProtocolError,
                "非法帧头：RSV2/RSV3 必须为 0，服务端帧不允许掩码");

        byte[] payload = new byte[len];
        if (len > 0) await ReadExactAsync(stream, payload, payload.Length, ct).ConfigureAwait(false);
        return (opcode, fin == Fin.Final, rsv1 == Rsv.On, payload);
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buf, int count, CancellationToken ct)
    {
        // 同步 fast path：预读缓冲命中时直接拷贝，完全避开 Task<int> 分配与 async 状态机。
        // 只有缓冲耗尽、需要底层 IO 时才进入下面的异步循环。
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
            // 未读满：把剩余部分交给异步循环，buf 前缀已写入，off 从 syncOff 继续
            // 用局部函数承载剩余读取，避免为「已同步完成」的分支单独分配状态机
            await ReadRestAsync(buffered, buf, syncOff, count, ct).ConfigureAwait(false);
            return;
        }

        int off = 0;
        while (off < count)
        {
            int n = await stream.ReadAsync(buf, off, count - off, ct).ConfigureAwait(false);
            if (n == 0) throw new IOException("读取 WebSocket 数据时连接被关闭");
            off += n;
        }
    }

    private static async Task ReadRestAsync(Stream stream, byte[] buf, int off, int count, CancellationToken ct)
    {
        while (off < count)
        {
            int n = await stream.ReadAsync(buf, off, count - off, ct).ConfigureAwait(false);
            if (n == 0) throw new IOException("读取 WebSocket 数据时连接被关闭");
            off += n;
        }
    }
}
