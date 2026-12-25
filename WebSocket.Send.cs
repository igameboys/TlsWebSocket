using System.IO.Compression;
using System.Security.Cryptography;

namespace TlsWebSocket;

/// <summary>发送部分：文本/二进制/控制帧序列化、出站压缩与串行写 IO。</summary>
public sealed partial class WebSocket
{
    // ── 发送 ──
    public Task SendAsync(byte[] data, CancellationToken ct = default) =>
        SendDataAsync(Opcode.Text, data, "TEXT", ct);

    /// <summary>发送时对 Traffic 显示层指定标签（如 AUTH / SUB）。</summary>
    public Task SendAsync(byte[] data, string label, CancellationToken ct = default) =>
        SendDataAsync(Opcode.Text, data, label, ct);

    /// <summary>发送 UTF-8 文本帧；含非法代理对的字符串会被拒绝，避免静默替换成 U+FFFD。</summary>
    /// <param name="data">文本消息。</param>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>业务规则：WebSocket 文本帧必须是合法 UTF-8，因此使用开启异常回退的 StrictUtf8 编码。</remarks>
    public Task SendAsync(string data, CancellationToken ct = default)
    {
        if (data == null) throw new ArgumentNullException(nameof(data));
        byte[] bytes;
        try
        {
            bytes = StrictUtf8.GetBytes(data);
        }
        catch (EncoderFallbackException ex)
        {
            throw new ArgumentException("文本包含非法 UTF-16 代理对，无法编码为合法 UTF-8", nameof(data), ex);
        }
        return SendDataAsync(Opcode.Text, bytes, "TEXT", ct);
    }

    /// <summary>发送二进制消息（opcode = 0x2）。</summary>
    public Task SendBinaryAsync(byte[] data, CancellationToken ct = default) =>
        SendDataAsync(Opcode.Binary, data, "BINARY", ct);

    /// <summary>发送二进制消息，label 用于 Traffic 回调显示。</summary>
    public Task SendBinaryAsync(byte[] data, string label, CancellationToken ct = default) =>
        SendDataAsync(Opcode.Binary, data, label, ct);

    /// <summary>同步发送二进制消息。会阻塞调用线程。</summary>
    public void SendBinary(byte[] data, CancellationToken ct = default) =>
        SendBinaryAsync(data, ct).GetAwaiter().GetResult();

    /// <summary>同步发送二进制消息，label 用于 Traffic 回调显示。</summary>
    public void SendBinary(byte[] data, string label, CancellationToken ct = default) =>
        SendBinaryAsync(data, label, ct).GetAwaiter().GetResult();

    /// <summary>把应用数据封装成一个完整帧并写出。</summary>
    /// <param name="opcode">Text 或 Binary。</param>
    /// <param name="data">应用数据字节。</param>
    /// <param name="label">Traffic 回调显示用的标签（如 AUTH / SUB）。</param>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>
    /// 业务规则：仅在协商允许且达到 CompressThreshold 时尝试出站压缩，
    /// 若压缩后反而变大则退回明文；Traffic 始终回调压缩前的原文。
    /// </remarks>
    private async Task SendDataAsync(Opcode opcode, byte[] data, string label, CancellationToken ct)
    {
        if (data == null) throw new ArgumentNullException(nameof(data));
        EnsureOpen();

        // 出站压缩：协商结果允许（client_no_context_takeover + 15 位窗口）且开关打开时才做；
        // 压缩后反而变大（小消息 / 高熵数据）就退回明文
        byte[] payload = data;
        bool compressed = false;
        if (data.Length >= CompressThreshold && IsOutboundCompressionActive)
        {
            byte[] deflated = Deflate(data);
            if (deflated.Length < data.Length)
            {
                payload = deflated;
                compressed = true;
            }
        }

        var frame = opcode == Opcode.Binary
            ? WebSocketFrame.CreateBinary(payload, true, compressed)
            : WebSocketFrame.CreateText(payload, true, compressed);
        await WriteUserFrameAsync(frame, ct).ConfigureAwait(false);
        RaiseTraffic(">>>", label, data);     // 写成功后上报，Traffic 始终显示压缩前的原文
        Interlocked.Increment(ref _messagesSent);
    }

    /// <summary>
    /// permessage-deflate 压缩：raw deflate + 去掉尾部 <c>00 00 FF FF</c>（RFC 7692 §7.2.1）。
    /// BCL 的 <see cref="DeflateStream"/> 无法做 Z_SYNC_FLUSH，产出的是带 BFINAL 的完整流；
    /// 接收方补回 <c>00 00 FF FF</c> 后仍能正确解出（inflate 在 BFINAL 处结束、忽略尾部），
    /// 这也是必须要求 <c>client_no_context_takeover</c> 的原因——每条消息都用全新上下文。
    /// </summary>
    private static byte[] Deflate(byte[] data)
    {
        using var ms = new MemoryStream(data.Length / 2 + 64);
        using (var ds = new DeflateStream(ms, CompressionLevel.Optimal, true))
            ds.Write(data, 0, data.Length);

        byte[] raw = ms.ToArray();
        int len = raw.Length;
        if (len >= 4 && raw[len - 4] == 0 && raw[len - 3] == 0 && raw[len - 2] == 0xFF && raw[len - 1] == 0xFF)
            len -= 4;
        if (len == raw.Length) return raw;

        var trimmed = new byte[len];
        Buffer.BlockCopy(raw, 0, trimmed, 0, len);
        return trimmed;
    }

    /// <summary>发送 Ping 帧（客户端帧带掩码），对端应回 Pong。</summary>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>业务规则：Traffic 在写帧成功后上报，避免写失败时误报已发送。</remarks>
    private async Task PingAsync(CancellationToken ct = default)
    {
        EnsureOpen();
        await WriteUserFrameAsync(WebSocketFrame.CreatePing(true), ct).ConfigureAwait(false);
        RaiseTraffic(">>>", "PING", []);
    }

    /// <summary>写出用户帧（数据帧 / 用户主动 Ping）：等锁不限时，超时与取消由 SendTimeout/ct 控制。</summary>
    private Task<bool> WriteUserFrameAsync(WebSocketFrame frame, CancellationToken ct) =>
        WriteFrameCoreAsync(frame, ct, lockWaitMs: -1, armGuard: true, writeTimeoutMs: 0);

    /// <summary>写出控制帧（回 Pong / 回 Close / 主动 Close），受锁等待与写超时双重限制。</summary>
    /// <param name="frame">待发送的控制帧。</param>
    /// <param name="writeTimeoutMs">写 IO 超时上限（毫秒）。</param>
    /// <param name="lockWaitMs">等待发送锁上限（毫秒），0 表示拿不到就放弃，&lt;0 表示不限。</param>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>业务规则：控制帧属低频且不能拖慢收包或关闭收尾，因此不使用常驻守卫，也不无限等待发送锁。</remarks>
    private Task<bool> WriteControlFrameAsync(WebSocketFrame frame, int writeTimeoutMs,
        int lockWaitMs, CancellationToken ct = default) =>
        WriteFrameCoreAsync(frame, ct, lockWaitMs, armGuard: false, writeTimeoutMs);

    /// <summary>所有出站帧的统一写入口：序列化在锁外完成，临界区里只有一次受守卫保护的写 IO。</summary>
    /// <param name="frame">待发送帧。</param>
    /// <param name="ct">取消令牌。</param>
    /// <param name="lockWaitMs">等锁上限（毫秒），&lt;0 不限，0 立即尝试，&gt;0 最多等待该时长。</param>
    /// <param name="armGuard">是否使用常驻 _sendGuard（用户帧）；控制帧用局部临时守卫。</param>
    /// <param name="writeTimeoutMs">写 IO 超时上限（毫秒），仅用于非守卫路径。</param>
    /// <remarks>业务规则：WebSocket 是一条字节流，必须串行写，否则帧字节交错会损坏 TLS 记录层（P0-1）。</remarks>
    private async Task<bool> WriteFrameCoreAsync(WebSocketFrame frame, CancellationToken ct,
        int lockWaitMs, bool armGuard, int writeTimeoutMs)
    {
        byte[] bytes = frame.ToArray();          // 纯计算，不触碰共享状态，放锁外可缩短临界区

        bool acquired;
        if (lockWaitMs < 0)
        {
            await _sendLock.WaitAsync(ct).ConfigureAwait(false);
            acquired = true;
        }
        else
        {
            acquired = await _sendLock.WaitAsync(lockWaitMs, ct).ConfigureAwait(false);
        }
        if (!acquired) return false;

        try
        {
            // 拿到锁后再取流：等待期间可能已被 CloseAsync/Dispose 释放（P0-2）
            var s = _tls ?? throw new InvalidOperationException("连接已关闭");
            // 守卫必须在拿到锁之后才启动：避免把并发发送的排队时间算进超时，
            // 也避免排队线程超时后触发 AbortSocket 切断正在写的大帧。
            return await WriteFrameLockedAsync(s, bytes, ct, armGuard, writeTimeoutMs).ConfigureAwait(false);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    /// <summary>持锁执行写 IO：武装守卫、写字节、按守卫类型决定是否做中断异常转换。</summary>
    /// <param name="s">传输流。</param>
    /// <param name="bytes">已序列化并掩码的帧字节。</param>
    /// <param name="ct">取消令牌。</param>
    /// <param name="useSendGuard">true 使用常驻 _sendGuard，false 新建局部守卫。</param>
    /// <param name="writeTimeoutMs">非守卫路径的写超时（毫秒）。</param>
    private async Task<bool> WriteFrameLockedAsync(Stream s, byte[] bytes, CancellationToken ct,
        bool useSendGuard, int writeTimeoutMs)
    {
        // 外部发送复用常驻 _sendGuard 避免热路径分配；控制帧/关闭帧属低频路径，
        // 用局部守卫即可，从而让它们也拥有「超时/取消 → AbortSocket 打断阻塞写」的能力。
        var guard = useSendGuard ? _sendGuard : new IoGuard(this);
        int timeout = useSendGuard ? SendTimeout : writeTimeoutMs;
        guard.Enter(ct, timeout);
        try
        {
            await WriteRawAsync(s, bytes, ct).ConfigureAwait(false);
            Interlocked.Increment(ref _framesSent);
            Interlocked.Add(ref _bytesSent, bytes.Length);
            return true;
        }
        catch (Exception) when (useSendGuard)
        {
            ThrowIoInterrupted(isReceive: false, SendTimeout, ct, _sendGuard);
            throw;
        }
        finally
        {
            guard.Leave();
            if (!useSendGuard) guard.Dispose();
        }
    }

    /// <summary>写出并刷新一个完整帧的字节。</summary>
    /// <param name="s">传输流。</param>
    /// <param name="bytes">已序列化并掩码的帧字节。</param>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>
    /// 分支：net472 上 BouncyCastle 的 TlsStream 只实现同步 Read/Write，且 BeginWrite
    /// 与挂起的 ReadAsync 共用 async-active 信号量，直接 WriteAsync 会卡到对端断开，故放线程池绕开；
    /// netstandard2.0（.NET Core 及以后）无此限制，直接异步写，省一次线程池调度与 Task 分配。
    /// 两种情况对已启动的阻塞写都由 IoGuard 的 AbortSocket 打断，ct 不直接中断同步写。
    /// </remarks>
#if NET472
    private static async Task WriteRawAsync(Stream s, byte[] bytes, CancellationToken ct)
    {
        await Task.Run(() =>
        {
            s.Write(bytes, 0, bytes.Length);
            s.Flush();
        }, ct).ConfigureAwait(false);
    }
#else
    private static async Task WriteRawAsync(Stream s, byte[] bytes, CancellationToken ct)
    {
        await s.WriteAsync(bytes, 0, bytes.Length, ct).ConfigureAwait(false);
        await s.FlushAsync(ct).ConfigureAwait(false);
    }
#endif
}
