using System.IO.Compression;
using System.Security.Cryptography;
using TlsWebSocket.Net;

namespace TlsWebSocket;

/// <summary>接收部分：帧读取、分片重组、permessage-deflate 解压与接收循环。</summary>
public sealed partial class WebSocket
{
    /// <summary>
    /// 一次 IO 被打断后的统一收尾：释放传输层、通知 OnClose，并抛出与原因匹配的异常。
    /// 只有超时或取消才会调用；其他异常保持原样由调用方处理。
    /// </summary>
    private void ThrowIoInterrupted(bool isReceive, int timeoutMs, CancellationToken ct, IoGuard guard)
    {
        bool canceled = guard.IsCanceled(ct);
        bool timedOut = !canceled && guard.IsTimedOut();
        string what = isReceive ? "接收" : "发送";
        if (canceled || timedOut)
        {
            TearDown();
            ResetFragments();
            NotifyClose((ushort)CloseStatusCode.Abnormal,
                timedOut ? $"{what}超时" : $"{what}被取消", false);
            if (timedOut) throw new TimeoutException($"{what}超时（{timeoutMs} ms），连接已关闭");
            throw new OperationCanceledException(ct);
        }
    }
    // 解压输出的中转缓冲：单接收者独占（与 _fragments 同样的线程模型），跨消息复用。
    // .NET Framework 的 Stream.CopyTo 每次调用都 new byte[81920]，压缩行情下是主要 Gen0 分配源；
    // 这里改用 Read 循环 + 复用缓冲，微基准 3 万次实测 100ms/GC0=429 → 49ms/GC0=43。
    private readonly byte[] _inflateBuffer = new byte[16 * 1024];

    // 帧头/扩展长度解析的 scratch（至少 8 字节），跨帧复用，消除每帧 new byte[2]/[8]（P2）
    private readonly byte[] _frameScratch = new byte[8];
    // ── 接收 ──
    // 分片重组缓冲：跨消息复用（SetLength(0) 保留容量），不随每帧重新分配。
    // 用可重入的 Monitor 保护：接收线程在 _receiveLock 内调用这些方法，
    // CloseAsync/Dispose/发送失败路径则可能并发清理，必须串行化对 MemoryStream 的访问。
    private readonly object _fragmentsLock = new();
    private readonly MemoryStream _fragments = new();
    private bool _fragmentsCompressed;
    private bool _fragmentsText;
    private bool _fragmenting;   // 是否处于一条未完成的分片消息中（P1-3）

    /// <summary>判断当前是否存在未完成的分片消息。</summary>
    private bool HasFragment()
    {
        lock (_fragmentsLock) return _fragmenting;
    }

    /// <summary>开始一条分片消息：重置缓冲并记录本条消息的属性。</summary>
    private void BeginFragment(bool compressed, bool isText, byte[] payload)
    {
        lock (_fragmentsLock)
        {
            _fragments.SetLength(0);
            _fragmentsCompressed = compressed;
            _fragmentsText = isText;
            _fragmenting = true;
            AppendFragmentCore(payload);
        }
    }

    /// <summary>写入分片并检查消息总长上限；违约抛 1009 而不是把内存攒爆（P1-6）。</summary>
    private void AppendFragment(byte[] payload)
    {
        lock (_fragmentsLock) AppendFragmentCore(payload);
    }

    /// <summary>在 _fragmentsLock 内追加分片并检查消息总长上限。</summary>
    /// <param name="payload">分片载荷。</param>
    /// <remarks>业务规则：超过 MaxMessageLength 时先清空重组缓冲再抛 1009，避免超限数据留在对象上。</remarks>
    private void AppendFragmentCore(byte[] payload)
    {
        if (MaxMessageLength > 0 && _fragments.Length + payload.Length > MaxMessageLength)
        {
            ResetFragmentsCore();     // 丢掉半条消息，别把超限缓冲留在对象上
            throw new WebSocketException(CloseStatusCode.TooBig,
                $"分片消息总长超过上限 {MaxMessageLength} 字节");
        }
        _fragments.Write(payload, 0, payload.Length);
    }

    /// <summary>结束一条分片消息：返回重组（必要时解压）后的完整消息，并重置分片状态。</summary>
    private byte[] EndFragment(out bool isText)
    {
        lock (_fragmentsLock)
        {
            int len = (int)_fragments.Length;
            // 压缩分片：把当前缓冲直接作为视图喂给解压器，省掉一次 ToArray 拷贝
            byte[] whole = _fragmentsCompressed
                ? Inflate(_fragments.GetBuffer(), len)
                : _fragments.ToArray();
            isText = _fragmentsText;
            ResetFragmentsCore();
            return whole;
        }
    }

    /// <summary>丢弃未完成的分片，并在缓冲异常膨胀后归还内存。</summary>
    private void ResetFragments()
    {
        lock (_fragmentsLock) ResetFragmentsCore();
    }

    /// <summary>在 _fragmentsLock 内丢弃未完成分片；容量超过 1MB 时归还底层数组。</summary>
    private void ResetFragmentsCore()
    {
        _fragments.SetLength(0);
        _fragmenting = false;
        if (_fragments.Capacity > 1 << 20) _fragments.Capacity = 0;
    }

    /// <summary>
    /// 接收一条完整消息（自动处理分片、ping/pong、解压、关闭帧）。
    /// 返回 null 表示服务器关闭了连接。由调用方决定循环节奏（便于做空闲超时/重连）。
    /// </summary>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>业务规则：整个接收状态机由 _receiveLock 串行化，避免并发接收踩踏复用的 scratch 与重组缓冲。</remarks>
    public async Task<byte[]?> ReceiveAsync(CancellationToken ct = default)
    {
        EnsureOpen();
        await _receiveLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _recvGuard.Enter(ct, ReceiveTimeout);
            try
            {
                while (State == WebSocketState.Open)
                {
                    var (opcode, isFinal, compressed, payload) = await ReadFrameAsync(ct).ConfigureAwait(false);
                    var (completed, message) = await DispatchFrameAsync(opcode, isFinal, compressed, payload)
                        .ConfigureAwait(false);
                    if (completed) return message;
                }
                return null;
            }
            catch (Exception ex)
            {
                await HandleReceiveFailureAsync(ex, ct).ConfigureAwait(false);
                throw;
            }
            finally
            {
                _recvGuard.Leave();
            }
        }
        finally
        {
            _receiveLock.Release();
        }
    }

    /// <summary>按操作码分发一个已读出的帧。</summary>
    /// <param name="opcode">操作码。</param>
    /// <param name="isFinal">FIN 标志。</param>
    /// <param name="compressed">RSV1 压缩位。</param>
    /// <param name="payload">帧载荷。</param>
    /// <returns>(completed, message)：completed=true 表示本次接收应结束，message 为消息或对端关闭时的 null。</returns>
    private async Task<(bool Completed, byte[]? Message)> DispatchFrameAsync(
        Opcode opcode, bool isFinal, bool compressed, byte[] payload)
    {
        switch (opcode)
        {
            case Opcode.Text:
            case Opcode.Binary:
                return HandleDataFrame(opcode, isFinal, compressed, payload);
            case Opcode.Cont:
                return HandleContinuationFrame(isFinal, compressed, payload);
            case Opcode.Ping:
                await HandlePingFrameAsync(payload).ConfigureAwait(false);
                return (false, null);
            case Opcode.Pong:
                RaiseTraffic("<<<", "PONG", payload, inReceive: true);
                return (false, null);
            case Opcode.Close:
                await HandleCloseFrameAsync(payload).ConfigureAwait(false);
                return (true, null);
            default:
                throw new WebSocketException(CloseStatusCode.ProtocolError, $"保留或未知的操作码：0x{(int)opcode:X}");
        }
    }

    /// <summary>处理文本/二进制数据帧：完整帧直接交付，非 FIN 帧写入分片重组缓冲。</summary>
    /// <param name="opcode">Text 或 Binary。</param>
    /// <param name="isFinal">FIN 标志。</param>
    /// <param name="compressed">RSV1 压缩位，仅对首帧生效。</param>
    /// <param name="payload">帧载荷。</param>
    /// <remarks>业务规则：新的数据帧打断了未完成的分片消息按 1002 处理（P1-3）；压缩消息必须整条重组后再解压（P0-5）。</remarks>
    private (bool Completed, byte[]? Message) HandleDataFrame(
        Opcode opcode, bool isFinal, bool compressed, byte[] payload)
    {
        if (HasFragment())
            throw new WebSocketException(CloseStatusCode.ProtocolError, "新的数据帧打断了未完成的分片消息");
        if (isFinal)
        {
            // 未压缩帧直接返回解析器给的数组，零拷贝；压缩帧才解压
            byte[] msg = compressed ? Inflate(payload, payload.Length) : payload;
            return (true, DeliverMessage(msg, opcode == Opcode.Text));
        }
        BeginFragment(compressed, opcode == Opcode.Text, payload);
        return (false, null);
    }

    /// <summary>处理续帧：累积载荷，FIN=1 时重组整条消息并交付。</summary>
    /// <param name="isFinal">FIN 标志。</param>
    /// <param name="compressed">续帧的 RSV1 位，必须为 0。</param>
    /// <param name="payload">续帧载荷。</param>
    /// <remarks>业务规则：RFC 6455 §5.2 要求续帧 RSV1 必须为 0，且不能在没有起始数据帧时出现。</remarks>
    private (bool Completed, byte[]? Message) HandleContinuationFrame(bool isFinal, bool compressed, byte[] payload)
    {
        if (!HasFragment())
            throw new WebSocketException(CloseStatusCode.ProtocolError, "收到续帧但没有起始的分片消息");
        if (compressed)
            throw new WebSocketException(CloseStatusCode.ProtocolError, "续帧 RSV1 必须为 0");
        AppendFragment(payload);
        if (!isFinal) return (false, null);
        byte[] whole = EndFragment(out bool isText);
        return (true, DeliverMessage(whole, isText));
    }

    /// <summary>触发流量与消息回调并累加接收消息数。</summary>
    /// <param name="msg">已解压/重组的应用数据。</param>
    /// <param name="isText">是否为文本消息。</param>
    private byte[] DeliverMessage(byte[] msg, bool isText)
    {
        RaiseTraffic("<<<", "DATA", msg, inReceive: true);
        RaiseMessage(msg, isText);
        Interlocked.Increment(ref _messagesReceived);
        return msg;
    }

    /// <summary>收到 Ping 后回 Pong；发送锁繁忙或写超时则放弃，绝不阻塞收包线程。</summary>
    /// <param name="payload">Ping 携带的回显数据。</param>
    private async Task HandlePingFrameAsync(byte[] payload)
    {
        RaiseTraffic("<<<", "PING", payload, inReceive: true);
        await WriteControlFrameAsync(WebSocketFrame.CreatePong(payload), ControlFrameTimeout,
            ControlFrameTimeout).ConfigureAwait(false);
    }

    /// <summary>解析对端 Close 帧、回 Close 帧并释放传输层、通知本地关闭。</summary>
    /// <param name="payload">Close 帧载荷。</param>
    private async Task HandleCloseFrameAsync(byte[] payload)
    {
        RaiseTraffic("<<<", "CLOSE", payload, inReceive: true);
        ParseCloseFrame(payload, out ushort code, out string reason);
        State = WebSocketState.Closed;
        // 回 Close 帧时流还在；回完立刻释放传输层，不留半开的 socket 给对端
        await TrySendCloseFrameAsync(code).ConfigureAwait(false);
        TearDown();
        ResetFragments();
        NotifyClose(code, reason, true);
    }

    /// <summary>解析 Close 帧的状态码与原因文本。</summary>
    /// <param name="payload">Close 帧载荷。</param>
    /// <param name="code">输出状态码；无状态码时为 1005(NoStatus)。</param>
    /// <param name="reason">输出原因文本。</param>
    /// <remarks>
    /// 业务规则：载荷长度不能为 1；状态码必须符合 RFC 6455 §7.4；
    /// 原因必须是严格 UTF-8（非法字节按 1007 断开）。
    /// </remarks>
    private static void ParseCloseFrame(byte[] payload, out ushort code, out string reason)
    {
        if (payload.Length == 1)
            throw new WebSocketException(CloseStatusCode.ProtocolError, "Close 帧载荷不能只有 1 字节");
        code = payload.Length >= 2 ? BinaryUtil.ReadUInt16BE(payload) : (ushort)CloseStatusCode.NoStatus;
        if (!IsValidCloseCode(code))
            throw new WebSocketException(CloseStatusCode.ProtocolError, $"非法的 Close 状态码：{code}");
        try
        {
            reason = payload.Length > 2
                ? StrictUtf8.GetString(payload, 2, payload.Length - 2)
                : "";
        }
        catch (DecoderFallbackException)
        {
            throw new WebSocketException(CloseStatusCode.InvalidData, "Close 帧原因不是合法 UTF-8");
        }
    }

    /// <summary>接收异常收尾：先转换超时/取消，再清理连接并通知 OnClose。</summary>
    /// <param name="ex">捕获的异常。</param>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>
    /// 业务规则：超时/取消由 ThrowIoInterrupted 完成收尾并直接抛出；
    /// 其余终止性异常（1002/1007/1009 等）必须在这里收尾，否则直接调用 ReceiveAsync 的对象会停在 Open；
    /// 本地主动关闭（CloseAsync/Dispose）不在此通知，由发起方用真实 code/reason 通知。
    /// </remarks>
    private async Task HandleReceiveFailureAsync(Exception ex, CancellationToken ct)
    {
        ThrowIoInterrupted(isReceive: true, ReceiveTimeout, ct, _recvGuard);
        if (Volatile.Read(ref _closeIntent) != 0) return;

        var code = (ex as WebSocketException)?.Code ?? CloseStatusCode.Abnormal;
        // 尽力让对端看到关闭原因；1006 等保留码不能出现在帧里
        if (IsValidCloseCode((ushort)code))
            await TrySendCloseFrameAsync((ushort)code).ConfigureAwait(false);
        TearDown();
        ResetFragments();
        NotifyClose((ushort)code, ex.Message, false);
    }

    /// <summary>持续接收，触发 OnMessage / OnClose，直到服务器关闭或取消。</summary>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>
    /// 业务规则：读阶段取消由 ReceiveAsync 的 IO 守卫关 socket 并通知关闭，此后连接不可复用；
    /// 若取消发生在等待接收锁阶段（尚未开始读），连接未受损，仅向上重抛 OperationCanceledException。
    /// </remarks>
    public async Task ReceiveLoopAsync(CancellationToken ct = default)
    {
        try
        {
            while (!ct.IsCancellationRequested && IsOpen)
                await ReceiveAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // 读阶段取消已由 ReceiveAsync 的 IO 守卫完成 TearDown + NotifyClose；
            // 等接收锁阶段取消则连接未受损。两种情况都不应把取消当成故障上报 OnError。
            throw;
        }
        catch (Exception ex)
        {
            if (Volatile.Read(ref _closeIntent) != 0)
            {
                // CloseAsync/Dispose 关掉 socket 会让阻塞中的读抛异常——这是预期收尾路径，
                // 不能报成故障，也不该把异常抛给等待接收循环的调用方（P1-8）。
                // 使用关闭发起方预先写入的参数，避免与 CloseAsync/Dispose 的通知竞态（H3）。
                TearDown();
                ResetFragments();
                NotifyClose(_localCloseCode, _localCloseReason, _localCloseWasClean);
                return;
            }

            TearDown();
            ResetFragments();
            RaiseError(ex);
            // 解压失败等协议错误要带回真实关闭码（1007），而不是一律 1006
            var code = (ex as WebSocketException)?.Code ?? CloseStatusCode.Abnormal;
            NotifyClose((ushort)code, ex.Message, false);
            throw;
        }
    }

    /// <summary>读一个帧，返回拆好的字段；解压不在这里做，交由 ReceiveAsync 按「消息」处理。</summary>
    private async Task<(Opcode Opcode, bool IsFinal, bool Compressed, byte[] Payload)> ReadFrameAsync(CancellationToken ct)
    {
        var s = _tls ?? throw new InvalidOperationException("尚未连接");
        // 常驻预读缓冲：内部命中时 ReadAsync 同步完成，底层 IO 只在缓冲耗尽时发生。
        // 握手粘连字节已在构造时注入，无需再逐帧切换流。
        Stream source = _buffered ?? s;

        var frame = await WebSocketFrame.ReadFrameAsync(source, _frameScratch, MaxFrameLength, ct).ConfigureAwait(false);

        Interlocked.Increment(ref _framesReceived);
        Interlocked.Add(ref _bytesReceived, frame.Payload.Length + FrameHeaderLength(frame.Payload.Length));

        // 没协商 permessage-deflate 却收到 rsv1=1，属于协议错误，不能硬解压
        if (frame.Compressed && Compression != CompressionMethod.Deflate)
            throw new WebSocketException(CloseStatusCode.ProtocolError, "收到 rsv1=1 的帧，但未协商 permessage-deflate");

        // 数据帧的 Traffic 在 ReceiveAsync 解压/重组完成后再上报：
        // 帧载荷是 permessage-deflate 压缩字节，直接显示只会得到一堆乱码（P1-12）。
        return frame;
    }

    private static readonly byte[] DeflateTail = { 0x00, 0x00, 0xFF, 0xFF };

    /// <summary>服务端帧不带掩码，帧头就是 2 字节 + 扩展长度（126→2 字节，127→8 字节）。</summary>
    private static int FrameHeaderLength(int payloadLen) =>
        2 + (payloadLen < 126 ? 0 : payloadLen <= 0xFFFF ? 2 : 8);

    /// <summary>
    /// permessage-deflate 解压：输入是「整条消息」的压缩字节，补回 00 00 FF FF 后用 raw deflate 还原。
    /// srcLen 可以小于 src.Length（分片缓冲的 GetBuffer() 比有效数据长），从而不做任何输入拷贝。
    /// </summary>
    private byte[] Inflate(byte[] src, int srcLen)
    {
        using var input = new ConcatStream(src, srcLen, DeflateTail);
        using var dec = new DeflateStream(input, CompressionMode.Decompress);
        // 解压输出按 MaxMessageLength 设硬上限（<=0 不限）；用复用缓冲的 Read 循环替代
        // CopyTo（后者每次 new byte[81920]），未压缩消息完全不走这里（P0-2）
        long maxOut = MaxMessageLength > 0 ? MaxMessageLength : long.MaxValue;
        using var outMs = new LimitedMemoryStream(EstimateCapacity(srcLen, maxOut), maxOut);
        try
        {
            int n;
            while ((n = dec.Read(_inflateBuffer, 0, _inflateBuffer.Length)) > 0)
                outMs.Write(_inflateBuffer, 0, n);
        }
        catch (WebSocketException)
        {
            // 超限的 TooBig(1009) 不能被降级成 InvalidData(1007)
            throw;
        }
        catch (Exception ex)
        {
            // 绝不吞异常返回半截数据：宁可断开也不能把损坏的行情喂给上层（P0-5）
            throw new WebSocketException(CloseStatusCode.InvalidData, $"permessage-deflate 解压失败：{ex.Message}");
        }
        return outMs.ToArray();
    }

    /// <summary>按经验压缩比预分配输出缓冲，减少 MemoryStream 扩容带来的多次整包拷贝。</summary>
    /// <param name="compressedLen">压缩后字节数。</param>
    /// <param name="maxOut">解压输出硬上限（字节）。</param>
    /// <returns>预分配容量，不超过 maxOut。</returns>
    /// <remarks>业务规则：预估容量受 MaxMessageLength 约束，避免压缩后较大的畸形帧触发内存放大。</remarks>
    private static int EstimateCapacity(int compressedLen, long maxOut)
    {
        long estimate = (long)compressedLen * 4;
        if (estimate < 256) estimate = 256;
        if (estimate > 1 << 21) estimate = 1 << 21;   // 上限 2MB，避免预留过大缓冲
        return (int)Math.Min(estimate, maxOut);
    }
}
