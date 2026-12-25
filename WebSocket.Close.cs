using System.Net;
using System.Net.Sockets;
using TlsWebSocket.Net;

namespace TlsWebSocket;

/// <summary>关闭与释放部分：Close 握手、传输层清理与资源释放。</summary>
public sealed partial class WebSocket
{
    /// <summary>释放传输层资源（幂等，不抛异常）。必须先关 socket 再关 TLS 协议对象。</summary>
    private void TearDown()
    {
        var tls = _tls;
        // 复用 AbortSocket 的关闭顺序：先关底层 socket，再关 BC 协议对象与 TLS 流。
        // 若颠倒顺序，BC 的 Close() 会在半开连接上写 alert 阻塞，导致 TearDown 卡死、OnClose 永不触发。
        AbortSocket();

        _tls = null;
        _tlsProtocol = null;
        _tcp = null;
        _buffered = null;
        // 外部流：Connect 之前 _tls 还没接管它，这里兜底释放，避免 CreateFromStream 后直接 Dispose 泄漏
        if (_externalStream != null && !ReferenceEquals(tls, _externalStream))
        {
            try { _externalStream.Dispose(); } catch { /* 忽略 */ }
        }
    }

    /// <summary>尽力回一个 Close 帧，不等待发送锁，避免拖慢异常收尾。</summary>
    /// <param name="code">关闭状态码（须为 RFC 6455 允许出现在帧中的合法码）。</param>
    /// <remarks>业务规则：关闭帧是尽力而为；业务发送占用锁时立即放弃，写超时取 ControlFrameTimeout。</remarks>
    private async Task TrySendCloseFrameAsync(ushort code)
    {
        try
        {
            await WriteControlFrameAsync(WebSocketFrame.CreateClose(code, ""), ControlFrameTimeout, lockWaitMs: 0)
                .ConfigureAwait(false);
        }
        catch { /* 忽略：关闭帧是尽力而为，失败不应阻断收尾 */ }
    }

    // ── 关闭 ──

    /// <summary>主动关闭连接：写 Close 帧、按需等对端回 Close、释放传输层并通知 OnClose。</summary>
    /// <param name="code">关闭状态码，必须符合 RFC 6455 §7.4。</param>
    /// <param name="reason">关闭原因，UTF-8 编码不超过 123 字节。</param>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>
    /// 业务规则：写帧与等对端 Close 共用 CloseTimeout 总预算，避免两阶段各自超时导致总耗时翻倍；
    /// 只有 Close 帧确实写出且未被取消时，OnClose 的 wasClean 才为 true。
    /// </remarks>
    public async Task CloseAsync(CloseStatusCode code = CloseStatusCode.Normal, string reason = "", CancellationToken ct = default)
    {
        if (State == WebSocketState.Closed) return;
        ValidateCloseArguments(code, reason);

        // 在入口处捕获接收回调标记：await 之后 continuation 会换线程，那时再查就晚了
        bool fromReceiveCallback = _inReceiveCallback;
        long deadline = CloseTimeout > 0 ? NowMs() + CloseTimeout : long.MaxValue;

        try
        {
            MarkLocalCloseIntent(code, reason);
            bool frameSent = await SendCloseFrameWithinBudgetAsync(code, reason, ct, deadline).ConfigureAwait(false);
            _localCloseWasClean = frameSent;

            // 等对端回 Close 再释放 socket，否则对端常因 RST 读不到关闭帧，把这侧记成异常断开
            if (WaitForPeerClose && !fromReceiveCallback)
                await WaitPeerCloseAsync(deadline).ConfigureAwait(false);
        }
        finally
        {
            TearDown();     // 无论 Close 帧是否写出，TLS 流与 socket 都必须释放（P0-2）
            ResetFragments();
            // 本地关闭同样要通知订阅方，否则依赖 OnClose 做清理的调用方永远等不到（P1-8）
            NotifyClose(_localCloseCode, _localCloseReason, _localCloseWasClean);
        }
    }

    /// <summary>校验主动关闭参数是否符合 RFC 6455 §7.4 与控制帧长度约束。</summary>
    /// <param name="code">关闭状态码。</param>
    /// <param name="reason">关闭原因文本。</param>
    /// <remarks>业务规则：1004/1005/1006/1015 等保留码不得出现在帧中；原因 UTF-8 最多 123 字节。</remarks>
    private static void ValidateCloseArguments(CloseStatusCode code, string reason)
    {
        if (!IsValidCloseCode((ushort)code))
            throw new ArgumentOutOfRangeException(nameof(code), code,
                "关闭码必须是 1000-1003、1007-1014 或 3000-4999（1004/1005/1006/1015 为保留码）");
        if (reason == null) throw new ArgumentNullException(nameof(reason));
        int reasonBytes = Encoding.UTF8.GetByteCount(reason);
        if (reasonBytes > 123)
            throw new ArgumentException($"关闭原因最多 123 字节（UTF-8），当前 {reasonBytes} 字节", nameof(reason));
    }

    /// <summary>记录本地关闭参数并声明关闭意图，先于关 socket 写入供接收侧统一读取。</summary>
    /// <param name="code">关闭状态码。</param>
    /// <param name="reason">关闭原因。</param>
    /// <remarks>业务规则：先写参数再用 Interlocked.Exchange 发布 _closeIntent，保证接收侧读到一致的一组值。</remarks>
    private void MarkLocalCloseIntent(CloseStatusCode code, string reason)
    {
        _localCloseCode = (ushort)code;
        _localCloseReason = reason;
        _localCloseWasClean = true;
        Interlocked.Exchange(ref _closeIntent, 1);
        State = WebSocketState.Closing;
        RaiseTraffic(">>>", "CLOSE", []);
    }

    /// <summary>在剩余预算内写出 Close 帧，返回是否确实写出。</summary>
    /// <param name="code">关闭状态码。</param>
    /// <param name="reason">关闭原因。</param>
    /// <param name="ct">调用方取消令牌。</param>
    /// <param name="deadline">关闭流程截止时刻（单调时钟毫秒）。</param>
    /// <remarks>分支：预算耗尽或写帧异常（对端已断、超时、取消）返回 false，由调用方把 wasClean 置为 false。</remarks>
    private async Task<bool> SendCloseFrameWithinBudgetAsync(CloseStatusCode code, string reason,
        CancellationToken ct, long deadline)
    {
        int remaining = RemainingMs(deadline);
        if (remaining == 0) return false;

        bool unlimited = remaining == int.MaxValue;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (!unlimited) cts.CancelAfter(remaining);
        try
        {
            return await WriteControlFrameAsync(WebSocketFrame.CreateClose((ushort)code, reason),
                unlimited ? 0 : remaining, unlimited ? -1 : remaining, cts.Token).ConfigureAwait(false);
        }
        catch
        {
            return false;   // 对端可能已经断开或被取消，统一按非正常关闭处理
        }
    }

    /// <summary>计算距截止时刻的剩余毫秒数；0 表示预算已耗尽，int.MaxValue 表示不限。</summary>
    /// <param name="deadline">截止时刻（单调时钟毫秒），long.MaxValue 表示不限。</param>
    private static int RemainingMs(long deadline)
    {
        if (deadline == long.MaxValue) return int.MaxValue;
        long remaining = deadline - NowMs();
        return remaining <= 0 ? 0 : (int)Math.Min(remaining, int.MaxValue);
    }

    /// <summary>等对端回 Close 帧，整体受关闭流程截止时间的剩余预算约束。</summary>
    /// <param name="deadline">截止时刻（单调时钟毫秒）。</param>
    /// <remarks>
    /// 分支：已有接收者在读时只等它的关闭通知（不抢接收锁，否则会把接收循环卡住）；
    /// 没有接收者时自己把剩余帧读掉，数据帧直接丢弃。
    /// </remarks>
    private async Task WaitPeerCloseAsync(long deadline)
    {
        if (deadline == long.MaxValue) return;
        int remaining = RemainingMs(deadline);
        if (remaining <= 0 || _inReceiveCallback) return;

        if (_receiveLock.CurrentCount == 0)
        {
            await WaitPeerCloseWithReceiverAsync(remaining).ConfigureAwait(false);
            return;
        }

        // 拿不到锁说明刚好有接收者进场，交给它处理
        if (!await _receiveLock.WaitAsync(0).ConfigureAwait(false)) return;
        try
        {
            await DrainUntilPeerCloseAsync(remaining).ConfigureAwait(false);
        }
        finally
        {
            _receiveLock.Release();
        }
    }

    /// <summary>已有接收者时等待其完成关闭收尾通知。</summary>
    /// <param name="remainingMs">剩余等待毫秒数。</param>
    private async Task WaitPeerCloseWithReceiverAsync(int remainingMs)
    {
        using var cts = new CancellationTokenSource();
        var delay = Task.Delay(remainingMs, cts.Token);
        await Task.WhenAny(_closedTcs.Task, delay).ConfigureAwait(false);
        cts.Cancel();     // 通知先到时取消计时器，别让它挂到超时
    }

    /// <summary>自己读取并丢弃关闭过程中的帧，直到收到 Close 或预算耗尽。</summary>
    /// <param name="remainingMs">剩余等待毫秒数。</param>
    /// <remarks>net472 的 ReadAsync 不响应 ct，超时必须靠关 socket 打断，否则会永久挂在这里。</remarks>
    private async Task DrainUntilPeerCloseAsync(int remainingMs)
    {
        using var timeoutCts = new CancellationTokenSource();
        timeoutCts.CancelAfter(remainingMs);
        // net472 的 ReadAsync 不响应 ct：超时必须靠关 socket 打断，否则会永久挂在这里
        using var reg = timeoutCts.Token.Register(static s => ((WebSocket)s!).AbortSocket(), this);
        try
        {
            while (!timeoutCts.IsCancellationRequested)
            {
                var frame = await ReadFrameAsync(timeoutCts.Token).ConfigureAwait(false);
                if (frame.Opcode == Opcode.Close) return;
                // 关闭过程中的数据/控制帧直接丢弃：不再回 pong，也不再触发 OnMessage
            }
        }
        catch
        {
            // 超时、对端直接断链、或已被 TearDown：Close 帧已尽力送出，继续统一收尾
        }
    }

    /// <summary>确保连接处于 Open 状态，否则拒绝发送/接收操作。</summary>
    private void EnsureOpen()
    {
        if (State != WebSocketState.Open) throw new InvalidOperationException("WebSocket 未处于 Open 状态");
    }

    /// <summary>
    /// 释放传输层与缓冲。幂等；不释放 _sendLock（避免等待中的发送方拿到 ObjectDisposedException）。
    /// 若连接仍处于 Open/Closing，会以 1006 通知一次 OnClose，方便订阅方统一收尾。
    /// </summary>
    public void Dispose()
    {
        bool wasLive = State is WebSocketState.Open or WebSocketState.Closing;
        _localCloseCode = (ushort)CloseStatusCode.Abnormal;
        _localCloseReason = "连接被 Dispose 释放";
        _localCloseWasClean = false;
        Interlocked.Exchange(ref _closeIntent, 1);
        _recvGuard.Dispose();
        _sendGuard.Dispose();
        TearDown();
        State = WebSocketState.Closed;
        if (wasLive) NotifyClose(_localCloseCode, _localCloseReason, _localCloseWasClean);
        // 只归还缓冲，不 Dispose MemoryStream：并发中的接收循环可能正好走到 ResetFragments，
        // 对已 Dispose 的流调用 SetLength 会抛 ObjectDisposedException（MemoryStream 本来也没有句柄要释放）
        ResetFragments();
    }
}
