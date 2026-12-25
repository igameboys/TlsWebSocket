namespace TlsWebSocket;

/// <summary>事件分发部分：OnOpen/OnMessage/OnError/OnClose/Traffic 回调与异常隔离。</summary>
public sealed partial class WebSocket
{
    /// <summary>
    /// 唯一的关闭通知出口：本地 CloseAsync、对端 Close 帧、接收异常三条路径都走这里，
    /// 用 Interlocked 保证订阅方的 OnClose 只执行一次（清理逻辑不会重复跑，也不会漏跑）。
    /// </summary>
    /// <param name="code">关闭状态码。</param>
    /// <param name="reason">关闭原因。</param>
    /// <param name="wasClean">是否为正常关闭握手。</param>
    private void NotifyClose(ushort code, string reason, bool wasClean)
    {
        if (Interlocked.Exchange(ref _closeNotified, 1) != 0) return;
        State = WebSocketState.Closed;
        // 先放行等待者，再跑用户回调：回调里阻塞也不会把 CloseAsync 的等待拖住
        _closedTcs.TrySetResult(true);
        RaiseClose(code, reason, wasClean);
    }

    private int _reportingError;

    // 「当前线程正在跑接收回调」的线程静态标记。CloseAsync 若在 OnMessage/Traffic 里被调用，
    // 接收锁被自己持有，等对端 Close 只会卡到超时，必须直接跳过等待。
    [ThreadStatic] private static bool _inReceiveCallback;

    /// <summary>
    /// 事件处理器抛异常时的统一出口：转成 OnError，绝不让异常冒泡回接收/发送路径。
    /// 否则一个写错的 UI 回调就会把整条连接判成故障关掉（P1-9）。
    /// </summary>
    /// <param name="source">抛出异常的事件名。</param>
    /// <param name="ex">原始异常。</param>
    private void ReportHandlerError(string source, Exception ex)
    {
        // OnError 自身再抛异常就没有下家了，只能吞掉；标志位同时防止递归
        if (Interlocked.CompareExchange(ref _reportingError, 1, 0) != 0) return;
        try
        {
            RaiseError(ex, $"事件处理器 {source} 抛出异常：{ex.Message}");
        }
        catch { /* 忽略：事件处理器异常不得影响连接状态机 */ }
        finally
        {
            Volatile.Write(ref _reportingError, 0);
        }
    }

    /// <summary>触发 OnClose，异常通过 ReportHandlerError 隔离。</summary>
    /// <param name="code">关闭状态码。</param>
    /// <param name="reason">关闭原因。</param>
    /// <param name="wasClean">是否为正常关闭握手。</param>
    private void RaiseClose(ushort code, string reason, bool wasClean)
    {
        var h = OnClose;
        if (h == null) return;
        try { h(this, new CloseEventArgs(code, reason, wasClean)); }
        catch (Exception ex) { ReportHandlerError(nameof(OnClose), ex); }
    }

    /// <summary>触发 OnOpen，异常通过 ReportHandlerError 隔离。</summary>
    private void RaiseOpen()
    {
        var h = OnOpen;
        if (h == null) return;
        try { h(this, EventArgs.Empty); }
        catch (Exception ex) { ReportHandlerError(nameof(OnOpen), ex); }
    }

    /// <summary>
    /// 接收热路径上的两个回调拆成「快速判空 + 慢路径」两段：
    /// 外层没有 try/catch，JIT 可以内联，没有订阅者时每条消息只多一次字段比较；
    /// 带异常隔离的调用只在真的有订阅者时才发生（保持 P1-9 的隔离性，又不拖慢收包）。
    /// </summary>
    private void RaiseMessage(byte[] data, bool isText)
    {
        var h = OnMessage;
        if (h != null) InvokeMessage(h, data, isText);
    }

    /// <summary>带异常隔离与接收回调标记的 OnMessage 调用。</summary>
    /// <param name="h">已判空的 OnMessage 委托。</param>
    /// <param name="data">消息数据。</param>
    /// <param name="isText">是否为文本消息。</param>
    /// <remarks>业务规则：设置 _inReceiveCallback 以便回调内调用 CloseAsync 时跳过等对端 Close。</remarks>
    private void InvokeMessage(EventHandler<MessageEventArgs> h, byte[] data, bool isText)
    {
        bool prev = _inReceiveCallback;
        _inReceiveCallback = true;
        try { h(this, new MessageEventArgs(data, isText)); }
        catch (Exception ex) { ReportHandlerError(nameof(OnMessage), ex); }
        finally { _inReceiveCallback = prev; }
    }

    /// <summary>触发 OnError；其自身异常没有下一级接收者，只能吞掉。</summary>
    /// <param name="ex">错误异常。</param>
    /// <param name="message">可选的补充说明。</param>
    private void RaiseError(Exception ex, string? message = null)
    {
        var h = OnError;
        if (h == null) return;
        try { h(this, new ErrorEventArgs(ex, message)); }
        catch { /* OnError 没有下一级接收者，只能吞掉 */ }
    }

    /// <summary>
    /// 流量观察回调。仍在收包线程上同步执行（保持实时性），但异常不再冒泡到接收循环；
    /// 处理器本身必须足够快，耗时操作请自行转投递队列。
    /// 入站 DATA 传的是解压/重组后的应用数据（与 ReceiveAsync 返回值一致），
    /// 不是 WebSocket 帧里 permessage-deflate 压缩后的原始字节。
    /// </summary>
    /// <param name="inReceive">是否在接收线程上、且持有接收锁时调用（用于避免回调内 CloseAsync 自我等待）。</param>
    private void RaiseTraffic(string direction, string label, byte[] data, bool inReceive = false)
    {
        var h = Traffic;
        if (h == null) return;

        // 只在真正的接收回调上打标：线程静态，await 前后不会跨线程残留
        bool prev = _inReceiveCallback;
        if (inReceive) _inReceiveCallback = true;
        try { InvokeTraffic(h, direction, label, data); }
        finally { if (inReceive) _inReceiveCallback = prev; }
    }

    /// <summary>带异常隔离的 Traffic 调用。</summary>
    /// <param name="h">已判空的 Traffic 委托。</param>
    /// <param name="direction">方向标记（&gt;&gt;&gt; 发送 / &lt;&lt;&lt; 接收）。</param>
    /// <param name="label">帧标签（DATA / PING / PONG / CLOSE / 自定义）。</param>
    /// <param name="data">展示用字节数据。</param>
    private void InvokeTraffic(Action<string, string, byte[]> h, string direction, string label, byte[] data)
    {
        try { h(direction, label, data); }
        catch (Exception ex) { ReportHandlerError(nameof(Traffic), ex); }
    }
}
