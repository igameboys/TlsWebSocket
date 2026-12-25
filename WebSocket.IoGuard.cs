namespace TlsWebSocket;

/// <summary>IO 超时/取消守卫的实现（嵌套于 WebSocket）。</summary>
public sealed partial class WebSocket
{
    private sealed class IoGuard
    {
        // 每次 Enter 一个轻量状态对象：Timer 回调校验它是否仍是当前状态。
        // Leave 会置 _state=null，使在途/已排队的回调 no-op，杜绝「IO 已成功却因边界超时被误关连接」。
        // 默认无超时且 ct 不可取消时仍走零分配路径（不 new 状态对象）。
        private sealed class GuardState
        {
            public int Canceled;
            public int TimedOut;
        }

        private readonly WebSocket _owner;
        // _sync 保护 _timer/_cancelReg/_disposed 与 WebSocket.Dispose 的并发访问：
        // Dispose 可能在 Enter/Leave 正执行时关掉守卫，避免 _timer.Change 抛 ObjectDisposedException
        // 或 struct 类型的 _cancelReg 出现赋值/Dispose 竞态。
        private readonly object _sync = new();
        private System.Threading.Timer? _timer;
        private CancellationTokenRegistration _cancelReg;
        private GuardState? _state;
        private bool _disposed;

        public IoGuard(WebSocket owner) => _owner = owner;

        public void Enter(CancellationToken ct, int timeoutMs)
        {
            if (!ct.CanBeCanceled && timeoutMs <= 0) { Volatile.Write(ref _state, null); return; }

            var state = new GuardState();
            lock (_sync)
            {
                if (_disposed) return;
                Volatile.Write(ref _state, state);
                if (ct.CanBeCanceled) _cancelReg = RegisterCancel(ct, state);
                if (timeoutMs > 0) ArmTimer(state, timeoutMs);
            }
        }

        /// <summary>注册取消回调：ct 取消时校验仍是当前状态，再关 socket 打断阻塞 IO。</summary>
        private CancellationTokenRegistration RegisterCancel(CancellationToken ct, GuardState state) =>
            ct.Register(static s =>
            {
                var (g, st) = ((IoGuard, GuardState))s!;
                if (ReferenceEquals(Volatile.Read(ref g._state), st))
                {
                    Volatile.Write(ref st.Canceled, 1);
                    g._owner.AbortSocket();
                }
            }, (this, state));

        /// <summary>
        /// 启动本轮计时器并把 (this, GuardState) 绑定为回调状态。
        /// net472 / netstandard2.0 的 Timer.Change 不支持更新回调 state，若常驻复用同一个 Timer，
        /// 回调将永久绑定首次 Enter 的状态，导致后续所有超时失效；因此有超时时每轮新建 Timer。
        /// 默认 SendTimeout/ReceiveTimeout 为 0，热路径不走到这里，分配代价可接受。
        /// </summary>
        private void ArmTimer(GuardState state, int timeoutMs)
        {
            _timer?.Dispose();
            _timer = new System.Threading.Timer(static s =>
            {
                var (g, st) = ((IoGuard, GuardState))s!;
                if (!ReferenceEquals(Volatile.Read(ref g._state), st)) return;
                if (Interlocked.Exchange(ref st.TimedOut, 1) == 0)
                    g._owner.AbortSocket();
            }, (this, state), timeoutMs, System.Threading.Timeout.Infinite);
        }

        public void Leave()
        {
            // 先让状态失效（在途回调随即 no-op），再注销注册、停表。
            Volatile.Write(ref _state, null);
            lock (_sync)
            {
                _cancelReg.Dispose();
                _timer?.Change(System.Threading.Timeout.Infinite, System.Threading.Timeout.Infinite);
            }
        }

        public bool IsCanceled(CancellationToken ct)
        {
            var st = Volatile.Read(ref _state);
            return ct.IsCancellationRequested || (st != null && Volatile.Read(ref st.Canceled) != 0);
        }

        public bool IsTimedOut()
        {
            var st = Volatile.Read(ref _state);
            return st != null && Volatile.Read(ref st.TimedOut) != 0;
        }

        public void Dispose()
        {
            lock (_sync)
            {
                if (_disposed) return;
                _disposed = true;
                Volatile.Write(ref _state, null);
                _cancelReg.Dispose();
                _timer?.Dispose();
                _timer = null;
            }
        }
    }
}
