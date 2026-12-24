using Org.BouncyCastle.Tls;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using TlsWebSocket.Net;

namespace TlsWebSocket;

/// <summary>
/// WebSocket 客户端（TLS + ALPN = http/1.1）。API 仿照 websocket-sharp：
///   new WebSocket(url, protocols) → 设置事件 → ConnectAsync() → Send/Ping → CloseAsync()
///
/// 与 websocket-sharp 的关键差异：传输层用 BouncyCastle 的 TlsClientProtocol 显式设置 ALPN，
/// 解决 .NET Framework 的 ClientWebSocket / SslStream 因缺少 ALPN 被 Cloudflare 403 的问题。
/// </summary>
public sealed class WebSocket : IDisposable
{
    private const string WebSocketGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static readonly UTF8Encoding StrictUtf8 = new(false, true); // 关闭帧原因需严格 UTF-8 校验

    private readonly Uri _uri;
    private readonly string[] _protocols;
    private readonly Dictionary<string, string> _customHeaders = new(StringComparer.OrdinalIgnoreCase);

    // 这些首部由库内部控制，自定义覆盖会破坏握手语义或造成首部注入（P1-1）
    private static readonly HashSet<string> ReservedHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Upgrade", "Connection", "Content-Length", "Transfer-Encoding",
        "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Extensions", "Sec-WebSocket-Protocol",
    };

    // DNS 结果缓存：key 为主机名。断线重连、成百上千条长连接会对同一域名反复解析，
    // 缓存一小段时间即可把解析次数压到最低；同名的并发解析用 DnsInflight 合并成一次。
    private sealed class DnsCacheEntry
    {
        public IPAddress[] Addresses = Array.Empty<IPAddress>();
        public long ExpiresAtMs;
    }

    private static readonly ConcurrentDictionary<string, DnsCacheEntry> DnsCache = new(StringComparer.OrdinalIgnoreCase);
    // 用 Lazy 包装：GetOrAdd 的工厂可能被并发调用多次，只有存进去的那个才允许真正发起解析
    private static readonly ConcurrentDictionary<string, Lazy<Task<IPAddress[]>>> DnsInflight = new(StringComparer.OrdinalIgnoreCase);

    private TcpClient? _tcp;
    private TlsClientProtocol? _tlsProtocol;     // BC 协议对象：握手期间用于强制中断
    private Stream? _tls;                       // BouncyCastle TlsClientProtocol.Stream（握手完成后才可用）
    private BufferedReadStream? _buffered;      // 预读缓冲：一次读满，帧头/载荷从内存切片，握手粘连字节作为初始内容
    // 由 CreateFromStream 注入的已连接流：跳过 TCP/TLS 建立，只做 Upgrade 握手。
    // 生命周期与自建连接一致——由本对象负责释放。
    private readonly Stream? _externalStream;
    // 写入用 Volatile 保证 release；热路径读取用普通 load（x86/x64 天然 acquire，零额外成本）
    private int _stateValue = (int)WebSocketState.New;
    private WebSocketState State
    {
        get => (WebSocketState)_stateValue;
        set => Volatile.Write(ref _stateValue, (int)value);
    }

    // 所有出站帧共用一把锁：WebSocket 是一条字节流，两个线程同时 Write 会让帧字节交错，
    // TLS 记录层直接损坏（P0-1）。单写者语义下这把锁没有竞争，接收侧不受影响。
    private readonly SemaphoreSlim _sendLock = new(1, 1);

    // 接收独占锁：分片重组缓冲、解压中转缓冲、帧头 scratch 都是「单接收者独占」的可复用状态
    // （并发两个 ReceiveAsync/ReceiveLoopAsync 会互相踩踏，产出拼接错误的消息）。
    // 用锁把整个接收状态机串行化，而不是加运行时重入检测：既根除数据损坏，又保持单接收路径的语义不变。
    private readonly SemaphoreSlim _receiveLock = new(1, 1);

    // 关闭通知的单一出口：_closeNotified 保证 OnClose 只触发一次，
    // _closeIntent 标记「本地主动关闭」，接收循环据此把随之而来的读失败当成正常收尾（P1-8）
    private int _closeNotified;
    private int _closeIntent;
    // 关闭通知的异步信号：CloseAsync 等对端 Close 时用它判断「已有接收者完成了收尾」
    private readonly TaskCompletionSource<bool> _closedTcs =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    // 本地关闭的参数：必须先于关 socket 写入，供接收循环与 CloseAsync 共用同一组值。
    // 否则接收循环写死 Normal/""，可能抢在 CloseAsync 的真实 code/reason 之前触发 OnClose。
    private ushort _localCloseCode;
    private string _localCloseReason = "";
    private bool _localCloseWasClean;

    // IO 超时/取消守卫：net472 的 ReadAsync/WriteAsync 不真正响应 ct，
    // 必须靠关 socket 打断底层阻塞。收发各持一份守卫，否则并发发送会 Dispose 掉
    // 接收侧的取消注册、并停掉接收超时计时器，让 ReceiveTimeout 在真实用法下失效。
    // Timer 常驻、只 Change 不新建，ct 用 Register（struct，无 Task 分配），
    // 回调状态就是守卫自身（构造时绑定 owner），热路径不引入每帧分配。
    private readonly IoGuard _recvGuard;
    private readonly IoGuard _sendGuard;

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

    /// <summary>收到/发出的帧（方向/标签/字节），给显示层挂接用。回调在收包线程上同步执行，禁止阻塞。</summary>
    public Action<string, string, byte[]>? Traffic { get; set; }

    /// <summary>
    /// 接收循环内回 pong / 回 close 时，允许等待发送锁的上限（毫秒）。
    /// 超时即丢弃该控制帧而不是阻塞收包线程——保证业务线程的大量发送不会拖慢接收。
    /// </summary>
    public int ControlFrameTimeout { get; set; } = 2_000;

    /// <summary>
    /// 主动关闭时是否等待对端回 Close 帧（默认 true）。写完 Close 立刻关 socket，
    /// 对端常常还没读完就收到 RST，服务端侧会把这次关闭记成异常断开（1006）。
    /// 等待受 <see cref="CloseTimeout"/> 约束，超时即强制断开。
    /// </summary>
    public bool WaitForPeerClose { get; set; } = true;

    /// <summary>TCP 连接超时（毫秒），&lt;=0 表示不限。net472 上靠关 socket 实现。</summary>
    public int ConnectTimeout { get; set; } = 10_000;

    /// <summary>
    /// DNS 解析结果缓存时长（毫秒），&lt;=0 表示不缓存。默认 60 秒。
    /// 重连或批量连接同一域名时复用已解析地址，避免每次 Connect 都去查一次 DNS。
    /// </summary>
    public int DnsCacheTimeout { get; set; } = 60_000;

    /// <summary>TLS 握手 + 等待 Upgrade 响应的超时（毫秒），&lt;=0 表示不限。</summary>
    public int HandshakeTimeout { get; set; } = 10_000;

    /// <summary>主动 CloseAsync 时等待 Close 帧写出的上限（毫秒）。</summary>
    public int CloseTimeout { get; set; } = 3_000;

    /// <summary>
    /// 单次接收的超时（毫秒），&lt;=0 表示不限。超时会关闭 socket 打断阻塞读并抛 TimeoutException。
    /// net472 的 ReadAsync 不响应 ct，必须靠关 socket 才能真正中断，因此超时和取消走同一条打断路径。
    /// </summary>
    public int ReceiveTimeout { get; set; } = 0;

    /// <summary>
    /// 单次发送的超时（毫秒），&lt;=0 表示不限。超时会关闭 socket 打断阻塞写并抛 TimeoutException。
    /// </summary>
    public int SendTimeout { get; set; } = 0;

    /// <summary>
    /// 单个帧载荷的上限（字节），&lt;=0 表示不限。超出按 1009 断开。
    /// 必须在任何缓冲分配之前生效，否则畸形长度会直接把进程打爆（P1-6）。
    /// </summary>
    public int MaxFrameLength { get; set; } = 16 * 1024 * 1024;

    /// <summary>一条分片消息重组后的总长上限（字节），&lt;=0 表示不限。超出按 1009 断开。</summary>
    public long MaxMessageLength { get; set; } = 32L * 1024 * 1024;

    /// <summary>
    /// 接收预读缓冲大小（字节），默认 16KB。一次底层 ReadAsync 读满该缓冲，
    /// 后续帧头/载荷从内存切片；调大可减少高频小帧的 IO 次数，但每连接多占一份内存。
    /// 必须在 Connect 之前设置，连接后修改不影响当前连接。
    /// </summary>
    public int ReceiveBufferSize { get; set; } = 16 * 1024;

    public WebSocket(string url, params string[] protocols)
        : this(ParseUri(url), protocols ?? [], null)
    {
    }

    private WebSocket(Uri uri, string[] protocols, Stream? externalStream)
    {
        _uri = uri;
        _protocols = protocols;
        _externalStream = externalStream;
        _recvGuard = new IoGuard(this);
        _sendGuard = new IoGuard(this);
    }

    private static Uri ParseUri(string url)
    {
        if (string.IsNullOrWhiteSpace(url)) throw new ArgumentException("url 不能为空", nameof(url));
        var uri = new Uri(url);
        if (uri.Scheme is not ("ws" or "wss"))
            throw new ArgumentException("只支持 ws:// 或 wss://", nameof(url));
        return uri;
    }

    /// <summary>
    /// 用一个已经建立的流创建客户端：跳过 TCP 连接与 TLS 握手，直接在该流上做 Upgrade 握手。
    /// 适用于 HTTP 代理 CONNECT 隧道、SSH/其他隧道、以及不需要真实网络的测试桩。
    /// <para>
    /// <paramref name="isSecure"/> 只影响 Host 之外的语义（<see cref="IsSecure"/> 与日志），
    /// 流本身是否加密由调用方负责；库不会在此流上再做 TLS。
    /// </para>
    /// <para>
    /// 流的所有权移交本对象：<see cref="Dispose"/>、关闭与超时打断都会释放它。
    /// </para>
    /// </summary>
    /// <param name="stream">已连接的、可读可写的传输流（若为 wss，必须是已完成 TLS 握手的流）。</param>
    /// <param name="host">Host 首部使用的主机名（可含端口）。</param>
    /// <param name="pathAndQuery">请求路径与查询串，如 <c>/socket?uid=1</c>。</param>
    /// <param name="isSecure">是否为 TLS 连接，决定 <see cref="IsSecure"/> 与默认端口语义。</param>
    /// <param name="protocols">子协议列表，写入 Sec-WebSocket-Protocol。</param>
    public static WebSocket CreateFromStream(Stream stream, string host, string pathAndQuery,
        bool isSecure = true, params string[] protocols)
    {
        if (stream == null) throw new ArgumentNullException(nameof(stream));
        if (!stream.CanRead || !stream.CanWrite)
            throw new ArgumentException("流必须同时可读可写", nameof(stream));
        if (string.IsNullOrWhiteSpace(host))
            throw new ArgumentException("host 不能为空", nameof(host));
        if (pathAndQuery == null) throw new ArgumentNullException(nameof(pathAndQuery));
        if (pathAndQuery.Length == 0) pathAndQuery = "/";
        else if (pathAndQuery[0] != '/') pathAndQuery = "/" + pathAndQuery;

        string scheme = isSecure ? "wss" : "ws";
        var uri = new Uri($"{scheme}://{host}{pathAndQuery}");
        return new WebSocket(uri, protocols ?? [], stream);
    }

    // ── 属性 ──
    public WebSocketState ReadyState => State;
    public bool IsOpen => State == WebSocketState.Open;
    public bool IsSecure => _uri.Scheme == "wss";
    /// <summary>
    /// 连接信息。BouncyCastle 2.7.0 不暴露服务端实际协商的 ALPN，
    /// 此处回显 SslConfiguration.ApplicationProtocols 的请求值，不代表服务端最终选择（P1-5）。
    /// </summary>
    public string Negotiated { get; private set; } = "";

    /// <summary>
    /// 服务端最终选中的子协议；未协商子协议时为 null。
    /// 服务端返回未请求的协议会在握手阶段直接失败（RFC 6455 §4.1）。
    /// </summary>
    public string? SubProtocol { get; private set; }

    /// <summary>
    /// 握手响应头（名称大小写不敏感，同名头已按 ", " 合并）。
    /// 握手失败时同样可用，便于诊断 CDN/代理拦截（例如 Cloudflare 的 cf-ray、限流头）。
    /// </summary>
    public IReadOnlyDictionary<string, string> ResponseHeaders { get; private set; } = EmptyHeaders;

    private static readonly IReadOnlyDictionary<string, string> EmptyHeaders =
        new Dictionary<string, string>(0);

    public CompressionMethod Compression { get; private set; } = CompressionMethod.None;

    /// <summary>
    /// 是否请求 permessage-deflate（默认 true）。设为 false 时握手不再发送
    /// <c>Sec-WebSocket-Extensions</c>，服务端若仍返回扩展会按 1010 失败。必须在 Connect 之前设置。
    /// </summary>
    public bool CompressionEnabled { get; set; } = true;

    /// <summary>
    /// 是否压缩**出站**消息（默认 false，即只解压入站、发送保持明文）。
    /// <para>
    /// 出站压缩要求服务端回显 <c>client_no_context_takeover</c> 且不限制
    /// <c>client_max_window_bits</c>，否则自动退化为不压缩——因为本实现用 BCL 的
    /// <see cref="DeflateStream"/>，无法跨消息保持压缩上下文，也无法把窗口调小。
    /// </para>
    /// </summary>
    public bool CompressOutbound { get; set; }

    /// <summary>出站压缩阈值（字节，默认 256）：小于该长度的消息不压缩，避免压完反而变大。</summary>
    public int CompressThreshold { get; set; } = 256;

    /// <summary>服务端是否同意 <c>client_no_context_takeover</c>（出站压缩的前提）。</summary>
    public bool ClientNoContextTakeover { get; private set; }

    /// <summary>服务端允许的客户端压缩窗口位数（8~15，默认 15）。小于 15 时关闭出站压缩。</summary>
    public int ClientMaxWindowBits { get; private set; } = 15;

    /// <summary>出站压缩是否真正生效（协商结果 + 开关 + 窗口位数都满足）。</summary>
    public bool IsOutboundCompressionActive =>
        CompressOutbound && Compression == CompressionMethod.Deflate
        && ClientNoContextTakeover && ClientMaxWindowBits >= 15;

    /// <summary>收发统计快照。计数用 Interlocked 维护，读路径不加锁。</summary>
    public WebSocketStatistics Statistics => new WebSocketStatistics(
        Interlocked.Read(ref _bytesSent), Interlocked.Read(ref _bytesReceived),
        Interlocked.Read(ref _framesSent), Interlocked.Read(ref _framesReceived),
        Interlocked.Read(ref _messagesSent), Interlocked.Read(ref _messagesReceived));

    private long _bytesSent, _bytesReceived, _framesSent, _framesReceived, _messagesSent, _messagesReceived;

    /// <summary>
    /// 服务端是否同意 <c>server_no_context_takeover</c>。本实现按消息新建 inflater，
    /// 若服务端仍保留压缩窗口，跨消息回溯引用会解压失败并抛 1007——这个属性可用于提前发现问题。
    /// </summary>
    public bool DeflateServerNoContextTakeover { get; private set; }
    public ClientSslConfiguration SslConfiguration { get; } = new();

    // ── 事件（和 websocket-sharp 一致） ──
    public event EventHandler? OnOpen;
    public event EventHandler<MessageEventArgs>? OnMessage;
    public event EventHandler<ErrorEventArgs>? OnError;
    public event EventHandler<CloseEventArgs>? OnClose;

    /// <summary>
    /// 添加一个自定义握手首部（如 Origin、User-Agent）。
    /// 首部名/值中的 CR/LF 会被拒绝，保留首部不允许覆盖，避免首部注入（P1-1）。
    /// </summary>
    public void SetUserHeader(string name, string value)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("首部名不能为空", nameof(name));
        foreach (char c in name)
            if (c <= ' ' || c == ':') throw new ArgumentException("首部名含有非法字符", nameof(name));
        if (value == null) throw new ArgumentNullException(nameof(value));
        foreach (char c in value)
            if (c == '\r' || c == '\n') throw new ArgumentException("首部值不能包含 CR 或 LF", nameof(value));
        if (ReservedHeaders.Contains(name))
            throw new ArgumentException($"首部 {name} 由库内部控制，不能自定义", nameof(name));

        _customHeaders[name] = value;
    }

    // ── 同步门面 ──
    // 内部所有 await 均带 ConfigureAwait(false)，不捕获 SynchronizationContext，
    // 因此 .GetAwaiter().GetResult() 在 UI 线程上也不会死锁（但仍会阻塞调用线程）。
    // 用 GetAwaiter().GetResult() 而非 .Result/.Wait()：异常原样抛出，不包 AggregateException。
    // 超时/取消语义与对应的 *Async 方法完全一致（ConnectTimeout/HandshakeTimeout/CloseTimeout）。

    /// <summary>同步连接。会阻塞调用线程，UI 线程优先使用 ConnectAsync。</summary>
    public void Connect(CancellationToken ct = default) => ConnectAsync(ct).GetAwaiter().GetResult();

    /// <summary>同步发送文本帧（标签默认 TEXT）。</summary>
    public void Send(byte[] data, CancellationToken ct = default) => SendAsync(data, ct).GetAwaiter().GetResult();

    /// <summary>同步发送文本帧，label 用于 Traffic 回调显示。</summary>
    public void Send(byte[] data, string label, CancellationToken ct = default) =>
        SendAsync(data, label, ct).GetAwaiter().GetResult();

    /// <summary>同步发送字符串（UTF-8 文本帧）。</summary>
    public void Send(string data, CancellationToken ct = default) => SendAsync(data, ct).GetAwaiter().GetResult();

    /// <summary>同步发送 Ping 帧。</summary>
    public void Ping(CancellationToken ct = default) => PingAsync(ct).GetAwaiter().GetResult();

    /// <summary>同步关闭连接。会阻塞调用线程，UI 线程优先使用 CloseAsync。</summary>
    public void Close(CloseStatusCode code = CloseStatusCode.Normal, string reason = "", CancellationToken ct = default) =>
        CloseAsync(code, reason, ct).GetAwaiter().GetResult();

    /// <summary>
    /// 同步接收一条完整消息，null 表示服务端关闭。会阻塞到收到消息/关闭/取消。
    /// </summary>
    /// <remarks>
    /// 禁止在 OnMessage/Traffic 等接收线程回调里调用——回调不返回就没有人继续读下一帧，会自我卡死。
    /// 刻意不做运行时重入检测：那需要在每条消息的热路径上维护线程本地标志，会拖慢接收（P2-5）。
    /// 请改用 ReceiveLoopAsync() 或把同步循环放到独立后台线程。
    /// </remarks>
    public byte[]? Receive(CancellationToken ct = default) => ReceiveAsync(ct).GetAwaiter().GetResult();

    /// <summary>
    /// 同步持续接收，直到服务端关闭或取消，触发 OnMessage/OnClose。
    /// </summary>
    /// <remarks>
    /// 会阻塞调用线程且不能在 OnMessage/Traffic 等接收回调里调用（理由同 Receive）。
    /// UI 线程请优先用 ReceiveLoopAsync（P2-5）。
    /// </remarks>
    public void ReceiveLoop(CancellationToken ct = default) => ReceiveLoopAsync(ct).GetAwaiter().GetResult();

    // ── 连接 ──

    /// <summary>
    /// 解析主机地址：IP 直连跳过解析；命中缓存直接返回；否则在独立线程上解析（同名并发解析合并为一次），
    /// 整个解析受 <see cref="ConnectTimeout"/> 预算约束。
    /// </summary>
    private async Task<IPAddress[]> ResolveAddressesAsync(int budget, CancellationToken ct)
    {
        // DnsSafeHost 会去掉 IPv6 字面量的方括号，便于直接 IP 直连
        string host = _uri.DnsSafeHost;
        if (IPAddress.TryParse(host, out var literal))
            return new[] { literal };

        int cacheMs = DnsCacheTimeout;
        if (TryGetCachedAddresses(host, cacheMs, out var cached))
            return cached!;

        var lazy = DnsInflight.GetOrAdd(host, CreateDnsInflight);
        var addresses = await WithTimeoutAsync(lazy.Value, budget, ct,
            $"DNS 解析超时（{host}，{budget} ms）", AbortSocket).ConfigureAwait(false);
        if (addresses == null || addresses.Length == 0)
            throw new WebSocketException($"DNS 未解析出任何地址：{host}");

        if (cacheMs > 0)
            DnsCache[host] = new DnsCacheEntry { Addresses = addresses, ExpiresAtMs = NowMs() + cacheMs };
        return addresses;
    }

    /// <summary>从 DNS 缓存读取未过期的解析结果。</summary>
    private static bool TryGetCachedAddresses(string host, int cacheMs, out IPAddress[]? addresses)
    {
        if (cacheMs > 0 && DnsCache.TryGetValue(host, out var cached) && cached.ExpiresAtMs > NowMs())
        {
            addresses = cached.Addresses;
            return true;
        }
        addresses = null;
        return false;
    }

    /// <summary>
    /// 创建一次共享的 DNS 解析。Lazy 保证 GetOrAdd 的并发败者不会被求值、不会启动解析线程。
    /// 清理 inflight 条目挂在「解析真正结束」的延续上，而不是调用方的 finally：
    /// net472 的 Dns.GetHostAddresses 不可取消，超时只是当前 Connect 放弃等待、底层线程仍在运行；
    /// 若超时就清掉条目，下次重连会再起新线程，反复超时会不断堆积永久挂起的线程，最终耗尽线程资源。
    /// 保留 inflight 直到解析结束，后续重连复用同一次解析（各自仍受 ConnectTimeout 约束）。
    /// </summary>
    private static Lazy<Task<IPAddress[]>> CreateDnsInflight(string host)
    {
        Lazy<Task<IPAddress[]>>? lazy = null;
        lazy = new Lazy<Task<IPAddress[]>>(() =>
        {
            var task = RunOnDedicatedThread(() => Dns.GetHostAddresses(host));
            // 解析结束时清理 inflight，并顺带观察可能的异常（所有等待者都已超时离开时，
            // 这个 faulted task 没人 await，否则会产生 UnobservedTaskException 噪声）
            _ = task.ContinueWith(t =>
            {
                _ = t.Exception;
                RemoveInflightIfSame(host, lazy!);
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            return task;
        });
        return lazy;
    }

    /// <summary>只移除自己挂上去的 inflight 条目，避免误清新一轮解析。</summary>
    private static void RemoveInflightIfSame(string host, Lazy<Task<IPAddress[]>> lazy)
    {
        if (DnsInflight.TryGetValue(host, out var current) && ReferenceEquals(current, lazy))
            DnsInflight.TryRemove(host, out _);
    }

    private static long NowMs() => Stopwatch.GetTimestamp() * 1000L / Stopwatch.Frequency;

    /// <summary>
    /// 把不可取消的阻塞调用放到独立线程，而不是线程池。
    /// 调用方本身常常就是被长连接循环占满的线程池线程：DNS/TLS 若先在线程池排队，
    /// <see cref="ConnectTimeout"/> / <see cref="HandshakeTimeout"/> 的预算就会耗在“等一个可用工作线程”上，
    /// 表现为命令行 nslookup 毫秒级、程序里却报「DNS 解析超时」的假超时。
    /// </summary>
    private static Task<T> RunOnDedicatedThread<T>(Func<T> func) =>
        Task.Factory.StartNew(func, CancellationToken.None,
            TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach, TaskScheduler.Default);

    /// <summary>同上，用于无返回值的阻塞调用。</summary>
    private static Task RunOnDedicatedThread(Action action) =>
        Task.Factory.StartNew(action, CancellationToken.None,
            TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach, TaskScheduler.Default);

    /// <summary>
    /// 建立 TCP 连接：先解析地址（独立线程 + 缓存，纳入超时），再逐个地址尝试。
    /// 旧实现直接 <c>TcpClient.ConnectAsync(host, port)</c>：DNS 阶段卡住时 AbortSocket 完全无效，
    /// 多地址（IPv6/IPv4）场景也无法限制单地址耗时。
    /// </summary>
    private async Task ConnectTcpAsync(int port, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        int budget = ConnectTimeout;

        IPAddress[] addresses = await ResolveAddressesAsync(budget, ct).ConfigureAwait(false);

        Exception? last = null;
        foreach (IPAddress addr in addresses)
        {
            ct.ThrowIfCancellationRequested();

            int attempt = budget;
            if (budget > 0)
            {
                int remaining = budget - (int)sw.ElapsedMilliseconds;
                if (remaining <= 0) break;
                // 单地址上限 5 秒：别让一个黑洞地址吃掉整个预算，否则永远轮不到下一个
                attempt = Math.Min(remaining, 5_000);
            }

            var tcp = new TcpClient(addr.AddressFamily);
            _tcp = tcp;     // 交给 AbortSocket 统一打断
            try
            {
                await WithTimeoutAsync(tcp.ConnectAsync(addr, port), attempt, ct,
                    $"TCP 连接超时（{addr}:{port}，{attempt} ms）", AbortSocket).ConfigureAwait(false);
                return;
            }
            catch (Exception ex)
            {
                last = ex;
                try { tcp.Dispose(); } catch { /* 忽略 */ }
                if (ReferenceEquals(_tcp, tcp)) _tcp = null;
                if (ct.IsCancellationRequested) throw;
            }
        }

        // 全部地址都连不上说明缓存可能已过期（服务端换 IP / 节点下线）：
        // 丢掉缓存，让下一次重连重新解析，而不是在 TTL 内反复撞同一个死地址。
        DnsCache.TryRemove(_uri.DnsSafeHost, out _);

        throw last ?? new WebSocketException(
            $"无法连接到 {_uri.Host}:{port}（已尝试 {addresses.Length} 个地址）");
    }

    public async Task ConnectAsync(CancellationToken ct = default)
    {
        if (State != WebSocketState.New) throw new InvalidOperationException("只能在 New 状态连接");
        State = WebSocketState.Connecting;

        try
        {
            if (_externalStream != null)
            {
                // 外部流：TCP/TLS 都由调用方完成，这里只做 Upgrade 握手
                _tls = _externalStream;
                Negotiated = IsSecure ? "外部流（TLS 由调用方完成）" : "外部流（明文，由调用方提供）";
            }
            else
            {
                int port = _uri.IsDefaultPort ? (_uri.Scheme == "wss" ? 443 : 80) : _uri.Port;
                await ConnectTcpAsync(port, ct).ConfigureAwait(false);
                ct.ThrowIfCancellationRequested();

                Stream raw = _tcp!.GetStream();
                if (IsSecure)
                {
                    var client = new AlpnTlsClient(_uri.Host, SslConfiguration.ApplicationProtocols,
                        SslConfiguration.CheckCertificateRevocation, SslConfiguration.RemoteCertificateValidationCallback,
                        SslConfiguration.ClientCertificates);
                    var tls = new TlsClientProtocol(raw);
                    // BC 2.7.0 的 Stream 属性返回内部字段 m_tlsStream，它在 CompleteHandshake() 中才创建。
                    // 不能在握手前读取并缓存——那会永远拿到 null，导致写 Upgrade 请求时空引用。
                    // 保存协议对象本身，供握手超时时强制中断阻塞读。
                    _tlsProtocol = tls;
                    try
                    {
                        // BC 的握手是同步阻塞的，放独立线程执行（不走线程池，避免被饱和的池拖到超时）；
                        // 同样用超时 + 关 socket 兜底，否则对端半开时会永久挂在这里（P0-2）。
                        await WithTimeoutAsync(RunOnDedicatedThread(() => tls.Connect(client)), HandshakeTimeout, ct,
                            $"TLS 握手超时（{HandshakeTimeout} ms）", AbortSocket).ConfigureAwait(false);
                        // 握手成功后重新读取：此时 m_tlsStream 才真正存在。
                        _tls = tls.Stream ?? throw new WebSocketException("TLS 握手完成但未取得应用层流（BouncyCastle Stream 为空）");
                        Negotiated = $"TLS (BouncyCastle) alpn={string.Join(",", SslConfiguration.ApplicationProtocols)}";
                    }
                    finally
                    {
                        // 握手结束（成功或失败）后不再需要客户端证书的私钥句柄
                        client.Dispose();
                    }
                }
                else
                {
                    _tls = raw;
                    Negotiated = "明文（无 TLS）";
                }
            }
            Stream ssl = _tls ?? throw new WebSocketException("传输流不可用：TLS 握手后未取得有效流");

            // 手拼 Upgrade 请求
            // 非默认端口必须写进 Host，否则虚拟主机路由/握手会被拒（P1-6）
            string hostHeader = _uri.IsDefaultPort ? _uri.Host : $"{_uri.Host}:{_uri.Port}";
            var req = new HttpRequest("GET", _uri.PathAndQuery, hostHeader);
            string key = Convert.ToBase64String(BinaryUtil.RandomBytes(16));
            req.SetHeader("Upgrade", "websocket");
            req.SetHeader("Connection", "Upgrade");
            req.SetHeader("Sec-WebSocket-Key", key);
            req.SetHeader("Sec-WebSocket-Version", "13");
            if (_protocols.Length > 0)
                req.SetHeader("Sec-WebSocket-Protocol", string.Join(", ", _protocols));
            // 明确要求 server_no_context_takeover：本实现按「每条消息」新建 inflater（BCL 没有
            // 可跨消息复用的增量 inflate），若服务端保留窗口，跨消息回溯引用就会解不出来。
            // client_no_context_takeover 是出站压缩的前提：只有服务端回显它，
            // 我们才能用「每条消息一个全新 deflater」的方式压缩（同样受 BCL 限制）。
            if (CompressionEnabled)
                req.SetHeader("Sec-WebSocket-Extensions",
                    "permessage-deflate; client_max_window_bits; server_no_context_takeover; client_no_context_takeover");
            req.SetHeader("Accept-Language", "zh-CN,zh;q=0.9");
            req.SetHeader("Accept-Encoding", "gzip, deflate, br, zstd");
            foreach (var (k, v) in _customHeaders) req.SetHeader(k, v);

            byte[] request = req.ToBytes();
            // 写出 Upgrade 请求同样要套超时：net472 上 BC/NetworkStream 的 WriteAsync 不真正响应 ct，
            // 半开连接下写可能永久阻塞，超时即关 socket 打断，避免 Connect() 卡死不返回（重连循环停摆）。
            await WithTimeoutAsync(WriteUpgradeRequestAsync(ssl, request, ct), HandshakeTimeout, ct,
                $"发送 Upgrade 请求超时（{HandshakeTimeout} ms）", AbortSocket).ConfigureAwait(false);

            // 读响应头：BC/NetworkStream 的 ReadAsync 在 net472 上不真正响应 ct，
            // 所以必须用超时兜底，超时即关 socket 打断阻塞读。
            var (resp, rest) = await WithTimeoutAsync(ReadResponseHeadAsync(ssl, ct), HandshakeTimeout, ct,
                $"等待 Upgrade 响应超时（{HandshakeTimeout} ms）", AbortSocket).ConfigureAwait(false);
            // 先保存响应头：即便随后因 403 或校验失败抛异常，调用方仍能拿到诊断信息
            ResponseHeaders = resp.Headers;
            if (resp.StatusCode != 101)
                throw new WebSocketException($"Upgrade 失败：HTTP {resp.StatusCode} {resp.StatusText}");

            // P0-3：101 并不等于握手成功。必须校验 Upgrade/Connection 与 Sec-WebSocket-Accept，
            // 否则中间代理或被劫持的服务端可以直接接管连接。
            if (!HeaderContainsToken(resp["Upgrade"], "websocket"))
                throw new WebSocketException(CloseStatusCode.ProtocolError,
                    $"握手响应 Upgrade 头不合法：{resp["Upgrade"] ?? "(缺失)"}");
            if (!HeaderContainsToken(resp["Connection"], "Upgrade"))
                throw new WebSocketException(CloseStatusCode.ProtocolError,
                    $"握手响应 Connection 头不合法：{resp["Connection"] ?? "(缺失)"}");

            string? accept = resp["Sec-WebSocket-Accept"];
            if (!string.Equals(accept?.Trim(), ComputeAccept(key), StringComparison.Ordinal))
                throw new WebSocketException(CloseStatusCode.ProtocolError,
                    "Sec-WebSocket-Accept 校验失败：响应与请求 key 不匹配（可能是代理或伪造服务端）");

            // 把握手粘连字节作为预读缓冲的初始内容：既保住首帧不丢字节（P0-1），
            // 又让后续帧头/载荷从内存切片，避免每帧多次底层 IO
            _buffered = new BufferedReadStream(ssl, rest, ReceiveBufferSize);

            ParseExtensions(resp["Sec-WebSocket-Extensions"]);
            ParseSubProtocol(resp["Sec-WebSocket-Protocol"]);

            State = WebSocketState.Open;
            RaiseOpen();
        }
        catch (Exception ex)
        {
            // 失败必须把 socket/TLS 一并释放，否则重连循环会不断泄漏句柄（P0-2）
            TearDown();
            State = WebSocketState.Closed;
            RaiseError(ex);
            throw;
        }
    }

    /// <summary>写出 Upgrade 请求并刷新，供 WithTimeoutAsync 超时包装调用。</summary>
    private static async Task WriteUpgradeRequestAsync(Stream ssl, byte[] request, CancellationToken ct)
    {
        await ssl.WriteAsync(request, 0, request.Length, ct).ConfigureAwait(false);
        await ssl.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>释放 TLS 流与 socket 以打断正在阻塞的 connect / 握手 / 读操作。</summary>
    private void AbortSocket()
    {
        // 必须先关底层 socket：只有关闭 Socket 才能立刻打断握手线程上阻塞的 Read/Write。
        // 若先调 _tlsProtocol.Close()，BC 的 HandleClose 会尝试写出 user_canceled alert，
        // 在连接半开/写阻塞时这个写会卡住，导致 _tcp.Close() 永远执行不到，
        // WithTimeoutAsync 的 onTimeout 无法返回，Connect() 就卡死不返回、外层无法重连。
        try { _tcp?.Close(); } catch { /* 忽略 */ }
        // socket 已关闭，后续 Close/Dispose 即使尝试写 alert 也会立即失败，不会再阻塞
        try { _tlsProtocol?.Close(); } catch { /* 忽略 */ }
        try { _tls?.Dispose(); } catch { /* 忽略 */ }
    }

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

    /// <summary>Sec-WebSocket-Accept = Base64(SHA1(key + GUID))，RFC 6455 §4.2.2。</summary>
    private static string ComputeAccept(string key)
    {
        using var sha1 = SHA1.Create();
        byte[] hash = sha1.ComputeHash(Encoding.ASCII.GetBytes(key + WebSocketGuid));
        return Convert.ToBase64String(hash);
    }

    /// <summary>
    /// Close 状态码合法性（RFC 6455 §7.4 + IANA 注册范围）。
    /// 1004/1005/1006/1015 等保留码不得出现在帧中（P1-3）。
    /// </summary>
    private static bool IsValidCloseCode(ushort code) =>
        code == 1000 || code == 1001 || code == 1002 || code == 1003 ||
        (code >= 1007 && code <= 1014) ||
        (code >= 3000 && code <= 4999);

    /// <summary>按逗号分词做大小写不敏感匹配（Connection 头可能是 "keep-alive, Upgrade"）。</summary>
    private static bool HeaderContainsToken(string? value, string token)
    {
        if (string.IsNullOrEmpty(value)) return false;
        foreach (string part in value!.Split(','))
            if (part.Trim().Equals(token, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    /// <summary>
    /// 解析 Sec-WebSocket-Extensions：只接受客户端请求过的 permessage-deflate，
    /// 参数按 token 精确比对，服务端返回未请求的参数或重复扩展按 1002 失败（P1-2）。
    /// 只在握手阶段执行一次，不进入接收热路径。
    /// </summary>
    private void ParseExtensions(string? header)
    {
        Compression = CompressionMethod.None;
        DeflateServerNoContextTakeover = false;
        ClientNoContextTakeover = false;
        ClientMaxWindowBits = 15;
        if (string.IsNullOrWhiteSpace(header)) return;

        // 没请求扩展却收到扩展：RFC 6455 §9.1 要求客户端让握手失败，不能默默接受
        if (!CompressionEnabled)
            throw new WebSocketException(CloseStatusCode.MandatoryExtension,
                $"已禁用压缩，但服务端返回了扩展：{header!.Trim()}");

        bool seenDeflate = false;
        foreach (string part in header!.Split(','))
        {
            string[] pieces = part.Split(';');
            string name = pieces[0].Trim();
            if (name.Length == 0) continue;

            if (!name.Equals("permessage-deflate", StringComparison.OrdinalIgnoreCase))
                throw new WebSocketException(CloseStatusCode.MandatoryExtension, $"服务端返回了未请求的扩展：{name}");

            if (seenDeflate)
                throw new WebSocketException(CloseStatusCode.ProtocolError, "响应包含多个 permessage-deflate 扩展");
            seenDeflate = true;
            Compression = CompressionMethod.Deflate;

            for (int i = 1; i < pieces.Length; i++)
            {
                string p = pieces[i].Trim();
                if (p.Length == 0) continue;
                int eq = p.IndexOf('=');
                string pname = (eq < 0 ? p : p.Substring(0, eq)).Trim();
                string? pval = eq < 0 ? null : p.Substring(eq + 1).Trim();

                if (pname.Equals("server_no_context_takeover", StringComparison.OrdinalIgnoreCase))
                {
                    if (pval != null)
                        throw new WebSocketException(CloseStatusCode.ProtocolError, "server_no_context_takeover 不应带值");
                    DeflateServerNoContextTakeover = true;
                }
                else if (pname.Equals("server_max_window_bits", StringComparison.OrdinalIgnoreCase))
                {
                    if (pval == null || !int.TryParse(pval, out int bits) || bits < 8 || bits > 15)
                        throw new WebSocketException(CloseStatusCode.ProtocolError, "server_max_window_bits 必须是 8~15");
                }
                else if (pname.Equals("client_max_window_bits", StringComparison.OrdinalIgnoreCase))
                {
                    // 客户端请求时未带值，服务端可回带 8~15；小于 15 时我们的 deflater
                    // （固定 15 位窗口）可能产出服务端解不动的引用，出站压缩会因此自动关闭
                    if (pval != null)
                    {
                        if (!int.TryParse(pval, out int bits) || bits < 8 || bits > 15)
                            throw new WebSocketException(CloseStatusCode.ProtocolError, "client_max_window_bits 必须是 8~15");
                        ClientMaxWindowBits = bits;
                    }
                }
                else if (pname.Equals("client_no_context_takeover", StringComparison.OrdinalIgnoreCase))
                {
                    if (pval != null)
                        throw new WebSocketException(CloseStatusCode.ProtocolError, "client_no_context_takeover 不应带值");
                    ClientNoContextTakeover = true;
                }
                else
                {
                    // 客户端未请求的参数（如 client_no_context_takeover）必须拒绝（RFC 6455 §9.1）
                    throw new WebSocketException(CloseStatusCode.ProtocolError, $"服务端返回了未请求的扩展参数：{pname}");
                }
            }
        }
    }

    /// <summary>
    /// 校验 Sec-WebSocket-Protocol：只能回一个、且必须是我们请求过的。
    /// RFC 6455 §4.1 要求客户端在服务端返回未请求的子协议时让握手失败，
    /// 否则上层会拿错误的协议语义去解析数据。
    /// </summary>
    private void ParseSubProtocol(string? header)
    {
        SubProtocol = null;
        if (string.IsNullOrWhiteSpace(header)) return;

        string value = header!.Trim();
        if (value.IndexOf(',') >= 0)
            throw new WebSocketException(CloseStatusCode.ProtocolError,
                $"握手响应只能返回一个子协议，实际为：{value}");

        bool requested = false;
        foreach (string p in _protocols)
            if (p.Equals(value, StringComparison.Ordinal)) { requested = true; break; }

        if (!requested)
            throw new WebSocketException(CloseStatusCode.ProtocolError,
                _protocols.Length == 0
                    ? $"未请求任何子协议，服务端却返回了：{value}"
                    : $"服务端返回了未请求的子协议：{value}");

        SubProtocol = value;
    }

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

    /// <summary>
    /// 唯一的关闭通知出口：本地 CloseAsync、对端 Close 帧、接收异常三条路径都走这里，
    /// 用 Interlocked 保证订阅方的 OnClose 只执行一次（清理逻辑不会重复跑，也不会漏跑）。
    /// </summary>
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

    private void RaiseClose(ushort code, string reason, bool wasClean)
    {
        var h = OnClose;
        if (h == null) return;
        try { h(this, new CloseEventArgs(code, reason, wasClean)); }
        catch (Exception ex) { ReportHandlerError(nameof(OnClose), ex); }
    }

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

    private void InvokeMessage(EventHandler<MessageEventArgs> h, byte[] data, bool isText)
    {
        bool prev = _inReceiveCallback;
        _inReceiveCallback = true;
        try { h(this, new MessageEventArgs(data, isText)); }
        catch (Exception ex) { ReportHandlerError(nameof(OnMessage), ex); }
        finally { _inReceiveCallback = prev; }
    }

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

    private void InvokeTraffic(Action<string, string, byte[]> h, string direction, string label, byte[] data)
    {
        try { h(direction, label, data); }
        catch (Exception ex) { ReportHandlerError(nameof(Traffic), ex); }
    }

    /// <summary>给不可取消的阻塞操作套上超时；超时先执行 onTimeout 打断底层 IO，再抛 TimeoutException。</summary>
    private static async Task WithTimeoutAsync(Task task, int timeoutMs, CancellationToken ct, string message, Action onTimeout)
    {
        if (timeoutMs > 0)
        {
            // task 先完成时取消 delay，避免每个连接遗留一个挂到超时的 timer（默认 10s）
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var delay = Task.Delay(timeoutMs, timeoutCts.Token);
            if (await Task.WhenAny(task, delay).ConfigureAwait(false) != task)
            {
                onTimeout();
                ObserveFault(task);
                ct.ThrowIfCancellationRequested();
                throw new TimeoutException(message);
            }
            timeoutCts.Cancel();
        }
        await task.ConfigureAwait(false);
    }

    private static async Task<T> WithTimeoutAsync<T>(Task<T> task, int timeoutMs, CancellationToken ct, string message, Action onTimeout)
    {
        if (timeoutMs > 0)
        {
            // 同上：task 先完成时取消 delay timer（P3）
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var delay = Task.Delay(timeoutMs, timeoutCts.Token);
            if (await Task.WhenAny(task, delay).ConfigureAwait(false) != task)
            {
                onTimeout();
                ObserveFault(task);
                ct.ThrowIfCancellationRequested();
                throw new TimeoutException(message);
            }
            timeoutCts.Cancel();
        }
        return await task.ConfigureAwait(false);
    }

    /// <summary>超时放弃等待后，仍要观察被遗弃任务的异常，避免 UnobservedTaskException 噪声。</summary>
    private static void ObserveFault(Task task) =>
        task.ContinueWith(static t => { _ = t.Exception; }, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);

    // 解压输出的中转缓冲：单接收者独占（与 _fragments 同样的线程模型），跨消息复用。
    // .NET Framework 的 Stream.CopyTo 每次调用都 new byte[81920]，压缩行情下是主要 Gen0 分配源；
    // 这里改用 Read 循环 + 复用缓冲，微基准 3 万次实测 100ms/GC0=429 → 49ms/GC0=43。
    private readonly byte[] _inflateBuffer = new byte[16 * 1024];

    // 帧头/扩展长度解析的 scratch（至少 8 字节），跨帧复用，消除每帧 new byte[2]/[8]（P2）
    private readonly byte[] _frameScratch = new byte[8];

    private const int MaxResponseHeadLength = 32 * 1024;
    private const int ResponseReadChunk = 4 * 1024;

    /// <summary>
    /// 读 Upgrade 响应头。旧实现逐字节 ReadAsync（一次握手 300~800 次异步调用），
    /// 之后 ToArray + 两次 BlockCopy 切 head/rest，再 IndexOf 重扫一遍。
    /// 这里改为按 4KB 分块读、只扫描新增字节（回退 3 字节处理跨块边界），
    /// head 直接以 (buffer, offset, count) 交给解析器，全流程只剩 rest 一次拷贝，
    /// 而且 rest 通常为 0 字节（P1-11）。
    /// </summary>
    private static async Task<(HttpResponse, byte[])> ReadResponseHeadAsync(Stream s, CancellationToken ct)
    {
        byte[] buf = new byte[ResponseReadChunk];
        int filled = 0;
        int scanned = 0;   // 已确认不含 CRLFCRLF 的前缀长度

        while (true)
        {
            if (filled == buf.Length)
            {
                if (buf.Length >= MaxResponseHeadLength) throw new IOException("响应头过长");
                Array.Resize(ref buf, Math.Min(buf.Length * 2, MaxResponseHeadLength));
            }

            int n = await s.ReadAsync(buf, filled, buf.Length - filled, ct).ConfigureAwait(false);
            if (n == 0) throw new IOException("握手时连接被关闭");
            filled += n;

            for (int i = Math.Max(0, scanned - 3); i + 3 < filled; i++)
            {
                if (buf[i] != 13 || buf[i + 1] != 10 || buf[i + 2] != 13 || buf[i + 3] != 10) continue;

                int headLen = i + 4;
                int restLen = filled - headLen;
                byte[] rest = restLen == 0 ? [] : new byte[restLen];
                if (restLen > 0) Buffer.BlockCopy(buf, headLen, rest, 0, restLen);
                return (HttpResponse.Parse(buf, 0, headLen), rest);
            }
            scanned = filled;
        }
    }

    // ── 发送 ──
    public Task SendAsync(byte[] data, CancellationToken ct = default) =>
        SendDataAsync(Opcode.Text, data, "TEXT", ct);

    /// <summary>发送时对 Traffic 显示层指定标签（如 AUTH / SUB）。</summary>
    public Task SendAsync(byte[] data, string label, CancellationToken ct = default) =>
        SendDataAsync(Opcode.Text, data, label, ct);

    public Task SendAsync(string data, CancellationToken ct = default)
    {
        if (data == null) throw new ArgumentNullException(nameof(data));
        return SendDataAsync(Opcode.Text, Encoding.UTF8.GetBytes(data), "TEXT", ct);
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
        RaiseTraffic(">>>", label, data);     // Traffic 始终显示压缩前的原文
        await WriteFrameAsync(frame, ct).ConfigureAwait(false);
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

    public async Task PingAsync(CancellationToken ct = default)
    {
        EnsureOpen();
        RaiseTraffic(">>>", "PING", []);
        await WriteFrameAsync(WebSocketFrame.CreatePing(true), ct).ConfigureAwait(false);
    }

    /// <summary>
    /// 写出一个帧。所有出站帧必须串行化（P0-1）。
    /// 序列化与掩码在锁外完成，临界区里只剩一次受 IO 守卫保护的写 IO。
    /// dropIfBusy=true 用于接收循环内部生成的控制帧：拿不到锁就丢弃，绝不卡住收包。
    /// writeTimeoutMs 为非守卫路径（控制帧/关闭帧）的写 IO 超时上限，避免底层写阻塞时卡死调用线程。
    /// </summary>
    private async Task<bool> WriteFrameAsync(WebSocketFrame frame, CancellationToken ct,
        bool dropIfBusy = false, bool armGuard = true, int writeTimeoutMs = 0)
    {
        byte[] bytes = frame.ToArray();          // 纯计算，不触碰共享状态，放锁外可缩短临界区

        if (!await AcquireSendLockAsync(ct, dropIfBusy).ConfigureAwait(false))
            return false;

        try
        {
            // 拿到锁后再取流：等待期间可能已被 CloseAsync/Dispose 释放（P0-2）
            var s = _tls ?? throw new InvalidOperationException("连接已关闭");
            // 守卫必须在拿到锁之后才启动：避免把并发发送的排队时间算进超时，
            // 也避免排队线程超时后触发 AbortSocket 切断正在写的大帧。
            return await WriteFrameLockedAsync(s, bytes, ct, armGuard && !dropIfBusy, writeTimeoutMs)
                .ConfigureAwait(false);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    /// <summary>获取发送锁；dropIfBusy=true 时最多等 ControlFrameTimeout，超时返回 false。</summary>
    private async Task<bool> AcquireSendLockAsync(CancellationToken ct, bool dropIfBusy)
    {
        if (dropIfBusy)
            return await _sendLock.WaitAsync(ControlFrameTimeout, ct).ConfigureAwait(false);

        await _sendLock.WaitAsync(ct).ConfigureAwait(false);
        return true;
    }

    /// <summary>持锁执行写 IO：武装守卫、写字节、按守卫类型决定是否做中断异常转换。</summary>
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

    /// <summary>
    /// 线程池执行同步写。BouncyCastle 的 TlsStream 只实现同步 Read/Write，且 net472 上
    /// BeginWrite 与挂起的 ReadAsync 共用 async-active 信号量，直接 WriteAsync 会卡到对端断开；
    /// 放线程池可绕开该信号量。ct 不中断已启动的同步写，真正打断靠守卫的 AbortSocket。
    /// </summary>
    private static async Task WriteRawAsync(Stream s, byte[] bytes, CancellationToken ct)
    {
        await Task.Run(() =>
        {
            s.Write(bytes, 0, bytes.Length);
            s.Flush();
        }, ct).ConfigureAwait(false);
    }

    // ── 接收 ──
    // 分片重组缓冲：跨消息复用（SetLength(0) 保留容量），不随每帧重新分配。
    // 用可重入的 Monitor 保护：接收线程在 _receiveLock 内调用这些方法，
    // CloseAsync/Dispose/发送失败路径则可能并发清理，必须串行化对 MemoryStream 的访问。
    private readonly object _fragmentsLock = new();
    private readonly MemoryStream _fragments = new();
    private bool _fragmentsCompressed;
    private bool _fragmentsText;
    private bool _fragmenting;   // 是否处于一条未完成的分片消息中（P1-3）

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
    public async Task<byte[]?> ReceiveAsync(CancellationToken ct = default)
    {
        EnsureOpen();
        // 整个接收状态机串行化：帧头 scratch、解压中转缓冲、分片重组缓冲都是可复用的独占状态，
        // 并发两个 ReceiveAsync/ReceiveLoopAsync 会互相踩踏。锁内全程不调用用户回调以外的阻塞操作。
        await _receiveLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
        _recvGuard.Enter(ct, ReceiveTimeout);
        try
        {
            while (State == WebSocketState.Open)
            {
            var (opcode, isFinal, compressed, payload) = await ReadFrameAsync(ct).ConfigureAwait(false);

            switch (opcode)
            {
                case Opcode.Text:
                case Opcode.Binary:
                    // 新的数据帧意味着上一条分片消息被中止，按协议错误处理（P1-3）
                    if (HasFragment())
                        throw new WebSocketException(CloseStatusCode.ProtocolError, "新的数据帧打断了未完成的分片消息");
                    if (isFinal)
                    {
                        // 未压缩帧直接返回解析器给的数组，零拷贝；压缩帧才解压
                        byte[] msg = compressed ? Inflate(payload, payload.Length) : payload;
                        RaiseTraffic("<<<", "DATA", msg, inReceive: true);
                        RaiseMessage(msg, opcode == Opcode.Text);
                        Interlocked.Increment(ref _messagesReceived);
                        return msg;
                    }
                    // 压缩上下文按「消息」生效：首帧的 rsv1 只代表整条消息压缩，
                    // 必须整条重组后再解压，不能逐帧解（P0-5）
                    BeginFragment(compressed, opcode == Opcode.Text, payload);
                    break;

                case Opcode.Cont:
                    if (!HasFragment())
                        throw new WebSocketException(CloseStatusCode.ProtocolError, "收到续帧但没有起始的分片消息");
                    AppendFragment(payload);
                    if (isFinal)
                    {
                        byte[] whole = EndFragment(out bool isText);
                        RaiseTraffic("<<<", "DATA", whole, inReceive: true);
                        RaiseMessage(whole, isText);
                        Interlocked.Increment(ref _messagesReceived);
                        return whole;
                    }
                    break;

                case Opcode.Ping:
                    RaiseTraffic("<<<", "PING", payload, inReceive: true);
                    // 回 pong 是控制帧：若发送锁被业务发送占用超过 ControlFrameTimeout，宁可不回也不阻塞收包
                    await WriteFrameAsync(WebSocketFrame.CreatePong(payload), ct,
                        dropIfBusy: true, writeTimeoutMs: ControlFrameTimeout).ConfigureAwait(false);
                    break;

                case Opcode.Pong:
                    RaiseTraffic("<<<", "PONG", payload, inReceive: true);
                    break;

                case Opcode.Close:
                    RaiseTraffic("<<<", "CLOSE", payload, inReceive: true);
                    if (payload.Length == 1)
                        throw new WebSocketException(CloseStatusCode.ProtocolError, "Close 帧载荷不能只有 1 字节");
                    ushort code = payload.Length >= 2 ? BinaryUtil.ReadUInt16BE(payload) : (ushort)CloseStatusCode.NoStatus;
                    if (!IsValidCloseCode(code))
                        throw new WebSocketException(CloseStatusCode.ProtocolError, $"非法的 Close 状态码：{code}");
                    string reason;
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
                    State = WebSocketState.Closed;
                    // 回 Close 帧时流还在；回完立刻释放传输层，不留半开的 socket 给对端
                    await TrySendCloseFrameAsync(code).ConfigureAwait(false);
                    TearDown();
                    ResetFragments();
                    NotifyClose(code, reason, true);
                    return null;

                default:
                    throw new WebSocketException(CloseStatusCode.ProtocolError, $"保留或未知的操作码：0x{(int)opcode:X}");
            }
            }
            return null;
        }
        catch (Exception ex)
        {
            // 超时/取消会让 AbortSocket 打断底层阻塞读，这里把结果转成对应异常
            // （该分支内部已经 TearDown + 通知关闭，然后直接抛出，不会走到下面）
            ThrowIoInterrupted(isReceive: true, ReceiveTimeout, ct, _recvGuard);

            // 其余都是终止性异常：协议错误 1002、非法数据 1007、超长 1009 等。
            // 必须在这里收尾——直接调用 ReceiveAsync 的调用方不会经过 ReceiveLoopAsync 的清理路径，
            // 否则对象会停在 Open、socket 与分片缓冲都留着，下一次 ReceiveAsync 还在坏流上继续读。
            // 本地主动关闭（CloseAsync/Dispose）不在此通知，由发起方用真实 code/reason 通知。
            if (Volatile.Read(ref _closeIntent) == 0)
            {
                var code = (ex as WebSocketException)?.Code ?? CloseStatusCode.Abnormal;
                // 尽力让对端看到关闭原因；1006 等保留码不能出现在帧里
                if (IsValidCloseCode((ushort)code))
                    await TrySendCloseFrameAsync((ushort)code).ConfigureAwait(false);
                TearDown();
                ResetFragments();
                NotifyClose((ushort)code, ex.Message, false);
            }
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

    /// <summary>持续接收，触发 OnMessage / OnClose，直到服务器关闭或取消。</summary>
    public async Task ReceiveLoopAsync(CancellationToken ct = default)
    {
        try
        {
            while (!ct.IsCancellationRequested && IsOpen)
                await ReceiveAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // 取消由 ReceiveAsync 内部的 IO 守卫处理（关 socket + 通知），这里只负责重抛。
            // 注意：net472 上要打断阻塞读必须关 socket，所以取消后连接不可复用。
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
        using var outMs = new LimitedMemoryStream(EstimateCapacity(srcLen), maxOut);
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
    private static int EstimateCapacity(int compressedLen)
    {
        long estimate = (long)compressedLen * 4;
        if (estimate < 256) estimate = 256;
        if (estimate > 1 << 21) estimate = 1 << 21;   // 上限 2MB，避免小包预留过大缓冲
        return (int)estimate;
    }

    private async Task TrySendCloseFrameAsync(ushort code)
    {
        try { await WriteFrameAsync(WebSocketFrame.CreateClose(code, ""), default,
            dropIfBusy: true, writeTimeoutMs: ControlFrameTimeout).ConfigureAwait(false); }
        catch { /* 忽略：关闭帧是尽力而为，失败不应阻断收尾 */ }
    }

    // ── 关闭 ──
    public async Task CloseAsync(CloseStatusCode code = CloseStatusCode.Normal, string reason = "", CancellationToken ct = default)
    {
        if (State == WebSocketState.Closed) return;

        // 出站同样受 RFC 6455 §7.4 约束：1004/1005/1006/1015 等保留码不得出现在帧里。
        // 控制帧载荷上限 125 字节 = 2 字节状态码 + ≤123 字节原因。
        if (!IsValidCloseCode((ushort)code))
            throw new ArgumentOutOfRangeException(nameof(code), code,
                "关闭码必须是 1000-1003、1007-1014 或 3000-4999（1004/1005/1006/1015 为保留码）");
        if (reason == null) throw new ArgumentNullException(nameof(reason));
        int reasonBytes = Encoding.UTF8.GetByteCount(reason);
        if (reasonBytes > 123)
            throw new ArgumentException($"关闭原因最多 123 字节（UTF-8），当前 {reasonBytes} 字节", nameof(reason));

        // 在入口处捕获：若本次调用来自 OnMessage/Traffic 回调，接收锁由自己这一侧持有，
        // 等对端 Close 只会卡到超时。await 之后 continuation 会换线程，那时再查标记就晚了。
        bool fromReceiveCallback = _inReceiveCallback;

        // 先写入本地关闭参数，再声明「本地主动关闭」、再关 socket：
        // 这样接收循环随后失败时读到的是同一组 code/reason，不会用 Normal/"" 抢占 OnClose
        _localCloseCode = (ushort)code;
        _localCloseReason = reason;
        _localCloseWasClean = true;
        Interlocked.Exchange(ref _closeIntent, 1);
        State = WebSocketState.Closing;
        RaiseTraffic(">>>", "CLOSE", []);
        try
        {
            // 关闭帧写出必须有时限：对端不读时不能把调用方卡死
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (CloseTimeout > 0) cts.CancelAfter(CloseTimeout);
            await WriteFrameAsync(WebSocketFrame.CreateClose((ushort)code, reason), cts.Token,
                armGuard: false, writeTimeoutMs: CloseTimeout).ConfigureAwait(false);
        }
        catch { /* 忽略：对端可能已经断开 */ }
        finally
        {
            // 等对端回 Close 再释放 socket，否则对端常因 RST 读不到关闭帧，把这侧记成异常断开
            if (WaitForPeerClose && !fromReceiveCallback) await WaitPeerCloseAsync().ConfigureAwait(false);

            TearDown();     // 无论 Close 帧是否写出，TLS 流与 socket 都必须释放（P0-2）
            ResetFragments();
            // 本地关闭同样要通知订阅方，否则依赖 OnClose 做清理的调用方永远等不到（P1-8）
            NotifyClose(_localCloseCode, _localCloseReason, _localCloseWasClean);
        }
    }

    /// <summary>
    /// 等对端回 Close 帧，整体受 <see cref="CloseTimeout"/> 约束。
    /// 已有接收者在读时只等它的关闭通知（不能抢锁，否则会把接收循环卡住）；
    /// 没有接收者时自己把剩余帧读掉，数据帧直接丢弃。
    /// </summary>
    private async Task WaitPeerCloseAsync()
    {
        if (CloseTimeout <= 0) return;

        // 在 OnMessage/Traffic 回调里被调用：接收锁由本线程持有，等对端 Close 只会卡到超时
        if (_inReceiveCallback) return;

        if (_receiveLock.CurrentCount == 0)
        {
            using var cts = new CancellationTokenSource();
            var delay = Task.Delay(CloseTimeout, cts.Token);
            await Task.WhenAny(_closedTcs.Task, delay).ConfigureAwait(false);
            cts.Cancel();     // 通知先到时取消计时器，别让它挂到超时
            return;
        }

        // 拿不到锁说明刚好有接收者进场，交给它处理
        if (!await _receiveLock.WaitAsync(0).ConfigureAwait(false)) return;

        using var timeoutCts = new CancellationTokenSource();
        timeoutCts.CancelAfter(CloseTimeout);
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
        finally
        {
            _receiveLock.Release();
        }
    }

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
