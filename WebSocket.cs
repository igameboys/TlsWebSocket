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
public sealed partial class WebSocket : IDisposable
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
    // ct 用 Register（struct，无 Task 分配）；有超时时每轮新建绑定 (this, GuardState) 的 Timer，
    // 因为 net472/netstandard2.0 的 Timer.Change 无法更换回调 state。默认超时为 0，热路径不触发分配。
    private readonly IoGuard _recvGuard;
    private readonly IoGuard _sendGuard;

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

    /// <summary>解析并校验 WebSocket URL。</summary>
    /// <param name="url">ws:// 或 wss:// 形式的地址。</param>
    /// <returns>解析后的 Uri。</returns>
    /// <remarks>业务规则：空地址或不支持的协议直接拒绝，避免后续用错误的默认端口连接。</remarks>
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

    /// <summary>用于 DNS 解析、SNI 与证书校验的 ASCII 主机名。</summary>
    /// <remarks>
    /// 业务规则：IPv6 字面量用 DnsSafeHost 去掉方括号；国际化域名用 IdnHost 转 Punycode，
    /// 以满足 RFC 6066 对 SNI 的 ASCII 要求，并与证书 SAN 中的 Punycode 匹配；FQDN 末尾根点一并去除。
    /// </remarks>
    private string ConnectHost => IPAddress.TryParse(_uri.DnsSafeHost, out _)
        ? _uri.DnsSafeHost
        : StripRootDot(_uri.IdnHost);

    /// <summary>HTTP Host 首部使用的主机名（IPv6 保留方括号，IDN 转 Punycode）。</summary>
    private string HostHeader => IPAddress.TryParse(_uri.DnsSafeHost, out _)
        ? _uri.Host
        : StripRootDot(_uri.IdnHost);

    /// <summary>去掉 FQDN 末尾的根点，使 SNI、Host 与证书校验口径一致。</summary>
    /// <param name="host">规范化后的域名。</param>
    private static string StripRootDot(string host) =>
        host.Length > 1 && host[host.Length - 1] == '.' ? host.Substring(0, host.Length - 1) : host;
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

    /// <summary>添加一个自定义握手首部（如 Origin、User-Agent）。</summary>
    /// <param name="name">首部名，仅允许 RFC 7230 tchar 且不能是库保留首部。</param>
    /// <param name="value">首部值，不能包含 CR/LF。</param>
    /// <remarks>业务规则：拒绝保留首部与非法字符，避免破坏握手语义或造成首部注入（P1-1）。</remarks>
    public void SetUserHeader(string name, string value)
    {
        ValidateHeaderName(name);
        ValidateHeaderValue(value);
        if (ReservedHeaders.Contains(name))
            throw new ArgumentException($"首部 {name} 由库内部控制，不能自定义", nameof(name));

        _customHeaders[name] = value;
    }

    /// <summary>校验首部名仅含 RFC 7230 §3.2.6 允许的 tchar 字符。</summary>
    /// <param name="name">待校验的首部名。</param>
    private static void ValidateHeaderName(string name)
    {
        if (string.IsNullOrEmpty(name)) throw new ArgumentException("首部名不能为空", nameof(name));
        foreach (char c in name)
            if (!IsHeaderNameChar(c))
                throw new ArgumentException($"首部名含有非法字符 '{c}'", nameof(name));
    }

    /// <summary>校验首部值不含 CR/LF，防止 HTTP 首部注入。</summary>
    /// <param name="value">待校验的首部值。</param>
    private static void ValidateHeaderValue(string value)
    {
        if (value == null) throw new ArgumentNullException(nameof(value));
        foreach (char c in value)
            if (c == '\r' || c == '\n')
                throw new ArgumentException("首部值不能包含 CR 或 LF", nameof(value));
    }

    /// <summary>判断字符是否为 RFC 7230 §3.2.6 定义的 HTTP token 字符（tchar）。</summary>
    /// <param name="c">待检查字符。</param>
    private static bool IsHeaderNameChar(char c) =>
        (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
        c is '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or
                 '^' or '_' or '`' or '|' or '~';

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

}
