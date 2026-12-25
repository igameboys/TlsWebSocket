using Org.BouncyCastle.Tls;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using TlsWebSocket.Net;

namespace TlsWebSocket;

/// <summary>连接建立部分：DNS 缓存与解析、TCP/TLS 握手、Upgrade 协商及扩展解析。</summary>
public sealed partial class WebSocket
{
    // DNS 结果缓存：key 为主机名。断线重连、成百上千条长连接会对同一域名反复解析，
    // 缓存一小段时间即可把解析次数压到最低；同名的并发解析用 DnsInflight 合并成一次。
    // 缓存条目设硬上限，避免长期运行的进程连接大量不同域名时静态字典无限增长。
    private const int MaxDnsCacheEntries = 512;

    private sealed class DnsCacheEntry
    {
        public IPAddress[] Addresses = Array.Empty<IPAddress>();
        public long ExpiresAtMs;
        public long CreatedAtMs;
    }

    private static readonly ConcurrentDictionary<string, DnsCacheEntry> DnsCache = new(StringComparer.OrdinalIgnoreCase);
    // 用 Lazy 包装：GetOrAdd 的工厂可能被并发调用多次，只有存进去的那个才允许真正发起解析
    private static readonly ConcurrentDictionary<string, Lazy<Task<IPAddress[]>>> DnsInflight = new(StringComparer.OrdinalIgnoreCase);
    // ── 连接 ──

    /// <summary>
    /// 解析主机地址：IP 直连跳过解析；命中缓存直接返回；否则在独立线程上解析（同名并发解析合并为一次），
    /// 整个解析受 <see cref="ConnectTimeout"/> 预算约束。
    /// </summary>
    private async Task<IPAddress[]> ResolveAddressesAsync(int budget, CancellationToken ct)
    {
        // ConnectHost 统一 IPv6 去方括号、IDN 转 Punycode，作为缓存 key 与解析目标
        string host = ConnectHost;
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

        CacheDnsAddresses(host, addresses, cacheMs);
        return addresses;
    }

    /// <summary>写入 DNS 缓存，并在达到容量上限时清理过期/最旧条目。</summary>
    /// <param name="host">主机名。</param>
    /// <param name="addresses">解析结果。</param>
    /// <param name="cacheMs">缓存时长（毫秒），&lt;=0 表示不缓存。</param>
    /// <remarks>业务规则：缓存是静态共享的，必须有界，否则长生命周期进程访问大量域名会持续占用内存。</remarks>
    private static void CacheDnsAddresses(string host, IPAddress[] addresses, int cacheMs)
    {
        if (cacheMs <= 0) return;
        long now = NowMs();
        if (DnsCache.Count >= MaxDnsCacheEntries)
            PruneDnsCache(now);
        DnsCache[host] = new DnsCacheEntry
        {
            Addresses = addresses,
            CreatedAtMs = now,
            ExpiresAtMs = now + cacheMs,
        };
    }

    /// <summary>清理过期缓存；若仍超上限则按写入时间淘汰最早的一半。</summary>
    /// <param name="nowMs">当前单调时钟毫秒值。</param>
    /// <remarks>
    /// 分支：先删过期条目覆盖大多数场景；极端情况下（大量域名在 TTL 内涌入）
    /// 淘汰最旧的一半以把容量压回上限之下，O(n) 但触发频率极低。
    /// </remarks>
    private static void PruneDnsCache(long nowMs)
    {
        foreach (var kv in DnsCache)
            if (kv.Value.ExpiresAtMs <= nowMs)
                DnsCache.TryRemove(kv.Key, out _);

        if (DnsCache.Count < MaxDnsCacheEntries) return;

        var oldest = new List<KeyValuePair<string, long>>(DnsCache.Count);
        foreach (var kv in DnsCache)
            oldest.Add(new KeyValuePair<string, long>(kv.Key, kv.Value.CreatedAtMs));
        oldest.Sort((a, b) => a.Value.CompareTo(b.Value));

        int removeCount = Math.Max(1, oldest.Count / 2);
        for (int i = 0; i < removeCount && i < oldest.Count; i++)
            DnsCache.TryRemove(oldest[i].Key, out _);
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
        DnsCache.TryRemove(ConnectHost, out _);

        throw last ?? new WebSocketException(
            $"无法连接到 {_uri.Host}:{port}（已尝试 {addresses.Length} 个地址）");
    }

    /// <summary>建立连接：选择传输层、完成 Upgrade 握手并协商扩展；失败时统一清理并上报错误。</summary>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>
    /// 业务规则：只能在 New 状态连接；任何一步失败都必须 TearDown，避免重连循环泄漏句柄（P0-2）。
    /// </remarks>
    public async Task ConnectAsync(CancellationToken ct = default)
    {
        if (State != WebSocketState.New) throw new InvalidOperationException("只能在 New 状态连接");
        State = WebSocketState.Connecting;

        try
        {
            await EstablishTransportAsync(ct).ConfigureAwait(false);
            Stream ssl = _tls ?? throw new WebSocketException("传输流不可用：TLS 握手后未取得有效流");

            // 写出 Upgrade 请求与读响应都要套超时：net472 上 BC/NetworkStream 的 IO 不真正响应 ct，
            // 半开连接下可能永久阻塞，超时即关 socket 打断，避免 Connect() 卡死不返回。
            string key = await SendUpgradeRequestAsync(ssl, ct).ConfigureAwait(false);
            var (resp, rest) = await WithTimeoutAsync(ReadResponseHeadAsync(ssl, ct), HandshakeTimeout, ct,
                $"等待 Upgrade 响应超时（{HandshakeTimeout} ms）", AbortSocket).ConfigureAwait(false);

            // 先保存响应头：即便随后因 403 或校验失败抛异常，调用方仍能拿到诊断信息
            ResponseHeaders = resp.Headers;
            ValidateUpgradeResponse(resp, key);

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
            TearDown();
            State = WebSocketState.Closed;
            RaiseError(ex);
            throw;
        }
    }

    /// <summary>建立底层传输：外部流直接复用，自建连接则先 TCP 再按 scheme 决定是否 TLS。</summary>
    /// <param name="ct">取消令牌。</param>
    private async Task EstablishTransportAsync(CancellationToken ct)
    {
        if (_externalStream != null)
        {
            // 外部流：TCP/TLS 都由调用方完成，这里只做 Upgrade 握手
            _tls = _externalStream;
            Negotiated = IsSecure ? "外部流（TLS 由调用方完成）" : "外部流（明文，由调用方提供）";
            return;
        }

        int port = _uri.IsDefaultPort ? (_uri.Scheme == "wss" ? 443 : 80) : _uri.Port;
        await ConnectTcpAsync(port, ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();

        Stream raw = _tcp!.GetStream();
        if (IsSecure) await ConnectTlsAsync(raw, ct).ConfigureAwait(false);
        else
        {
            _tls = raw;
            Negotiated = "明文（无 TLS）";
        }
    }

    /// <summary>用 BouncyCastle 完成 TLS 握手并显式协商 ALPN。</summary>
    /// <param name="raw">已连接的 TCP 流。</param>
    /// <param name="ct">取消令牌。</param>
    /// <remarks>
    /// 业务规则：BC 握手是同步阻塞的，放独立线程执行（不走线程池，避免被饱和的池拖到超时），
    /// 再用超时 + 关 socket 兜底；握手结束后必须释放客户端证书的私钥句柄。
    /// </remarks>
    private async Task ConnectTlsAsync(Stream raw, CancellationToken ct)
    {
        // 传 ConnectHost：IPv6 去方括号、IDN 转 Punycode，
        // 既满足 SNI 的 ASCII 要求，也能与证书 SAN 的 iPAddress / dNSName 正确匹配
        var client = new AlpnTlsClient(ConnectHost, SslConfiguration.ApplicationProtocols,
            SslConfiguration.CheckCertificateRevocation, SslConfiguration.RemoteCertificateValidationCallback,
            SslConfiguration.ClientCertificates);
        var tls = new TlsClientProtocol(raw);
        // BC 2.7.0 的 Stream 属性返回内部字段 m_tlsStream，它在 CompleteHandshake() 中才创建。
        // 不能在握手前读取并缓存——那会永远拿到 null，导致写 Upgrade 请求时空引用。
        // 保存协议对象本身，供握手超时时强制中断阻塞读。
        _tlsProtocol = tls;
        try
        {
            await WithTimeoutAsync(RunOnDedicatedThread(() => tls.Connect(client)), HandshakeTimeout, ct,
                $"TLS 握手超时（{HandshakeTimeout} ms）", AbortSocket).ConfigureAwait(false);
            // 握手成功后重新读取：此时 m_tlsStream 才真正存在。
            _tls = tls.Stream ?? throw new WebSocketException("TLS 握手完成但未取得应用层流（BouncyCastle Stream 为空）");
            Negotiated = $"TLS (BouncyCastle) alpn={string.Join(",", SslConfiguration.ApplicationProtocols)}";
        }
        finally
        {
            client.Dispose();   // 握手结束后不再需要客户端证书的私钥句柄
        }
    }

    /// <summary>构造并写出 Upgrade 请求，返回用于校验 Sec-WebSocket-Accept 的随机 key。</summary>
    /// <param name="ssl">传输流。</param>
    /// <param name="ct">取消令牌。</param>
    private async Task<string> SendUpgradeRequestAsync(Stream ssl, CancellationToken ct)
    {
        byte[] request = BuildUpgradeRequest(out string key);
        await WithTimeoutAsync(WriteUpgradeRequestAsync(ssl, request, ct), HandshakeTimeout, ct,
            $"发送 Upgrade 请求超时（{HandshakeTimeout} ms）", AbortSocket).ConfigureAwait(false);
        return key;
    }

    /// <summary>手拼 RFC 6455 Upgrade 请求并返回 Sec-WebSocket-Key。</summary>
    /// <param name="key">输出随机 16 字节 Base64 的 Sec-WebSocket-Key。</param>
    /// <remarks>
    /// 业务规则：非默认端口必须写进 Host，否则虚拟主机路由/握手会被拒（P1-6）；
    /// 明确要求 server_no_context_takeover 与 client_no_context_takeover，
    /// 因为 BCL 的 DeflateStream 无法跨消息保留压缩窗口（详见 <see cref="CompressOutbound"/>）。
    /// </remarks>
    private byte[] BuildUpgradeRequest(out string key)
    {
        string hostHeader = _uri.IsDefaultPort ? HostHeader : $"{HostHeader}:{_uri.Port}";
        var req = new HttpRequest("GET", _uri.PathAndQuery, hostHeader);
        key = Convert.ToBase64String(BinaryUtil.RandomBytes(16));
        req.SetHeader("Upgrade", "websocket");
        req.SetHeader("Connection", "Upgrade");
        req.SetHeader("Sec-WebSocket-Key", key);
        req.SetHeader("Sec-WebSocket-Version", "13");
        if (_protocols.Length > 0)
            req.SetHeader("Sec-WebSocket-Protocol", string.Join(", ", _protocols));
        // server_no_context_takeover 是入站解压的前提：本实现按每条消息新建 inflater，
        // 若服务端保留窗口，跨消息回溯引用就会解不出来；client_no_context_takeover 是出站压缩的前提。
        if (CompressionEnabled)
            req.SetHeader("Sec-WebSocket-Extensions",
                "permessage-deflate; client_max_window_bits; server_no_context_takeover; client_no_context_takeover");
        req.SetHeader("Accept-Language", "zh-CN,zh;q=0.9");
        req.SetHeader("Accept-Encoding", "gzip, deflate, br, zstd");
        foreach (var (k, v) in _customHeaders) req.SetHeader(k, v);
        return req.ToBytes();
    }

    /// <summary>校验 101 响应：Upgrade/Connection 令牌与 Sec-WebSocket-Accept。</summary>
    /// <param name="resp">已解析的 Upgrade 响应。</param>
    /// <param name="key">本次请求发出的 Sec-WebSocket-Key。</param>
    /// <remarks>业务规则：101 不等于握手成功，必须校验这些字段，否则代理或伪造服务端可接管连接（P0-3）。</remarks>
    private static void ValidateUpgradeResponse(HttpResponse resp, string key)
    {
        if (resp.StatusCode != 101)
            throw new WebSocketException($"Upgrade 失败：HTTP {resp.StatusCode} {resp.StatusText}");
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
    /// <param name="header">响应头 Sec-WebSocket-Extensions 的值，可为 null。</param>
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
                ApplyExtensionParameter(pieces[i].Trim());
        }
    }

    /// <summary>解析并应用单个 permessage-deflate 扩展参数。</summary>
    /// <param name="rawParam">形如 server_no_context_takeover 或 client_max_window_bits=12 的参数文本。</param>
    /// <remarks>
    /// 业务规则：只接受协商允许的 4 个参数，窗口位数必须在 8~15；
    /// 无值参数带值、有值参数缺值或出现未知参数均按 1002 拒绝（RFC 6455 §9.1 / RFC 7692 §7.1）。
    /// </remarks>
    private void ApplyExtensionParameter(string rawParam)
    {
        if (rawParam.Length == 0) return;
        int eq = rawParam.IndexOf('=');
        string pname = (eq < 0 ? rawParam : rawParam.Substring(0, eq)).Trim();
        string? pval = eq < 0 ? null : rawParam.Substring(eq + 1).Trim();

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
            // 解压端使用 15 位窗口即可兼容 8~15 位压缩数据，无需记录该值
        }
        else if (pname.Equals("client_max_window_bits", StringComparison.OrdinalIgnoreCase))
        {
            // 客户端请求时未带值，服务端可回带 8~15；小于 15 时我们的 deflater
            // （固定 15 位窗口）可能产出服务端解不动的引用，出站压缩会因此自动关闭
            if (pval == null) return;
            if (!int.TryParse(pval, out int bits) || bits < 8 || bits > 15)
                throw new WebSocketException(CloseStatusCode.ProtocolError, "client_max_window_bits 必须是 8~15");
            ClientMaxWindowBits = bits;
        }
        else if (pname.Equals("client_no_context_takeover", StringComparison.OrdinalIgnoreCase))
        {
            if (pval != null)
                throw new WebSocketException(CloseStatusCode.ProtocolError, "client_no_context_takeover 不应带值");
            ClientNoContextTakeover = true;
        }
        else
        {
            throw new WebSocketException(CloseStatusCode.ProtocolError, $"服务端返回了未请求的扩展参数：{pname}");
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
    /// <summary>给不可取消的阻塞操作套上超时；超时先执行 onTimeout 打断底层 IO，再抛 TimeoutException。</summary>
    /// <param name="task">被保护的异步操作。</param>
    /// <param name="timeoutMs">超时毫秒数，&lt;=0 表示不限。</param>
    /// <param name="ct">取消令牌，取消时按取消处理而非超时。</param>
    /// <param name="message">超时异常消息。</param>
    /// <param name="onTimeout">超时回调，用于关闭底层 socket 打断阻塞 IO。</param>
    private static async Task WithTimeoutAsync(Task task, int timeoutMs, CancellationToken ct, string message, Action onTimeout)
    {
        await WaitForTaskOrTimeoutAsync(task, timeoutMs, ct, message, onTimeout).ConfigureAwait(false);
        await task.ConfigureAwait(false);
    }

    /// <summary>带返回值的超时包装，超时判定逻辑与非泛型重载共用。</summary>
    private static async Task<T> WithTimeoutAsync<T>(Task<T> task, int timeoutMs, CancellationToken ct, string message, Action onTimeout)
    {
        await WaitForTaskOrTimeoutAsync(task, timeoutMs, ct, message, onTimeout).ConfigureAwait(false);
        return await task.ConfigureAwait(false);
    }

    /// <summary>等待任务完成或超时；一旦超时就打断底层 IO 并抛出对应异常。</summary>
    /// <param name="task">被保护的异步操作。</param>
    /// <param name="timeoutMs">超时毫秒数，&lt;=0 直接返回，由调用方 await 原任务。</param>
    /// <param name="ct">取消令牌。</param>
    /// <param name="message">超时异常消息。</param>
    /// <param name="onTimeout">打断底层 IO 的回调。</param>
    /// <remarks>
    /// 业务规则：task 与超时几乎同时完成时优先认定 task 已完成，避免 AbortSocket 误杀刚建立的握手；
    /// 无论哪种路径都会取消 delay timer，避免每个连接遗留挂到超时的计时器。
    /// </remarks>
    private static async Task WaitForTaskOrTimeoutAsync(Task task, int timeoutMs, CancellationToken ct,
        string message, Action onTimeout)
    {
        if (timeoutMs <= 0) return;

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var delay = Task.Delay(timeoutMs, timeoutCts.Token);
        if (await Task.WhenAny(task, delay).ConfigureAwait(false) == task || task.IsCompleted)
        {
            timeoutCts.Cancel();
            return;
        }

        ObserveFault(task);
        onTimeout();
        ct.ThrowIfCancellationRequested();
        throw new TimeoutException(message);
    }

    /// <summary>超时放弃等待后，仍要观察被遗弃任务的异常，避免 UnobservedTaskException 噪声。</summary>
    private static void ObserveFault(Task task) =>
        task.ContinueWith(static t => { _ = t.Exception; }, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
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
}
