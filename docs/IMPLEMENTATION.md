# TlsWebSocket 实现笔记（内部）

> 本文档记录内部实现细节与设计取舍，面向维护者。面向使用者的文档见根目录 [README.md](../README.md)。
> 下文部分内容写于早期版本，文件名/属性可能已调整（例如 `Net/PrefixStream.cs` 已被 `Net/BufferedReadStream.cs` 取代），以代码为准。

## 为什么另建一个库

websocket-sharp 的类型划分很清晰（帧、载荷、事件参数、枚举分文件），值得沿用；
但它的 TLS 握手不设置 ALPN，直连 bet365 会被拦。本项目保留结构，替换传输层。

## 文件结构（与 websocket-sharp 对照）

| 文件 | 作用 | 对应 websocket-sharp |
|---|---|---|
| `WebSocket.cs` | 核心客户端：连接/握手/收发/事件 | `WebSocket.cs` |
| `WebSocketFrame.cs` | 帧序列化与解析 | `WebSocketFrame.cs` |
| `PayloadData.cs` | 载荷数据（含关闭码/原因） | `PayloadData.cs` |
| `WebSocketState.cs` | 连接状态枚举 | `WebSocketState.cs` |
| `CloseStatusCode.cs` | 关闭状态码 | `CloseStatusCode.cs` |
| `CompressionMethod.cs` | 压缩方式 | `CompressionMethod.cs` |
| `Opcode.cs` / `Fin.cs` / `Rsv.cs` / `Mask.cs` | 帧头各字段枚举 | 同名文件 |
| `ByteOrder.cs` | 字节序 | `ByteOrder.cs` |
| `MessageEventArgs.cs` | 消息事件参数 | `MessageEventArgs.cs` |
| `CloseEventArgs.cs` / `ErrorEventArgs.cs` | 关闭/错误事件参数 | 同名文件 |
| `WebSocketException.cs` | 异常（带关闭码） | `WebSocketException.cs` |
| `HttpBase.cs` / `HttpRequest.cs` / `HttpResponse.cs` | 握手 HTTP 消息 | 同名文件 |
| `Net/ClientSslConfiguration.cs` | TLS/ALPN 配置 | `Net/ClientSslConfiguration.cs` |
| `Net/BufferedReadStream.cs` | 预读缓冲，握手粘连字节作为初始内容 | （本项目新增） |
| `Net/ConcatStream.cs` | 把「载荷 + 00 00 FF FF」拼成只读流，解压时零拷贝输入 | （本项目新增） |
| `Net/LimitedMemoryStream.cs` | 解压输出的带上限内存流 | （本项目新增） |
| `Net/ServerCertificateValidator.cs` | 证书链 + 多 SAN + 通配符主机名校验 | （本项目新增） |
| `Net/AlertCodes.cs` | TLS alert 数值常量（规避 BC 版本命名差异） | （本项目新增） |
| `AlpnTlsClient.cs` | BouncyCastle TLS 客户端：ALPN、SNI、证书校验 | （本项目新增） |
| `Compat.cs` | net472 兼容层：Index/Range、KeyValuePair.Deconstruct、字节序/随机数 | （本项目新增） |
| `GlobalUsings.cs` | 补回隐式 using | （本项目新增） |

websocket-sharp 的 `Net/`（HTTP 服务器栈）和 `Server/`（WebSocket 服务端）与本场景无关，未移植。

## 公开 API 补充说明

`SslConfiguration.ApplicationProtocols` 决定 ALPN **请求**列表（默认 `http/1.1`）。
BouncyCastle 2.7.0 未暴露服务端实际选择的 ALPN，`Negotiated` 属性回显的是请求配置，不代表协商结果。
`CheckCertificateRevocation` 会真正传入证书链校验（默认 `false`，即 NoCheck）。
`EnabledSslProtocols` 仅兼容旧代码保留、已标记 `Obsolete`——TLS 版本由 BouncyCastle 协商，该属性不生效。

## 健壮性约定

1. **发送串行化**：所有出站帧共用一个 `SemaphoreSlim`，多线程并发 `SendAsync` 不会让帧字节交错；
   序列化/掩码在锁外完成，临界区只有一次 Write+Flush。接收循环内部生成的 pong/close 用 `ControlFrameTimeout` 兜底，
   拿不到锁就丢弃该控制帧，**绝不阻塞收包线程**。
2. **超时与释放**：连接、TLS 握手、等待 101、Close 写出都有上限，`ReceiveTimeout`/`SendTimeout` 给单次收发加上限（net472 上靠关闭 socket 打断阻塞调用）；
   任一环节失败都会释放 `TlsClientProtocol` 与 `TcpClient`，重连循环不会累积句柄。收发的超时/取消守卫互相独立，
   并发发送不会破坏接收循环的超时与取消语义。
3. **解压按「消息」而非「帧」**：分片先重组再 inflate（压缩流是消息级的）；握手显式要求
   `server_no_context_takeover`；解压失败抛 `WebSocketException(InvalidData)` 并以 1007 关闭，不回退成半截数据。
4. **握手校验**：`Sec-WebSocket-Accept` 必须等于 `Base64(SHA1(key + GUID))`，并校验 `Upgrade`/`Connection`；
   证书校验使用完整链（含服务端下发的中间证书）、逐条比对 SAN、通配符只允许匹配一级标签。
5. **规模上限**：64 位长度最高位必须为 0、控制帧 ≤125 字节且不可分片、单帧 ≤ `MaxFrameLength`、
   分片消息总量 ≤ `MaxMessageLength`；全部在 `new byte[len]` 之前判断，畸形长度只换来 1002/1009 而不会 OOM。
6. **关闭只通知一次**：`CloseAsync`、对端 Close 帧、接收异常三条路径都汇到同一个 `NotifyClose`，
   由 `Interlocked` 保证 `OnClose` 恰好触发一次（本地主动关闭也会通知）；关闭时同步释放 TLS 流、socket 与分片缓冲。
7. **事件处理器隔离**：`OnOpen`/`OnMessage`/`OnClose`/`OnError`/`Traffic` 任一处理器抛异常都只会转成 `OnError`，
   不再冒泡回接收/发送路径（过去一个写错的 UI 回调就会把连接判成故障）。
   接收热路径上的 `OnMessage`/`Traffic` 走「先判空、后进 try」的两段式，没有订阅者时不产生额外调用开销。

## 关键实现点

1. **ALPN**：`AlpnTlsClient.GetClientExtensions()` 里用
   `TlsExtensionsUtilities.AddAlpnExtensionClient()` 加入 `http/1.1`，同时加 SNI；这是能拿到 101 的关键。
   证书用 `X509Chain` 验链 + 主机名校验。实测关掉 ALPN 会返回 403。
2. **permessage-deflate**：握手请求带
   `Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits; server_no_context_takeover`；
   rsv1=1 的消息补回 `00 00 FF FF` 再用 `DeflateStream` 解压（按整条消息，不是按帧）。
3. **客户端帧掩码**：出站帧用随机 4 字节 key 逐字节 XOR（RFC 6455 要求）；随机源是共享的 `RandomNumberGenerator` 实例。
4. **控制帧**：收到 ping 自动回 pong；Close 帧回发并触发 `OnClose`。
5. **握手响应头**：按 4KB 分块读、只在新增字节上增量找 `\r\n\r\n`，响应头直接以 `(buffer, offset, count)` 交给解析器，
   整条握手路径只剩「粘连首帧」一次拷贝。
6. **接收预读缓冲**：一次底层读取填满 16KB 缓冲，帧头与载荷从内存切片，高频小帧的底层 IO 从每帧 2~3 次降到约每 16KB 一次。

## 1.0.2 之后的补充

- **协议错误收尾下沉到 `ReceiveAsync`**：之前只有 `ReceiveLoopAsync` 会 `TearDown + NotifyClose`，
  直接调 `ReceiveAsync` 的调用方遇到 1002/1007/1009 会留下 `State=Open` 的坏连接。现在 `ReceiveAsync`
  的 catch 分支先尽力回一帧对应关闭码（1006 等保留码不上线），再统一收尾；本地主动关闭（`_closeIntent`）除外。
- **关闭握手**：`WaitForPeerClose`（默认 true）在写完 Close 后等对端回 Close，受 `CloseTimeout` 约束。
  两个分支：`_receiveLock` 空闲时自己读帧（超时用 `CancellationToken.Register(AbortSocket)` 打断阻塞读）；
  已有接收者时只等 `_closedTcs`（`NotifyClose` 里 `TrySetResult`）。
- **回调内调 `CloseAsync` 不能自我等待**：`CloseAsync` 在**入口处**读取 `[ThreadStatic] _inReceiveCallback`
  并存入局部变量，`await` 之后 continuation 换线程，再查标记就失效了——这是踩过的坑，改动时别把捕获点挪到
  `WaitPeerCloseAsync` 里。
- **子协议**：`ParseSubProtocol` 校验「只回一个 + 必须请求过」，并把结果暴露到 `SubProtocol`。
- **证书回调**：`ServerCertificateValidator.Validate` 多了 `RemoteCertificateValidationCallback` 参数；
  有回调时先算出 `SslPolicyErrors` 再交给回调裁决，回调 `sender` 恒为 null（BC 没有 SslStream 对象）。
- **外部流**：`CreateFromStream` 把流存进 `_externalStream`，`ConnectAsync` 跳过 TCP/TLS 直接握手；
  `TearDown` 里补了「`_tls` 尚未接管时也要释放外部流」的兜底，避免 `CreateFromStream` 后直接 `Dispose` 泄漏。

## 第二批（可观测性 / 连接建立）

- **响应头**：`HttpResponse.Headers` 暴露内部字典；`Parse` 遇到同名头按 RFC 7230 §3.2.2 用 `", "` 合并
  （旧实现是后者覆盖前者，`Sec-WebSocket-Extensions` 分多行时会丢参数）。`WebSocket.ResponseHeaders`
  在读到响应头后**立即**赋值，403/校验失败也能读，用于排查 CDN 拦截（`cf-ray` 等）。
- **压缩开关**：`CompressionEnabled` 只影响两处——握手是否发 `Sec-WebSocket-Extensions`、以及
  `ParseExtensions` 是否把「收到扩展」判成失败（1010，与既有的「未请求扩展」分支保持一致）。
  注意 1010 是 `MandatoryExtension`，别改成 1002。
- **统计**：6 个 `long` 计数器用 `Interlocked` 维护，`Statistics` 每次读都是快照（`readonly struct`）。
  口径是**线上帧字节**：发送侧取 `bytes.Length`（含帧头/掩码），接收侧用 `FrameHeaderLength(len) + len` 估算
  （服务端帧不带掩码，帧头就是 2/4/10 字节）。控制帧计帧不计消息。
- **连接建立**：`ConnectTcpAsync` 先 `ResolveAddressesAsync` 取地址（IP 字面量直接跳过；命中
  `DnsCacheTimeout` 缓存直接返回；否则 `RunOnDedicatedThread` 里跑 `Dns.GetHostAddresses` 并套
  `WithTimeoutAsync`，因为 `AbortSocket` 对阻塞中的 DNS 无效；同名并发解析用 `DnsInflight` 合并成一次），
  再逐地址 `TcpClient(AddressFamily).ConnectAsync(IPAddress, port)`。
  解析与握手都不走线程池：调用方往往本身就是被长连接循环占满的线程池线程，若先排队等池内线程，
  `ConnectTimeout`/`HandshakeTimeout` 会被排队时间吃光，表现为 nslookup 毫秒级却报「DNS 解析超时」的假超时。
  单地址上限 `min(剩余预算, 5s)`，防止黑洞地址吃掉整个 `ConnectTimeout`；每次尝试前把 `_tcp` 指向当前 socket，
  这样 `AbortSocket` 仍能打断。全部失败时抛最后一个异常。

## 第三批（P2：出站压缩 / 双向 TLS / 多目标框架）

### 出站压缩

- 入站解压一直可用；出站压缩由 `CompressOutbound` 显式开启，`CompressThreshold`（默认 256 字节）控制最小长度。
- 压缩实现是**每消息一次性**的 `DeflateStream`，写完剥掉末尾 `00 00 FF FF`（RFC 7692 §7.2.1）。
- 生效条件收紧到 `IsOutboundCompressionActive`：`CompressOutbound && Compression == Deflate &&
  ClientNoContextTakeover && ClientMaxWindowBits >= 15`。原因是本实现的压缩器不复用上下文、窗口固定 15 位：
  服务端若声明 `client_max_window_bits < 15`，对端可能解不开；不满足条件时**自动退回明文**，
  而不是发一帧对端解析不了的压缩数据。判断点在 `SendDataAsync` 里，`Statistics` 与 `Traffic` 都按实际发出的字节计。

### 双向 TLS

- `ClientSslConfiguration.ClientCertificates`（`X509CertificateCollection`）透传到 `AlpnTlsClient`；
  `ValidatingAuthentication.GetClientCredentials` 回调 `CreateClientCredentials`。
- **不走 `BcDefaultTlsCredentialedSigner`**。那条路要用 `DotNetUtilities.GetRsaKeyPair` 导出私钥参数，
  而 .NET Framework 上从 PFX 导入的证书（`new X509Certificate2(pfx)`，不带 `Exportable`）调
  `RSACng.ExportParameters(true)` 会抛 `CryptographicException: 不支持请求的操作`，
  再导出 PFX 也失败（`句柄处于错误状态`），BC 把它包装成 `internal_error(80)`，现场只剩一个看不懂的告警。
- 改为自己实现 `TlsCredentialedSigner`（`RsaCredentialedSigner` / `EcdsaCredentialedSigner`）：
  `GenerateRawSignature(hash)` 直接调 `RSA.SignHash` / `ECDsa.SignHash`，`GetStreamSigner()` 返回 null
  让 BC 走前者。私钥始终留在原密钥句柄里，CNG/HSM 不可导出的密钥同样可用。
- **ECDSA 签名格式**：TLS 要求 DER 的 `ECDSA-Sig-Value`，而 .NET Framework 的 `ECDsaCng.SignHash`
  返回 IEEE P1363 定长拼接（r‖s，P-256 为 64 字节）。`ToDer` 按首字节判断（DER 必以 `0x30` 开头），
  否则拆半、去前导零、按需补 `0x00`，再包成 `SEQUENCE { INTEGER r, INTEGER s }`。
  不转的话服务端解析签名失败，Windows schannel 侧只报 `调用 SSPI 失败`。
- 算法选择：按证书公钥 OID 判断 RSA(`1.2.840.113549.1.1.1`) / EC(`1.2.840.10045.2.1`)，
  再从服务端 `CertificateRequest.SupportedSignatureAlgorithms` 里挑匹配项；
  优先级 `rsa(PKCS#1) → rsa_pss_rsae → ecdsa → sha1`，即同强度下优先兼容性更好的 PKCS#1。
- 一张证书都用不了时抛 `TlsFatalAlert(HandshakeFailure=40)` 并带说明信息，比静默不回证书好排查。
- 签名器持有私钥句柄，`AlpnTlsClient` 实现 `IDisposable`，`ConnectAsync` 在 `finally` 里释放。

### 多目标框架

- `TargetFrameworks` 改为 `net472;netstandard2.0`。`Compat.cs` 里的 `Index/Range`、`KeyValuePair.Deconstruct`、
  `BinaryUtil` 本来就是为「缺这些 API 的运行时」准备的，两个目标都适用，无需 `#if`。
- 没有单独出 `net48` 资产：`net48` 与 `net472` 二进制兼容，NuGet 会把 `net48` 项目解析到 `net472` 资产，
  多一个 TFM 只是多一份同样的 DLL。
- 验证方式：把 `netstandard2.0` 产物直接 `Reference` 进一个 `net472` 测试宿主，跑同一套 45 项用例，全绿。
