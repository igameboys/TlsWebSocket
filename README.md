# TlsWebSocket

一个精简的 WebSocket 客户端类库，**结构仿照 [websocket-sharp](https://github.com/sta/websocket-sharp)**，
传输层用 `TcpClient + BouncyCastle TlsClientProtocol`，显式协商 `ALPN=http/1.1`，
解决 `ClientWebSocket` / `SslStream` 因缺少 ALPN 被 Cloudflare 403 的问题。
目标 **.NET Framework 4.7.2**，纯托管代码，唯一的第三方依赖是 `BouncyCastle.Cryptography 2.7.0`。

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
| `Net/PrefixStream.cs` | 处理握手后粘连的首帧字节 | （本项目新增） |
| `Net/ConcatStream.cs` | 把「载荷 + 00 00 FF FF」拼成只读流，解压时零拷贝输入 | （本项目新增） |
| `Net/ServerCertificateValidator.cs` | 证书链 + 多 SAN + 通配符主机名校验 | （本项目新增） |
| `Net/AlertCodes.cs` | TLS alert 数值常量（规避 BC 版本命名差异） | （本项目新增） |
| `AlpnTlsClient.cs` | BouncyCastle TLS 客户端：ALPN、SNI、证书校验 | （本项目新增） |
| `Compat.cs` | net472 兼容层：Index/Range、KeyValuePair.Deconstruct、字节序/随机数 | （本项目新增） |
| `GlobalUsings.cs` | 补回隐式 using | （本项目新增） |

websocket-sharp 的 `Net/`（HTTP 服务器栈）和 `Server/`（WebSocket 服务端）与本场景无关，未移植。

## 公开 API

```csharp
using TlsWebSocket;

var ws = new WebSocket("wss://host/path?uid=...", "zap-protocol-v2");
ws.SetUserHeader("Origin", "https://www.bet365.com.au");
ws.SetUserHeader("User-Agent", "...");

ws.OnOpen    += (s, e) => Console.WriteLine("已连接");
ws.OnMessage += (s, e) => Console.WriteLine(e.Data);       // 或 e.RawData 拿原始字节
ws.OnError   += (s, e) => Console.WriteLine(e.Message);
ws.OnClose   += (s, e) => Console.WriteLine(e.Code);

// 显示所有收发帧（本项目为调试增加的扩展点）
// 入站 DATA 是解压/重组后的应用数据，与 ReceiveAsync 返回值一致；出站仍是原始载荷
ws.Traffic = (dir, label, bytes) => Console.WriteLine($"{dir} {label} {bytes.Length}");

await ws.ConnectAsync();
await ws.SendAsync(bytes, "AUTH");   // 第二个参数是给 Traffic 显示的标签
byte[]? msg = await ws.ReceiveAsync();  // null = 服务端关闭
await ws.PingAsync();
await ws.CloseAsync();
```

同步写法（适合控制台/后台线程；会阻塞调用线程，UI 线程请优先用 `Async` 版本）：

```csharp
ws.Connect();
ws.Send(bytes, "AUTH");     // 也有 Send(string)、Send(byte[], CancellationToken) 重载
byte[]? msg = ws.Receive(); // null = 服务端关闭；或 ws.ReceiveLoop() 一直收到关闭
ws.Ping();
ws.Close();                 // Close(CloseStatusCode.Custom, "bye") 亦可
```

六个同步方法（`Connect` / `Send` / `Ping` / `Close` / `Receive` / `ReceiveLoop`）是对应 `*Async` 的阻塞门面：
内部所有 `await` 都带 `ConfigureAwait(false)`，不会捕获 `SynchronizationContext`，
因此不会在 UI 线程上死锁；异常直接抛出（不包 `AggregateException`），超时和取消语义与异步版本一致。

注意：`Receive()` / `ReceiveLoop()` 会独占当前线程读取，禁止在 `OnMessage` / `Traffic` 等接收线程回调里调用——
回调不返回，接收循环就无法继续读下一帧。需要边收边处理时请使用 `ReceiveLoopAsync()` 或把同步循环放到独立后台线程。
接收状态机由一把内部锁串行化：允许多个调用方并发 `ReceiveAsync`/`ReceiveLoopAsync`，消息不会被交错拆坏
（同一时刻只有一个接收者持有分片/解压状态）；但在 `OnMessage` 回调里同步调 `Receive()` 仍会因重入同一把锁而卡住，务必避免。

并发约定：
- **发送**：任意线程可并发 `SendAsync`，帧字节由内部锁串行化；`SendTimeout` 只覆盖真正的写 IO，排队等锁不计入超时。
- **接收**：任意线程可并发 `ReceiveAsync`/`ReceiveLoopAsync`，内部锁保证每条消息完整交付给一个接收者。
- **关闭**：`CloseAsync`/`Dispose` 可与收发并发，分片缓冲的清理受独立锁保护；`OnClose` 恰好触发一次。

- `ReadyState` / `IsOpen` / `IsSecure` / `Negotiated` / `Compression` / `DeflateServerNoContextTakeover` 只读属性
- 超时策略可调（毫秒，`<=0` 表示不限）：
  `ConnectTimeout`（默认 10000）、`HandshakeTimeout`（10000，含 TLS 握手与等待 101）、
  `CloseTimeout`（3000）、`ControlFrameTimeout`（2000，接收循环回 pong 时等发送锁的上限，超时丢弃该控制帧而不阻塞收包）、
  `ReceiveTimeout` / `SendTimeout`（默认 0 不限）：单次接收/发送的超时。net472 的 `ReadAsync`/`WriteAsync` 不真正响应取消，
  超时与 ct 取消都靠关闭 socket 打断底层阻塞，因此**一旦超时或被取消，连接即不可复用**，会以 1006 通知一次 `OnClose`，
  接收侧抛 `TimeoutException` / `OperationCanceledException`。收发各有独立守卫，业务线程发送不会取消掉后台接收循环的超时/取消注册。
- `SslConfiguration.ApplicationProtocols` 可调（决定 ALPN **请求**列表，默认 `http/1.1`）。注意 BouncyCastle 2.7.0 未暴露服务端实际选择的 ALPN，`Negotiated` 属性回显的是请求配置，不代表协商结果；
  `CheckCertificateRevocation` 会真正传入证书链校验（默认 `false`，即 NoCheck）；
  `EnabledSslProtocols` 仅兼容旧代码保留、已标记 `Obsolete`——TLS 版本由 BouncyCastle 协商，该属性不生效
- 规模上限（`<=0` 表示不限）：`MaxFrameLength`（默认 16MB，单帧）、`MaxMessageLength`（默认 32MB，分片消息总量）。
  超限按 1009 断开，且校验发生在任何缓冲分配之前
- `ReceiveBufferSize`（默认 16KB）：接收预读缓冲大小，一次底层读取填满后，帧头与载荷从内存切片，
  高频小帧的底层 IO 从每帧 2~3 次降到约每 16KB 一次。调大可减少 IO，但每连接多占一份内存；需在 `Connect` 前设置
- `ReceiveLoopAsync()` 会自动收到关闭为止，适合不需要自己控制节奏的场景；
  本地 `CloseAsync()`/`Dispose()` 造成的读中断不会让这个任务抛异常

## 健壮性约定（P0 修复后）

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
   整条握手路径只剩「粘连首帧」一次拷贝（实测握手耗时从 ~5.1ms 降到 ~0.7ms）。
