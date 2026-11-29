# TlsWebSocket

面向 **.NET Framework 4.7.2+** 与 **.NET Standard 2.0** 的轻量 WebSocket 客户端。传输层使用 `TcpClient` + BouncyCastle TLS，
在握手时显式协商 `ALPN = http/1.1`，从而解决 `ClientWebSocket` / `SslStream` 因缺少 ALPN 被
Cloudflare 等 CDN 直接返回 **403** 的问题。API 结构参照 [websocket-sharp](https://github.com/sta/websocket-sharp)，
上手成本低；纯托管实现，唯一的第三方依赖是 `BouncyCastle.Cryptography`。

```csharp
var ws = new WebSocket("wss://example.com/socket");
ws.OnMessage += (s, e) => Console.WriteLine(e.Data);
await ws.ConnectAsync();
await ws.SendAsync("{\"op\":\"subscribe\"}");
```

---

## 目录

- [为什么需要它](#为什么需要它)
- [主要功能](#主要功能)
- [适用场景](#适用场景)
- [安装](#安装)
- [快速开始](#快速开始)
- [核心 API](#核心-api)
- [配置项](#配置项)
- [兼容性与依赖](#兼容性与依赖)
- [注意事项](#注意事项)
- [常见问题](#常见问题)
- [许可证](#许可证)

## 为什么需要它

| 方案 | 问题 |
|---|---|
| `ClientWebSocket`（net472） | 底层 `SslStream` 不发送 ALPN 扩展，部分 CDN 直接返回 403 |
| 手工 `SslStream` 握手 | .NET Framework 4.7.2 的 `SslStream` 没有 ALPN API，无法补上 |
| **TlsWebSocket** | 用 BouncyCastle 的 TLS 实现显式协商 `http/1.1`，同时保留 websocket-sharp 风格的 API |

## 主要功能

- **ALPN 协商**：握手时携带 `ALPN=http/1.1` 与 SNI，协议列表可配置。
- **证书校验**：完整证书链（含服务端下发的中间证书）+ 逐条 SAN 比对，通配符只匹配一级标签，无 SAN 时回退 CN；
  需要自签证书、私有 CA 或证书固定时，可挂自定义校验回调。
- **双向 TLS（mTLS）**：`SslConfiguration.ClientCertificates` 配置客户端证书，握手时响应服务端的
  `CertificateRequest`。支持 RSA（PKCS#1 v1.5 / PSS）与 ECDSA 私钥，且**不导出私钥参数**，
  因此 CNG/HSM 里不可导出的密钥同样可用。
- **严格握手校验**：状态码 101、`Upgrade` / `Connection` 令牌、`Sec-WebSocket-Accept`、子协议四项全部校验，防代理劫持与伪造服务端。
- **permessage-deflate**：自动请求并解析压缩扩展，按「消息」而非「帧」解压（分片先重组再 inflate）；
  入站始终按协商结果处理，出站压缩需显式开启（`CompressOutbound`），可用 `CompressionEnabled` 整体关闭。
- **分片消息重组**：正确处理 FIN/CONT 序列，跨帧复用缓冲。
- **文本与二进制帧**：`SendAsync` 发文本帧，`SendBinaryAsync` 发二进制帧。
- **外部流接入**：`CreateFromStream` 可直接接管已连接的流（代理隧道、自定义传输、测试桩），跳过 TCP/TLS 建立。
- **完整关闭握手**：主动关闭会等对端回 Close 帧再释放 socket，对端侧不会把这侧记成异常断开。
- **同步 + 异步双套 API**：`Connect/Send/Ping/Close/Receive` 与对应 `*Async` 语义一致。
- **可观测性**：`Traffic` 回调按方向输出每一帧的标签与字节；`Statistics` 提供字节/帧/消息计数；`ResponseHeaders` 保留完整握手响应头（含 CDN 诊断头）。
- **健壮性**：
  - 多线程并发发送自动串行化，帧字节不会交错；
  - 接收状态机内部加锁，多个接收者不会互相踩踏；
  - `OnClose` 通过 `Interlocked` 保证**恰好触发一次**；
  - 事件处理器抛出的异常统一转成 `OnError`，不会打断收发路径；
  - 协议错误（1002/1007/1009）会先尽力回一帧对应关闭码，再清理连接状态；
  - 帧长/消息长上限在任何缓冲分配**之前**校验，畸形长度只换来 1002/1009 而不会 OOM；
  - 连接、TLS 握手、等待 101、关闭写出均有超时，失败即释放 socket 与 TLS 流。

## 适用场景

- 在 **.NET Framework 4.7.2+** 的桌面/服务端程序里连接 `wss://` 服务，且目标站点位于 Cloudflare 等要求 ALPN 的 CDN 之后。
- 服务端要求**客户端证书**（mTLS）的私有接口、企业内网网关、金融/物联网设备通道。
- 需要同时支持同步阻塞式写法的老代码（控制台、Windows 服务、后台线程）。
- 需要观察每一帧收发内容（行情推送、协议调试）。
- 不希望引入 `System.Net.WebSockets` 之外的重型依赖，只需一个单文件级别的客户端。

不适合：需要 WebSocket **服务端**、需要 HTTP 代理/重定向/Cookie 容器。目标平台是 .NET Core / .NET 5+ 时，
本包也能引用（`netstandard2.0` 资产），但这些平台自带 ALPN，直接用内置 `ClientWebSocket` 更省事。

## 安装

NuGet：

```bash
dotnet add package TlsWebSocket
```

```powershell
Install-Package TlsWebSocket
```

或在 `packages.config` / `PackageReference` 中引用：

```xml
<PackageReference Include="TlsWebSocket" Version="1.2.0" />
```

> 使用旧式（非 SDK 风格）`.csproj` 时，`dotnet add package` 可能不可用，请手动添加 `PackageReference`
> 或将项目升级为 SDK 风格，否则可能出现「包已还原但编译时未引用 DLL」的情况。

## 快速开始

### 异步写法（推荐）

```csharp
using TlsWebSocket;

var ws = new WebSocket("wss://example.com/socket", "zap-protocol-v2");

// 自定义握手首部（Origin、User-Agent 等）
ws.SetUserHeader("Origin", "https://example.com");
ws.SetUserHeader("User-Agent", "MyApp/1.0");

ws.OnOpen    += (s, e) => Console.WriteLine("已连接");
ws.OnMessage += (s, e) => Console.WriteLine(e.IsText ? e.Data : $"二进制 {e.RawData.Length} 字节");
ws.OnError   += (s, e) => Console.WriteLine($"错误：{e.Message}");
ws.OnClose   += (s, e) => Console.WriteLine($"关闭：{e.Code} {e.Reason}（clean={e.WasClean}）");

// 可选：显示每一帧收发（回调在收包线程上同步执行，不要阻塞）
ws.Traffic = (dir, label, bytes) => Console.WriteLine($"{dir} {label} {bytes.Length}");

await ws.ConnectAsync();

// 连接信息与统计
Console.WriteLine(ws.Negotiated);                  // TLS (BouncyCastle) alpn=http/1.1
Console.WriteLine(ws.SubProtocol ?? "-");          // 服务端选中的子协议
Console.WriteLine(ws.ResponseHeaders["cf-ray"]);   // 握手响应头（握手失败时也能读）
Console.WriteLine(ws.Statistics);                  // sent 128B/3f/2m, recv 4096B/12f/10m

await ws.SendAsync("{\"op\":\"subscribe\"}");      // 字符串按 UTF-8 发送
await ws.SendAsync(payload, "AUTH");               // 第二个参数只是给 Traffic 显示的标签
await ws.SendBinaryAsync(payload);                 // 二进制帧（opcode 0x2）
await ws.PingAsync();

// 方式一：自己控制节奏
byte[]? msg;
while ((msg = await ws.ReceiveAsync()) != null)  // null 表示服务端已关闭
{
    // 处理 msg
}

// 方式二：自动收到关闭为止（OnMessage 会被逐条触发）
// await ws.ReceiveLoopAsync();

await ws.CloseAsync();                           // 默认 Normal(1000)
```

### 同步写法

适合控制台程序或独立后台线程。内部所有 `await` 均带 `ConfigureAwait(false)`，不会在 UI 线程上死锁，
但仍会**阻塞调用线程**：

```csharp
ws.Connect();
ws.Send("{\"op\":\"subscribe\"}");
byte[]? msg = ws.Receive();      // null 表示服务端已关闭
ws.Ping();
ws.Close(CloseStatusCode.Normal, "bye");
```

### 关闭与释放

```csharp
using var ws = new WebSocket("wss://example.com/socket");
await ws.ConnectAsync();
// ...
await ws.CloseAsync(CloseStatusCode.Normal, "done");
// Dispose() 幂等；若连接仍处于 Open/Closing，会以 1006 通知一次 OnClose
```

## 核心 API

### 构造与握手

| 成员 | 说明 |
|---|---|
| `new WebSocket(string url, params string[] protocols)` | `url` 仅支持 `ws://` 或 `wss://`；`protocols` 写入 `Sec-WebSocket-Protocol` |
| `WebSocket.CreateFromStream(stream, host, pathAndQuery, isSecure, protocols)` | 接管一个**已连接**的流，跳过 TCP/TLS 建立，直接做 Upgrade 握手（代理隧道、自定义传输、测试桩） |
| `SetUserHeader(string name, string value)` | 追加自定义握手首部；含 CR/LF 的值会被拒绝，库内部首部不可覆盖 |
| `SslConfiguration` | TLS 配置，见下节 |

由库内部控制、**不可**通过 `SetUserHeader` 覆盖的首部：
`Host`、`Upgrade`、`Connection`、`Content-Length`、`Transfer-Encoding`、
`Sec-WebSocket-Key`、`Sec-WebSocket-Version`、`Sec-WebSocket-Extensions`、`Sec-WebSocket-Protocol`。

### 事件

| 事件 | 参数 | 触发时机 |
|---|---|---|
| `OnOpen` | `EventHandler` | 握手成功、状态置为 `Open` 后 |
| `OnMessage` | `MessageEventArgs` | 收到一条完整消息（已重组分片、已解压） |
| `OnError` | `ErrorEventArgs` | 连接/收发失败，或事件处理器自身抛异常 |
| `OnClose` | `CloseEventArgs` | 连接关闭，**恰好一次**（含本地主动关闭） |
| `Traffic` | `Action<string,string,byte[]>`（属性） | 每个收发帧：`">>>"` / `"<<"` + 标签 + 字节 |

`MessageEventArgs`：`IsText`、`RawData`（原始字节）、`Data`（UTF-8 文本）。
`CloseEventArgs`：`Code`、`Reason`、`WasClean`。`ErrorEventArgs`：`Exception`、`Message`。

### 方法

| 异步 | 同步 | 说明 |
|---|---|---|
| `ConnectAsync(CancellationToken)` | `Connect` | 建立 TCP → TLS（ALPN）→ Upgrade 握手 |
| `SendAsync(byte[], CancellationToken)` | `Send` | 发送一条消息，`Traffic` 标签默认 `TEXT` |
| `SendAsync(byte[], string label, CancellationToken)` | `Send` | 指定 `Traffic` 标签，如 `AUTH` / `SUB` |
| `SendAsync(string, CancellationToken)` | `Send` | 字符串按 UTF-8 编码后发送 |
| `SendBinaryAsync(byte[], CancellationToken)` | `SendBinary` | 发送二进制消息（opcode `0x2`），`Traffic` 标签默认 `BINARY` |
| `SendBinaryAsync(byte[], string label, CancellationToken)` | `SendBinary` | 二进制消息 + 指定标签 |
| `PingAsync(CancellationToken)` | `Ping` | 发送 Ping 帧 |
| `ReceiveAsync(CancellationToken)` | `Receive` | 返回一条完整消息；`null` 表示服务端关闭 |
| `ReceiveLoopAsync(CancellationToken)` | `ReceiveLoop` | 循环接收直到关闭/取消，逐条触发 `OnMessage` |
| `CloseAsync(CloseStatusCode, string reason, CancellationToken)` | `Close` | 发送 Close 帧并释放传输层 |
| `Dispose()` | — | 幂等释放；活动连接会以 1006 触发一次 `OnClose` |

### 只读属性

| 属性 | 说明 |
|---|---|
| `ReadyState` | `New` / `Connecting` / `Open` / `Closing` / `Closed` |
| `IsOpen` | 是否处于 `Open` |
| `IsSecure` | 是否为 `wss://` |
| `Negotiated` | 连接信息描述，如 `TLS (BouncyCastle) alpn=http/1.1` |
| `SubProtocol` | 服务端最终选中的子协议；未协商时为 `null` |
| `ResponseHeaders` | 握手响应头（只读，同名头已按 `", "` 合并）；握手失败时也可读 |
| `Statistics` | 收发统计快照：`BytesSent/Received`、`FramesSent/Received`、`MessagesSent/Received` |
| `Compression` | `None` 或 `Deflate`（服务端是否接受 permessage-deflate） |
| `DeflateServerNoContextTakeover` | 服务端是否同意 `server_no_context_takeover` |

### 关闭状态码

`CloseStatusCode` 覆盖 RFC 6455 定义的 `Normal(1000)`、`Away(1001)`、`ProtocolError(1002)`、
`UnsupportedData(1003)`、`NoStatus(1005)`、`Abnormal(1006)`、`InvalidData(1007)`、`PolicyViolation(1008)`、
`TooBig(1009)`、`MandatoryExtension(1010)`、`ServerError(1011)`、`TlsHandshakeFailure(1015)` 等。
`WebSocketException` 带 `Code` 属性，可直接拿到关闭码。

## 配置项

全部为可写属性，请在 `Connect` **之前**设置。

| 属性 | 默认值 | 说明 |
|---|---|---|
| `ConnectTimeout` | `10000` | TCP 连接超时（毫秒），`<=0` 不限 |
| `HandshakeTimeout` | `10000` | TLS 握手 + 等待 101 的超时，`<=0` 不限 |
| `CloseTimeout` | `3000` | 主动关闭时等待 Close 帧写出、以及等待对端回 Close 的上限 |
| `WaitForPeerClose` | `true` | 主动关闭时是否等对端回 Close 帧再释放 socket。关掉可让 `CloseAsync` 立即返回 |
| `ControlFrameTimeout` | `2000` | 接收循环回 pong/close 时等发送锁的上限，超时即丢弃该控制帧而不阻塞收包 |
| `ReceiveTimeout` | `0` | 单次接收超时，`<=0` 不限 |
| `SendTimeout` | `0` | 单次发送超时，`<=0` 不限（只覆盖真正的写 IO，排队等锁不计入） |
| `MaxFrameLength` | `16 MB` | 单帧载荷上限，`<=0` 不限，超限按 1009 断开 |
| `MaxMessageLength` | `32 MB` | 分片消息总长上限，`<=0` 不限，超限按 1009 断开 |
| `ReceiveBufferSize` | `16384` | 接收预读缓冲大小；调大可减少底层 IO 次数，但每连接多占一份内存 |
| `CompressionEnabled` | `true` | 是否请求 permessage-deflate。关闭后握手不发扩展头，服务端仍返回扩展则按 1010 失败 |
| `CompressOutbound` | `false` | 是否压缩**出站**消息。默认关闭，因为多数服务端只压缩下行 |
| `CompressThreshold` | `256` | 出站消息达到该字节数才压缩；小于此值压缩反而变大 |

协商结果（只读，握手后有效）：

| 属性 | 说明 |
|---|---|
| `Compression` | 协商到的压缩方法，未协商为 `None` |
| `ClientNoContextTakeover` | 服务端是否要求客户端不复用压缩上下文 |
| `ClientMaxWindowBits` | 协商到的客户端窗口位宽，默认 `15` |
| `IsOutboundCompressionActive` | 出站压缩是否真正生效。只有 `CompressOutbound` 已开、且服务端回了 `client_no_context_takeover` 与 `client_max_window_bits=15` 时才为 `true`；否则发送时自动退回明文，不会发出对端解不了的帧 |

### TLS / ALPN

通过 `SslConfiguration`（`ClientSslConfiguration`）配置：

| 属性 | 默认值 | 说明 |
|---|---|---|
| `ApplicationProtocols` | `["http/1.1"]` | ALPN **请求**列表 |
| `CheckCertificateRevocation` | `false` | 是否在线检查吊销（`NoCheck` / `Online`） |
| `RemoteCertificateValidationCallback` | `null` | 自定义证书校验；为 `null` 时走内置严格校验 |
| `ClientCertificates` | `null` | 双向 TLS 的客户端证书集合，按顺序挑第一张可用的 |
| `EnabledSslProtocols` | — | 已标记 `Obsolete`，**不生效**：TLS 版本由 BouncyCastle 协商 |

```csharp
ws.SslConfiguration.ApplicationProtocols = new[] { "http/1.1" };
ws.SslConfiguration.CheckCertificateRevocation = true;
```

自定义校验用于自签证书、私有 CA 或证书固定。回调的 `sender` 恒为 `null`，`chain` 是已构建的
`X509Chain`，`errors` 由内置校验结果换算（`RemoteCertificateNameMismatch` / `RemoteCertificateChainErrors`）：

```csharp
// 证书固定：只信任指定指纹（net472 没有 Convert.ToHexString）
ws.SslConfiguration.RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
    cert != null &&
    BitConverter.ToString(new X509Certificate2(cert).GetCertHash()).Replace("-", "") == "A1B2C3...";
```

```csharp
// 内网自签：只接受来自指定根 CA 的证书
ws.SslConfiguration.RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
    errors == SslPolicyErrors.None ||
    (chain != null && chain.ChainElements.Count > 0 &&
     chain.ChainElements[chain.ChainElements.Count - 1].Certificate.Thumbprint == rootThumbprint);
```

### 双向 TLS（客户端证书）

```csharp
// 从 PFX 加载客户端证书（含私钥）
var clientCert = new X509Certificate2(@"C:\certs\client.pfx", "password",
    X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable);

var ws = new WebSocket("wss://internal.example.com/socket");
ws.SslConfiguration.ClientCertificates = new X509CertificateCollection { clientCert };
await ws.ConnectAsync();
```

- 支持 **RSA**（服务端给 `rsa_pkcs1_*` 时用 PKCS#1 v1.5，给 `rsa_pss_*` 时用 PSS）与 **ECDSA** 私钥。
- 私钥**不做导出**，直接调用 `SignHash` 签名，因此 CNG/HSM 中标记为不可导出的密钥同样可用。
- 集合里按顺序尝试，跳过没有私钥或密钥类型不被服务端接受的证书；一张都用不了时握手以
  `handshake_failure(40)` 失败，并在异常信息里说明原因。
- 握手结束后会释放签名期间打开的私钥句柄。

## 兼容性与依赖

| 项 | 要求 |
|---|---|
| 目标框架 | `net472`（.NET Framework 4.7.2 及以上）与 `netstandard2.0` |
| 支持的系统 | 任何可运行 .NET Framework 4.7.2+ 的 Windows 环境；`.NET Core 2.0+ / .NET 5+` 走 `netstandard2.0` 资产 |
| 语言/运行时特性 | 编译期启用 `Nullable`；库内部已附带 `Index/Range` 等兼容实现，消费方无需额外补丁 |
| 第三方依赖 | `BouncyCastle.Cryptography` **2.7.0**（随包自动还原） |
| 符号包 | 提供 `.snupkg`，支持源码级调试 |
| 许可证 | MIT |

> `net48` 与 `net472` 二进制兼容，因此没有单独出 `net48` 资产：.NET Framework 4.8 项目会自动命中 `net472`，
> 行为完全一致。`netstandard2.0` 资产已用同一套用例在 .NET Framework 宿主上验证通过。

## 注意事项

1. **文本帧与二进制帧要自己选对**。`SendAsync` 一律发文本帧（opcode `0x1`），`SendBinaryAsync` 发二进制帧（`0x2`）；
   `SendAsync(byte[])` 不会根据内容自动改判，字节原样写入文本帧。
2. **握手是严格的**。若服务端返回 101 但缺少 `Sec-WebSocket-Accept`、或 `Upgrade`/`Connection` 不含预期令牌，
   连接会被直接拒绝（`WebSocketException`），这是刻意的安全设计。
3. **超时或取消后连接不可复用**。net472 的 `ReadAsync`/`WriteAsync` 不真正响应取消，库通过关闭 socket 打断阻塞调用；
   因此一旦超时/取消，连接即失效，并以 `1006` 通知一次 `OnClose`，接收侧抛 `TimeoutException` 或 `OperationCanceledException`。
   需要继续通信请新建实例。
4. **不要在接收回调里调用阻塞接收**。`Receive()` / `ReceiveLoop()` 会独占线程读取，
   在 `OnMessage` / `Traffic` 里调用会自我卡死（回调不返回，接收循环就无法读下一帧）。
   请改用 `ReceiveLoopAsync()`，或把同步循环放到独立后台线程。
5. **UI 线程优先用 `*Async`**。同步方法不会死锁，但会阻塞界面。
6. **事件处理器必须快**。`OnMessage` / `Traffic` 在收包线程上同步执行，耗时操作请自行投递到队列；
   处理器抛出的异常会被捕获并转成 `OnError`，不会影响连接状态机。
7. **并发约定**：任意线程可并发 `SendAsync`（帧字节串行化）；任意线程可并发 `ReceiveAsync`/`ReceiveLoopAsync`
   （内部锁保证一条消息完整交付给一个接收者）；`CloseAsync`/`Dispose` 可与收发并发，`OnClose` 只触发一次。
8. **不内置自动重连与心跳调度**。`PingAsync` 需自行按需调用；重连逻辑由调用方控制（`ConnectAsync` 只允许在 `New` 状态调用）。
9. **规模上限默认生效**（单帧 16 MB、消息 32 MB）。若业务确有大消息，请在连接前调大或设为 `<=0` 关闭限制。
10. **证书校验不做 CRL/OCSP 以外的放宽**：默认不检查吊销（`NoCheck`），需要时显式打开；
    通配符证书只匹配一级标签，与浏览器行为一致。
11. **主动关闭会等对端回 Close**（`WaitForPeerClose = true`）。对端不回时最多等 `CloseTimeout`（默认 3 秒）后强制断开；
    若业务对关闭延迟敏感，把它设为 `false` 可让 `CloseAsync` 立即返回，代价是对端可能把这侧记成异常断开。
12. **子协议是严格校验的**：服务端返回未请求的协议、返回多个协议、或客户端没请求却收到协议，都会以 1002 失败。
    协商成功后可读 `SubProtocol`。
13. **协议错误会先回 Close 帧再断开**：收到非法帧（1002）、解压失败（1007）、超限（1009）时，库会尽力把对应关闭码
    发给对端，然后立即清理连接状态（`ReadyState` 变为 `Closed`、`OnClose` 触发一次），不会把坏连接留在 `Open`。
14. **`CreateFromStream` 的流所有权移交库**：`Dispose`、关闭与超时打断都会释放它；库不会在该流上再做 TLS，
    是否加密由调用方保证（`isSecure` 只影响 `IsSecure` 与日志）。
15. **`ConnectTimeout` 覆盖 DNS 解析与逐地址尝试**：解析放到线程池并纳入同一份预算，单地址最多 5 秒，
    避免一个黑洞地址吃掉全部预算。DNS 解析本身无法被中断，超时后后台解析仍会跑完（结果直接丢弃）。
16. **`Statistics` 的字节口径是线上帧字节**：含帧头、扩展长度与掩码 key，压缩消息按压缩后长度计；
    控制帧计入帧数与字节数，但不计入消息数。

## 常见问题

**Q：为什么不用 `ClientWebSocket`？**
A：在 .NET Framework 4.7.2 上它的底层 `SslStream` 不发送 ALPN 扩展。Cloudflare 等 CDN 见到没有 ALPN 的
TLS 连接会直接返回 403，握手拿不到 101。本库用 BouncyCastle 显式补上 ALPN。

**Q：`Negotiated` 为什么显示的是我配置的协议，而不是服务端实际选择？**
A：BouncyCastle 2.7.0 未暴露服务端最终选择的 ALPN，该属性回显的是 `ApplicationProtocols` 的请求值，**不代表协商结果**。

**Q：连接建立后立刻收到 1006，是什么原因？**
A：1006 表示异常关闭，没有收到对端 Close 帧。常见于：超时/取消导致 socket 被关闭、对端直接断链、
或 `Dispose()` 时连接仍处于活动状态。

**Q：收到 1007 或 `DeflateServerNoContextTakeover` 为 `false` 怎么办？**
A：本实现按「每条消息」新建解压器，握手时显式要求 `server_no_context_takeover`。若服务端仍保留压缩窗口，
跨消息的回溯引用会解压失败，库以 1007 关闭而不是返回半截数据。`DeflateServerNoContextTakeover == false`
可作为提前发现该问题的信号。

**Q：能同时开多个接收循环吗？**
A：可以并发调用 `ReceiveAsync`/`ReceiveLoopAsync`，内部锁会把接收状态机串行化，每条消息完整交付给其中一个接收者。
但**不能**在 `OnMessage` 回调里同步调用 `Receive()`——那会重入同一把锁而卡住。

**Q：支持 `ws://` 明文连接吗？**
A：支持。构造时传 `ws://` 即跳过 TLS，`IsSecure` 为 `false`，`Negotiated` 显示为明文。

**Q：如何记录收发日志？**
A：设置 `Traffic` 属性即可。入站 `DATA` 上报的是解压/重组后的应用数据（与 `ReceiveAsync` 返回值一致），
出站为原始载荷；控制帧会以 `PING` / `PONG` / `CLOSE` 标签上报。

**Q：支持服务端或 HTTP 代理吗？**
A：不支持服务端。也没有内置 HTTP 代理、重定向与 Cookie 管理；需要走代理时，可自行用 `TcpClient` 建到代理的
CONNECT 隧道（或任何自定义传输），再把流交给 `WebSocket.CreateFromStream(...)` 完成握手。

**Q：自签证书 / 私有 CA / 证书固定怎么办？**
A：设置 `ws.SslConfiguration.RemoteCertificateValidationCallback`。回调能拿到叶子证书与已构建的 `X509Chain`，
返回 `true` 即放行；不设置时走内置的严格校验（完整链 + 逐条 SAN + 通配符一级）。

**Q：怎么发二进制数据？**
A：`SendBinaryAsync(byte[])` / `SendBinary(byte[])`。`SendAsync` 系列固定发文本帧，不会自动改判。

**Q：`CloseAsync` 为什么要等一会儿才返回？**
A：默认会等对端回 Close 帧（`WaitForPeerClose = true`），完成关闭握手，最多等 `CloseTimeout`。
对端不回时就是这段时间。介意延迟可设 `WaitForPeerClose = false`。

**Q：开了 `CompressOutbound` 但消息没被压缩？**
A：出站压缩要求服务端在 `permessage-deflate` 响应里同时给出 `client_no_context_takeover` 和
`client_max_window_bits=15`，否则本实现会主动退回明文（`IsOutboundCompressionActive == false`），
避免发出对端解不开的帧。另外消息长度要 ≥ `CompressThreshold`（默认 256 字节）才会压缩。
服务端只回 `server_no_context_takeover` 是常见情况，此时压缩只作用于下行。

**Q：mTLS 握手失败，报 `handshake_failure(40)`？**
A：说明 `ClientCertificates` 里的证书一张都用不了：要么没有私钥，要么密钥类型（RSA/ECDSA）对应的签名算法
不在服务端的 `CertificateRequest` 列表中。检查证书是否带私钥、是否被服务端信任，以及服务端是否接受该密钥类型。

## 许可证

[MIT](LICENSE.txt)
