# TlsWebSocket

**Language / 语言:** [English](#english) · [中文](#中文)

---

# English

A lightweight WebSocket client for **.NET Framework 4.7.2+** and **.NET Standard 2.0**. The transport layer uses `TcpClient` + BouncyCastle TLS and explicitly negotiates `ALPN = http/1.1` during the handshake, which solves the problem where `ClientWebSocket` / `SslStream` is rejected with **403** by CDNs such as Cloudflare due to missing ALPN. The API structure is modeled after [websocket-sharp](https://github.com/sta/websocket-sharp) for a gentle learning curve; it is a pure managed implementation whose only third-party dependency is `BouncyCastle.Cryptography`.

```csharp
var ws = new WebSocket("wss://example.com/socket");
ws.OnMessage += (s, e) => Console.WriteLine(e.Data);
await ws.ConnectAsync();
await ws.SendAsync("{\"op\":\"subscribe\"}");
```

---

## Table of Contents

- [Why It Exists](#why-it-exists)
- [Key Features](#key-features)
- [Use Cases](#use-cases)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Core API](#core-api)
- [Configuration](#configuration)
- [Compatibility and Dependencies](#compatibility-and-dependencies)
- [Important Notes](#important-notes)
- [FAQ](#faq)
- [Changelog](#changelog)
- [License](#license)

## Why It Exists

| Approach | Problem |
|---|---|
| `ClientWebSocket` (net472) | The underlying `SslStream` does not send the ALPN extension; some CDNs return 403 directly |
| Manual `SslStream` handshake | .NET Framework 4.7.2's `SslStream` has no ALPN API, so it cannot be added |
| **TlsWebSocket** | Uses BouncyCastle's TLS implementation to explicitly negotiate `http/1.1`, while keeping the websocket-sharp-style API |

## Key Features

- **ALPN negotiation**: Includes `ALPN=http/1.1` and SNI during the handshake; the protocol list is configurable.
- **Certificate validation**: Full certificate chain (including intermediates sent by the server) + per-entry SAN comparison; wildcards match a single label; falls back to CN when no SAN is present; a custom validation callback can be plugged in for self-signed certs, private CAs, or certificate pinning.
- **Mutual TLS (mTLS)**: Configure client certificates through `SslConfiguration.ClientCertificates`; responds to the server's `CertificateRequest` during the handshake. Supports RSA (PKCS#1 v1.5 / PSS) and ECDSA private keys, and **does not export private key parameters**, so non-exportable keys in CNG/HSM work as well.
- **Strict handshake validation**: All four items — status code 101, `Upgrade` / `Connection` tokens, `Sec-WebSocket-Accept`, and the subprotocol — are validated to prevent proxy hijacking and fake servers.
- **permessage-deflate**: Automatically requests and parses the compression extension, decompressing per **message** rather than per **frame** (fragments are reassembled before inflate); inbound always follows the negotiated result, outbound compression must be explicitly enabled (`CompressOutbound`), and compression can be disabled entirely via `CompressionEnabled`.
- **Fragmented message reassembly**: Correctly handles FIN/CONT sequences and reuses buffers across frames.
- **Text and binary frames**: `SendAsync` sends text frames; `SendBinaryAsync` sends binary frames.
- **External stream integration**: `CreateFromStream` can directly take over an already-connected stream (proxy tunnel, custom transport, test stub), skipping TCP/TLS setup.
- **Complete close handshake**: An active close waits for the peer's Close frame before releasing the socket, so the peer does not record this side as an abnormal disconnect.
- **Both synchronous and asynchronous APIs**: `Connect/Send/Ping/Close/Receive` and the corresponding `*Async` methods share the same semantics.
- **Observability**: The `Traffic` callback reports each frame's label and bytes by direction; `Statistics` provides byte/frame/message counters; `ResponseHeaders` preserves the full handshake response headers (including CDN diagnostic headers).
- **Robustness**:
  - Concurrent sends from multiple threads are automatically serialized so frame bytes never interleave;
  - The receive state machine is internally locked, so multiple receivers do not step on each other;
  - `OnClose` is guaranteed to fire **exactly once** via `Interlocked`;
  - Exceptions thrown by event handlers are converted to `OnError` and never interrupt the send/receive path;
  - Protocol errors (1002/1007/1009) first try to send a Close frame with the matching code back to the peer, then clean up connection state;
  - Frame/message length limits are checked **before** any buffer allocation, so malformed lengths only result in 1002/1009 instead of OOM;
  - Connection, TLS handshake, waiting for 101, and close writes all have timeouts; on failure the socket and TLS stream are released.

## Use Cases

- Connect to `wss://` services from desktop/server programs on **.NET Framework 4.7.2+**, especially when the target site sits behind a CDN like Cloudflare that requires ALPN.
- Private APIs, enterprise intranet gateways, and financial/IoT device channels where the server requires **client certificates** (mTLS).
- Legacy code that needs synchronous blocking calls (console apps, Windows services, background threads).
- Scenarios requiring visibility into every frame sent or received (market-data push, protocol debugging).
- When you want a single-file-level client without heavy dependencies beyond `System.Net.WebSockets`.

Not suitable for: implementing a WebSocket **server**, or needing HTTP proxy/redirect/cookie-jar support. On .NET Core / .NET 5+ this package can still be referenced (via the `netstandard2.0` asset), but those platforms have native ALPN support, so using the built-in `ClientWebSocket` is simpler.

## Installation

NuGet:

```bash
dotnet add package TlsWebSocket
```

```powershell
Install-Package TlsWebSocket
```

Or reference in `packages.config` / `PackageReference`:

```xml
<PackageReference Include="TlsWebSocket" Version="1.2.6" />
```

> In legacy (non-SDK-style) `.csproj` projects, `dotnet add package` may not be available; add the `PackageReference` manually or upgrade the project to SDK style, otherwise the package may be restored but the DLL not referenced at compile time.

## Quick Start

### Async (recommended)

```csharp
using TlsWebSocket;

var ws = new WebSocket("wss://example.com/socket", "zap-protocol-v2");

// Custom handshake headers (Origin, User-Agent, etc.)
ws.SetUserHeader("Origin", "https://example.com");
ws.SetUserHeader("User-Agent", "MyApp/1.0");

ws.OnOpen    += (s, e) => Console.WriteLine("Connected");
ws.OnMessage += (s, e) => Console.WriteLine(e.IsText ? e.Data : $"Binary {e.RawData.Length} bytes");
ws.OnError   += (s, e) => Console.WriteLine($"Error: {e.Message}");
ws.OnClose   += (s, e) => Console.WriteLine($"Closed: {e.Code} {e.Reason} (clean={e.WasClean})");

// Optional: show every frame sent/received (callback runs synchronously on the receive thread - do not block)
ws.Traffic = (dir, label, bytes) => Console.WriteLine($"{dir} {label} {bytes.Length}");

await ws.ConnectAsync();

// Connection info and statistics
Console.WriteLine(ws.Negotiated);                  // TLS (BouncyCastle) alpn=http/1.1
Console.WriteLine(ws.SubProtocol ?? "-");          // subprotocol selected by the server
Console.WriteLine(ws.ResponseHeaders["cf-ray"]);   // handshake response headers (readable even on failure)
Console.WriteLine(ws.Statistics);                  // sent 128B/3f/2m, recv 4096B/12f/10m

await ws.SendAsync("{\"op\":\"subscribe\"}");      // strings are sent as UTF-8
await ws.SendAsync(payload, "AUTH");               // the second argument is only a label for Traffic
await ws.SendBinaryAsync(payload);                 // binary frame (opcode 0x2)
await ws.PingAsync();

// Option 1: control the pace yourself
byte[]? msg;
while ((msg = await ws.ReceiveAsync()) != null)  // null means the server has closed
{
    // process msg
}

// Option 2: receive until close automatically (OnMessage fires for each message)
// await ws.ReceiveLoopAsync();

await ws.CloseAsync();                           // Normal(1000) by default
```

### Sync

Suitable for console programs or dedicated background threads. All internal `await`s use `ConfigureAwait(false)`, so it will not deadlock on the UI thread, but it **blocks the calling thread**:

```csharp
ws.Connect();
ws.Send("{\"op\":\"subscribe\"}");
byte[]? msg = ws.Receive();      // null means the server has closed
ws.Ping();
ws.Close(CloseStatusCode.Normal, "bye");
```

### Close and Dispose

```csharp
using var ws = new WebSocket("wss://example.com/socket");
await ws.ConnectAsync();
// ...
await ws.CloseAsync(CloseStatusCode.Normal, "done");
// Dispose() is idempotent; if the connection is still Open/Closing, OnClose fires once with 1006
```

## Core API

### Construction and Handshake

| Member | Description |
|---|---|
| `new WebSocket(string url, params string[] protocols)` | `url` supports only `ws://` or `wss://`; `protocols` is written to `Sec-WebSocket-Protocol` |
| `WebSocket.CreateFromStream(stream, host, pathAndQuery, isSecure, protocols)` | Takes over an **already-connected** stream, skips TCP/TLS setup and performs the Upgrade handshake directly (proxy tunnel, custom transport, test stub) |
| `SetUserHeader(string name, string value)` | Appends a custom handshake header; values containing CR/LF are rejected and library-internal headers cannot be overridden |
| `SslConfiguration` | TLS configuration, see below |

Headers controlled internally by the library and **cannot** be overridden via `SetUserHeader`:
`Host`, `Upgrade`, `Connection`, `Content-Length`, `Transfer-Encoding`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version`, `Sec-WebSocket-Extensions`, `Sec-WebSocket-Protocol`.

### Events

| Event | Arguments | When it fires |
|---|---|---|
| `OnOpen` | `EventHandler` | After the handshake succeeds and the state becomes `Open` |
| `OnMessage` | `MessageEventArgs` | When a complete message is received (fragments reassembled, decompressed) |
| `OnError` | `ErrorEventArgs` | Connection/send/receive failure, or an exception thrown by an event handler |
| `OnClose` | `CloseEventArgs` | Connection closed, **exactly once** (including local active close) |
| `Traffic` | `Action<string,string,byte[]>` (property) | Every frame sent/received: `">>>"` / `"<<"` + label + bytes |

`MessageEventArgs`: `IsText`, `RawData` (raw bytes), `Data` (UTF-8 text).
`CloseEventArgs`: `Code`, `Reason`, `WasClean`. `ErrorEventArgs`: `Exception`, `Message`.

### Methods

| Async | Sync | Description |
|---|---|---|
| `ConnectAsync(CancellationToken)` | `Connect` | Establish TCP → TLS (ALPN) → Upgrade handshake |
| `SendAsync(byte[], CancellationToken)` | `Send` | Send one message; `Traffic` label defaults to `TEXT` |
| `SendAsync(byte[], string label, CancellationToken)` | `Send` | Send with a custom `Traffic` label, e.g. `AUTH` / `SUB` |
| `SendAsync(string, CancellationToken)` | `Send` | Send a string encoded as UTF-8 |
| `SendBinaryAsync(byte[], CancellationToken)` | `SendBinary` | Send a binary message (opcode `0x2`); `Traffic` label defaults to `BINARY` |
| `SendBinaryAsync(byte[], string label, CancellationToken)` | `SendBinary` | Binary message with a custom label |
| `PingAsync(CancellationToken)` | `Ping` | Send a Ping frame |
| `ReceiveAsync(CancellationToken)` | `Receive` | Return one complete message; `null` means the server closed |
| `ReceiveLoopAsync(CancellationToken)` | `ReceiveLoop` | Receive in a loop until closed/cancelled, firing `OnMessage` for each message |
| `CloseAsync(CloseStatusCode, string reason, CancellationToken)` | `Close` | Send a Close frame and release the transport |
| `Dispose()` | — | Idempotent release; an active connection fires `OnClose` once with 1006 |

### Read-only Properties

| Property | Description |
|---|---|
| `ReadyState` | `New` / `Connecting` / `Open` / `Closing` / `Closed` |
| `IsOpen` | Whether the state is `Open` |
| `IsSecure` | Whether the URL is `wss://` |
| `Negotiated` | Connection description, e.g. `TLS (BouncyCastle) alpn=http/1.1` |
| `SubProtocol` | Subprotocol finally selected by the server; `null` if none negotiated |
| `ResponseHeaders` | Handshake response headers (read-only, duplicate names joined with `", "`); readable even on handshake failure |
| `Statistics` | Send/receive counters snapshot: `BytesSent/Received`, `FramesSent/Received`, `MessagesSent/Received` |
| `Compression` | `None` or `Deflate` (whether the server accepted permessage-deflate) |
| `DeflateServerNoContextTakeover` | Whether the server agreed to `server_no_context_takeover` |

### Close Status Codes

`CloseStatusCode` covers the codes defined by RFC 6455: `Normal(1000)`, `Away(1001)`, `ProtocolError(1002)`, `UnsupportedData(1003)`, `NoStatus(1005)`, `Abnormal(1006)`, `InvalidData(1007)`, `PolicyViolation(1008)`, `TooBig(1009)`, `MandatoryExtension(1010)`, `ServerError(1011)`, `TlsHandshakeFailure(1015)`, and others.
`WebSocketException` has a `Code` property for direct access to the close code.

## Configuration

All are writable properties; set them **before** `Connect`.

| Property | Default | Description |
|---|---|---|
| `ConnectTimeout` | `10000` | TCP connection timeout (ms); covers DNS resolution and per-address attempts; `<=0` means no limit |
| `DnsCacheTimeout` | `60000` | How long (ms) a resolved address list is reused for the same host; `<=0` disables caching |
| `HandshakeTimeout` | `10000` | TLS handshake + wait-for-101 timeout; `<=0` means no limit |
| `CloseTimeout` | `3000` | Upper bound for writing the Close frame (including a blocked underlying write) and waiting for the peer's Close reply during active close |
| `WaitForPeerClose` | `true` | Whether an active close waits for the peer's Close frame before releasing the socket. Disable to make `CloseAsync` return immediately |
| `ControlFrameTimeout` | `2000` | Upper bound for waiting on the send lock and writing pong/close replies in the receive loop; on timeout the control frame is dropped rather than blocking receive |
| `ReceiveTimeout` | `0` | Per-receive timeout; `<=0` means no limit |
| `SendTimeout` | `0` | Per-send timeout; `<=0` means no limit (covers only actual write IO, not lock queueing) |
| `MaxFrameLength` | `16 MB` | Max payload per frame; `<=0` means no limit; exceeding it closes with 1009 |
| `MaxMessageLength` | `32 MB` | Max total length of a fragmented message; `<=0` means no limit; exceeding it closes with 1009 |
| `ReceiveBufferSize` | `16384` | Receive pre-read buffer size; larger values reduce underlying IO calls at the cost of extra memory per connection |
| `CompressionEnabled` | `true` | Whether to request permessage-deflate. When disabled, no extension header is sent; if the server still returns one, the handshake fails with 1010 |
| `CompressOutbound` | `false` | Whether to compress **outbound** messages. Off by default because most servers only compress downstream |
| `CompressThreshold` | `256` | Minimum outbound message size (bytes) to compress; smaller messages grow when compressed |

Negotiation results (read-only, valid after the handshake):

| Property | Description |
|---|---|
| `Compression` | Negotiated compression method; `None` if not negotiated |
| `ClientNoContextTakeover` | Whether the server requires the client not to reuse the compression context |
| `ClientMaxWindowBits` | Negotiated client window bits, default `15` |
| `IsOutboundCompressionActive` | Whether outbound compression is actually active. `true` only when `CompressOutbound` is enabled and the server replied with both `client_no_context_takeover` and `client_max_window_bits=15`; otherwise sending falls back to plaintext automatically, never emitting frames the peer cannot decompress |

### TLS / ALPN

Configure via `SslConfiguration` (`ClientSslConfiguration`):

| Property | Default | Description |
|---|---|---|
| `ApplicationProtocols` | `["http/1.1"]` | ALPN **request** list |
| `CheckCertificateRevocation` | `false` | Whether to check revocation online (`NoCheck` / `Online`) |
| `RemoteCertificateValidationCallback` | `null` | Custom certificate validation; when `null`, the built-in strict validation is used |
| `ClientCertificates` | `null` | Client certificate collection for mutual TLS; the first usable one is tried in order |
| `EnabledSslProtocols` | — | Marked `Obsolete`, **has no effect**: the TLS version is negotiated by BouncyCastle |

```csharp
ws.SslConfiguration.ApplicationProtocols = new[] { "http/1.1" };
ws.SslConfiguration.CheckCertificateRevocation = true;
```

Custom validation is for self-signed certs, private CAs, or certificate pinning. The callback's `sender` is always `null`, `chain` is an already-built `X509Chain`, and `errors` is derived from the built-in validation result (`RemoteCertificateNameMismatch` / `RemoteCertificateChainErrors`):

```csharp
// Certificate pinning: trust only the specified thumbprint (net472 has no Convert.ToHexString)
ws.SslConfiguration.RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
    cert != null &&
    BitConverter.ToString(new X509Certificate2(cert).GetCertHash()).Replace("-", "") == "A1B2C3...";
```

```csharp
// Intranet self-signed: accept only certificates chaining to the specified root CA
ws.SslConfiguration.RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
    errors == SslPolicyErrors.None ||
    (chain != null && chain.ChainElements.Count > 0 &&
     chain.ChainElements[chain.ChainElements.Count - 1].Certificate.Thumbprint == rootThumbprint);
```

### Mutual TLS (Client Certificates)

```csharp
// Load a client certificate from PFX (including the private key)
var clientCert = new X509Certificate2(@"C:\certs\client.pfx", "password",
    X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable);

var ws = new WebSocket("wss://internal.example.com/socket");
ws.SslConfiguration.ClientCertificates = new X509CertificateCollection { clientCert };
await ws.ConnectAsync();
```

- Supports **RSA** (PKCS#1 v1.5 when the server offers `rsa_pkcs1_*`, PSS for `rsa_pss_*`) and **ECDSA** private keys.
- Private keys are **not exported**; signing is done directly via `SignHash`, so keys marked non-exportable in CNG/HSM work too.
- Certificates in the collection are tried in order; those without a private key or whose key type is not accepted by the server are skipped; if none can be used, the handshake fails with `handshake_failure(40)` and the exception message explains why.
- Private key handles opened during signing are released after the handshake.

## Compatibility and Dependencies

| Item | Requirement |
|---|---|
| Target frameworks | `net472` (.NET Framework 4.7.2 and above) and `netstandard2.0` |
| Supported OS | Any Windows environment that can run .NET Framework 4.7.2+; `.NET Core 2.0+ / .NET 5+` use the `netstandard2.0` asset |
| Language/runtime features | `Nullable` enabled at compile time; compatibility shims such as `Index/Range` are bundled, so consumers need no extra patches |
| Third-party dependency | `BouncyCastle.Cryptography` **2.7.0** (restored automatically with the package) |
| Symbols package | `.snupkg` provided for source-level debugging |
| License | MIT |

> `net48` is binary compatible with `net472`, so there is no separate `net48` asset: .NET Framework 4.8 projects automatically resolve to `net472` with identical behavior. The `netstandard2.0` asset has been verified with the same test suite on a .NET Framework host.

## Important Notes

1. **Choose the right frame type for text vs binary.** `SendAsync` always sends text frames (opcode `0x1`) and `SendBinaryAsync` sends binary frames (`0x2`); `SendAsync(byte[])` does not inspect the content and writes the bytes into a text frame as-is.
2. **The handshake is strict.** If the server returns 101 but omits `Sec-WebSocket-Accept`, or `Upgrade`/`Connection` lacks the expected tokens, the connection is rejected (`WebSocketException`). This is an intentional security design.
3. **A connection cannot be reused after a timeout or cancellation.** On net472, `ReadAsync`/`WriteAsync` do not truly honor cancellation, so the library breaks the blocking call by closing the socket; once a timeout/cancellation occurs, the connection is dead, `OnClose` fires once with `1006`, and the receive side throws `TimeoutException` or `OperationCanceledException`. Create a new instance to continue communication.
4. **Do not call a blocking receive from a receive callback.** `Receive()` / `ReceiveLoop()` exclusively occupy a thread reading; calling them from `OnMessage` / `Traffic` deadlocks (the callback never returns, so the receive loop cannot read the next frame). Use `ReceiveLoopAsync()` instead, or put the synchronous loop on a separate background thread.
5. **Prefer `*Async` on UI threads.** The synchronous methods do not deadlock, but they block the UI.
6. **Event handlers must be fast.** `OnMessage` / `Traffic` run synchronously on the receive thread; offload long-running work to a queue. Exceptions thrown by handlers are caught and converted to `OnError` without affecting the connection state machine.
7. **Concurrency contract:** any thread may call `SendAsync` concurrently (frame bytes are serialized); any thread may call `ReceiveAsync`/`ReceiveLoopAsync` concurrently (an internal lock guarantees one message is delivered in full to a single receiver); `CloseAsync`/`Dispose` may race with sends/receives, and `OnClose` fires only once.
8. **No built-in auto-reconnect or heartbeat scheduling.** Call `PingAsync` as needed; reconnection is the caller's responsibility (`ConnectAsync` may only be called in the `New` state).
9. **Size limits are enforced by default** (16 MB per frame, 32 MB per message). If your workload genuinely needs larger messages, raise the limits or set them to `<=0` before connecting.
10. **Certificate validation makes no relaxation beyond CRL/OCSP**: revocation checking is off by default (`NoCheck`) and must be enabled explicitly; wildcard certificates match only one label, consistent with browser behavior.
11. **An active close waits for the peer's Close** (`WaitForPeerClose = true`). If the peer does not reply, the connection is force-closed after `CloseTimeout` (3 seconds by default). Set it to `false` if close latency is critical, at the cost of the peer possibly recording this side as an abnormal disconnect.
12. **Subprotocols are strictly validated**: a server returning an unrequested protocol, multiple protocols, or a protocol when the client requested none fails with 1002. After successful negotiation, read `SubProtocol`.
13. **Protocol errors send a Close frame before disconnecting**: on an invalid frame (1002), decompression failure (1007), or size violation (1009), the library tries to send the corresponding close code to the peer, then immediately cleans up (`ReadyState` becomes `Closed`, `OnClose` fires once) instead of leaving a bad connection in `Open`.
14. **Stream ownership transfers to the library for `CreateFromStream`**: `Dispose`, close, and timeout interrupts all release it; the library does not perform TLS on that stream — encryption is the caller's responsibility (`isSecure` only affects `IsSecure` and logging).
15. **`ConnectTimeout` covers DNS resolution and per-address attempts**: resolution runs on a dedicated thread (not the thread pool) within the same budget, concurrent lookups of the same host are coalesced into one, and each address attempt is capped at 5 seconds. Results are cached for `DnsCacheTimeout` (60 s by default) so reconnects do not resolve again; the cache is dropped when every cached address fails to connect. DNS resolution itself cannot be interrupted; after a timeout the background resolution still completes (the result is discarded). IP-literal hosts skip resolution entirely.
16. **`Statistics` byte counts are wire frame bytes**: including frame headers, extended length and masking key, with compressed messages counted at their compressed size; control frames count toward frames and bytes but not messages.

## FAQ

**Q: Why not use `ClientWebSocket`?**
A: On .NET Framework 4.7.2 its underlying `SslStream` does not send the ALPN extension. CDNs like Cloudflare reject TLS connections without ALPN with a 403, so the handshake never reaches 101. This library adds ALPN explicitly using BouncyCastle.

**Q: Why does `Negotiated` show the protocol I configured rather than what the server actually selected?**
A: BouncyCastle 2.7.0 does not expose the server's final ALPN selection, so this property echoes the requested value from `ApplicationProtocols`; it **does not represent the negotiation result**.

**Q: Why do I get 1006 immediately after connecting?**
A: 1006 means abnormal closure with no Close frame from the peer. Common causes: the socket was closed due to a timeout/cancellation, the peer dropped the link, or `Dispose()` was called while the connection was still active.

**Q: What if I get 1007, or `DeflateServerNoContextTakeover` is `false`?**
A: This implementation creates a new decompressor **per message** and explicitly requests `server_no_context_takeover` during the handshake. If the server still retains the compression window, back-references across messages fail to decompress, and the library closes with 1007 instead of returning partial data. `DeflateServerNoContextTakeover == false` is an early signal of this problem.

**Q: Can I run multiple receive loops at the same time?**
A: Yes — `ReceiveAsync`/`ReceiveLoopAsync` may be called concurrently; the internal lock serializes the receive state machine and each message is delivered in full to one of the receivers. But you **cannot** call `Receive()` synchronously from inside an `OnMessage` callback — it re-enters the same lock and hangs.

**Q: Does it support plaintext `ws://` connections?**
A: Yes. Passing a `ws://` URL skips TLS, `IsSecure` is `false`, and `Negotiated` shows plaintext.

**Q: How do I log send/receive traffic?**
A: Set the `Traffic` property. Inbound `DATA` reports application data after decompression/reassembly (matching the `ReceiveAsync` return value), outbound reports the raw payload; control frames are reported with `PING` / `PONG` / `CLOSE` labels.

**Q: Does it support a server or HTTP proxy?**
A: No server support. There is also no built-in HTTP proxy, redirect, or cookie management. If you need a proxy, build a CONNECT tunnel to the proxy with `TcpClient` (or any custom transport), then hand the stream to `WebSocket.CreateFromStream(...)` to complete the handshake.

**Q: What about self-signed certs / private CAs / certificate pinning?**
A: Set `ws.SslConfiguration.RemoteCertificateValidationCallback`. The callback receives the leaf certificate and an already-built `X509Chain`; return `true` to allow it. If unset, the built-in strict validation applies (full chain + per-SAN + one-level wildcard).

**Q: How do I send binary data?**
A: `SendBinaryAsync(byte[])` / `SendBinary(byte[])`. The `SendAsync` family always sends text frames and never switches automatically.

**Q: Why does `CloseAsync` take a while to return?**
A: By default it waits for the peer's Close frame (`WaitForPeerClose = true`) to complete the close handshake, up to `CloseTimeout`. If the peer does not reply, that is the delay. Set `WaitForPeerClose = false` if the latency matters.

**Q: I enabled `CompressOutbound` but messages are not compressed?**
A: Outbound compression requires the server's `permessage-deflate` response to include both `client_no_context_takeover` and `client_max_window_bits=15`; otherwise this implementation falls back to plaintext (`IsOutboundCompressionActive == false`) to avoid emitting frames the peer cannot decompress. The message must also be at least `CompressThreshold` (256 bytes by default). A server returning only `server_no_context_takeover` is common — in that case compression applies to downstream only.

**Q: mTLS handshake fails with `handshake_failure(40)`?**
A: None of the certificates in `ClientCertificates` could be used: either they have no private key, or the signature algorithm for their key type (RSA/ECDSA) is not in the server's `CertificateRequest` list. Check that the certificate has a private key, is trusted by the server, and that the server accepts that key type.

**Q: Do sends depend on inbound traffic? My heartbeat stalls on a quiet connection.**
A: Not any more as of **1.2.2**. Before that, frames were written through the default `Stream.WriteAsync`. On .NET Framework that path shares one async-active semaphore with `BeginRead`, so a pending `ReadAsync` (the normal state of an idle connection) held back every `WriteAsync` until some inbound data arrived. A heartbeat could therefore stall for tens of seconds and end with `Cannot write application data on closed/failed TLS connection` once the peer dropped the idle link. 1.2.2 performs the write synchronously on the thread pool. Upgrade if you keep long-lived, low-traffic connections.

## Changelog

### 1.2.6

- **Fix: IPv6 / IDN / FQDN host handling.** DNS lookup, SNI, certificate hostname validation and the `Host` header now share one normalized ASCII host: IPv6 literals skip SNI and drop brackets, internationalized domains are converted to Punycode via `Uri.IdnHost`, and FQDN root dots are stripped. SNI itself is additionally validated as 1–255 ASCII characters.
- **Fix: ECDSA client certificates on P-521.** DER `ECDSA-Sig-Value` now uses long-form length encoding; `rsa_pss_pss_*` signature algorithms are also accepted.
- **Fix: frame header validation.** Control frames and continuation frames with `RSV1=1` are rejected with 1002, and ALPN protocol names are validated to 1–255 bytes instead of silently truncating.
- **Fix: timeout boundary and resource bounds.** Timeout wrappers re-check task completion before aborting the socket; the static DNS cache is capped at 512 entries; `CloseAsync` shares one `CloseTimeout` budget across writing the Close frame and waiting for the peer, reports `wasClean=false` when the frame could not be written, and always tears down in `finally`.
- **Fix: input and encoding edge cases.** `SendAsync(string)` uses strict UTF-8 (rejects invalid surrogates), custom header names follow the RFC 7230 `tchar` whitelist, response headers decode as ISO-8859-1 instead of ASCII, decompressed output pre-allocation is capped by `MaxMessageLength`, and `LimitedMemoryStream` disposes its inner stream.
- **Maintenance:** random masking uses one shared RNG with thread-local batches (no per-thread CSP handle leak); `WebSocket` is split into focused `partial` files with Chinese XML comments; 25 offline protocol self-tests added under `tests/TlsWebSocket.Tests`.
- No public API changes; drop-in replacement for 1.2.5.

### 1.2.5

- **Fix: several paths could block forever.** Control frames (pong / close replies) and active-close frames now carry their own write-IO timeout (`ControlFrameTimeout` / `CloseTimeout`) with `AbortSocket` interruption, so a blocked underlying write can no longer hang `CloseAsync` or stall the receive thread.
- **Fix: `TearDown()` releases the socket before the TLS protocol object** (matching `AbortSocket`), preventing BouncyCastle's `Close()` from blocking on a `user_canceled` alert over a half-open connection.
- **Fix: DNS resolution no longer leaks dedicated threads on repeated timeouts.** The inflight entry is now kept until the underlying resolution actually finishes, so subsequent reconnects reuse the same in-progress lookup instead of spawning a new thread each time.
- **Fix: IO guard races and timeout expiration.** `IoGuard` now synchronizes its timer/registration with `Dispose()`; its timer is recreated per armed round so that `SendTimeout`/`ReceiveTimeout` remain effective after the first receive/send (previously the reused `Timer` kept the first round's callback state, silently disabling later timeouts).
- No public API changes; drop-in replacement for 1.2.4.

### 1.2.4

- **Fix: `Connect()` could hang forever after a handshake timeout/cancellation, stalling the caller's reconnect loop.** `AbortSocket()` now closes the underlying `TcpClient` socket first, then the BouncyCastle protocol object and TLS stream. Previously it closed the protocol object first, whose `HandleClose` writes a `user_canceled` alert; on a half-open connection that synchronous write could block, so `_tcp.Close()` never ran, `WithTimeoutAsync`'s `onTimeout` never returned, and `Connect()` never threw — leaving the caller stuck with no way to reconnect. Sending the Upgrade request is now also wrapped with `HandshakeTimeout` so a blocked write cannot hang `Connect()`.
- No public API changes; drop-in replacement for 1.2.3.

### 1.2.3

- **Fix: no more spurious `DNS 解析超时` under load.** DNS resolution and the TLS handshake now run on dedicated threads instead of the thread pool, so a saturated pool (for example hundreds of long-lived sockets held by the caller) can no longer consume `ConnectTimeout`/`HandshakeTimeout` while the blocking work waits to be scheduled.
- New `DnsCacheTimeout` (default 60 s): resolved addresses are cached per host and reused on reconnect; concurrent lookups of the same host are coalesced into one. The cache is dropped when every cached address fails to connect.
- IP-literal hosts skip DNS resolution entirely.

### 1.2.2

- **Fix: writes no longer wait for inbound traffic.** BouncyCastle's `TlsStream` only implements synchronous `Read`/`Write`, while .NET Framework's `Stream` async implementation serializes `BeginRead` and `BeginWrite` through one async-active semaphore: a pending `ReadAsync` blocked all writes until a frame arrived. Frames are now written with a synchronous write offloaded to the thread pool, so heartbeats, pong and close frames go out immediately even on an idle connection.
- No public API changes; drop-in replacement for 1.2.1.

### 1.2.1

- Bilingual README for the NuGet package page.

### 1.2.0

- Outbound permessage-deflate compression, mutual TLS (client certificates), `net472` + `netstandard2.0` multi-targeting.

## License

[MIT](LICENSE.txt)

---

# 中文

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
- [更新日志](#更新日志)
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
<PackageReference Include="TlsWebSocket" Version="1.2.6" />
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
| `ConnectTimeout` | `10000` | TCP 连接超时（毫秒），覆盖 DNS 解析与逐地址尝试，`<=0` 不限 |
| `DnsCacheTimeout` | `60000` | 同一域名的解析结果复用时长（毫秒），`<=0` 不缓存 |
| `HandshakeTimeout` | `10000` | TLS 握手 + 等待 101 的超时，`<=0` 不限 |
| `CloseTimeout` | `3000` | 主动关闭时写出 Close 帧（含底层写阻塞被打断）、以及等待对端回 Close 的上限 |
| `WaitForPeerClose` | `true` | 主动关闭时是否等对端回 Close 帧再释放 socket。关掉可让 `CloseAsync` 立即返回 |
| `ControlFrameTimeout` | `2000` | 接收循环回 pong/close 时等发送锁与写出控制帧的上限，超时即丢弃该控制帧而不阻塞收包 |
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
15. **`ConnectTimeout` 覆盖 DNS 解析与逐地址尝试**：解析在独立线程上执行（不走线程池），同名并发解析合并为一次，
    单地址最多 5 秒，避免一个黑洞地址吃掉全部预算；结果按 `DnsCacheTimeout`（默认 60 秒）缓存，重连不再重复解析，
    缓存地址全部连不上时缓存会被丢弃。DNS 解析本身无法被中断，超时后后台解析仍会跑完（结果直接丢弃）。
    主机是 IP 字面量时完全跳过解析。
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

**Q：发送是否依赖下行数据？空闲连接上心跳会卡住。**
A：**1.2.2 起不再依赖**。之前的版本用默认的 `Stream.WriteAsync` 写帧，而 .NET Framework 的异步实现让
`BeginRead`/`BeginWrite` 共用一个 async-active 信号量：接收端挂起的 `ReadAsync`（空闲连接的常态）会挡住所有
`WriteAsync`，直到有下行数据到达才放行。于是心跳可能卡几十秒，最后在对端断开空闲连接时抛
`Cannot write application data on closed/failed TLS connection`。1.2.2 改为在线程池上执行同步写。
如果你要长期保持低流量连接，请升级。

## 更新日志

### 1.2.6

- **修复：IPv6 / IDN / FQDN 主机名处理**。DNS 解析、SNI、证书主机名校验与 `Host` 首部统一使用规范化 ASCII 主机名：IPv6 字面量跳过 SNI 并去掉方括号，国际化域名通过 `Uri.IdnHost` 转为 Punycode，FQDN 末尾根点统一去除；SNI 额外校验为 1~255 个 ASCII 字符。
- **修复：P-521 ECDSA 客户端证书**。DER `ECDSA-Sig-Value` 改用长形式长度编码，同时支持 `rsa_pss_pss_*` 签名算法。
- **修复：帧头校验**。控制帧与续帧带 `RSV1=1` 一律按 1002 拒绝；ALPN 协议名校验为 1~255 字节，不再静默截断。
- **修复：超时边界与资源上限**。超时包装在打断 socket 前复查任务是否已完成；静态 DNS 缓存限制为 512 条；`CloseAsync` 写帧与等对端 Close 共用 `CloseTimeout` 总预算，写帧失败时 `wasClean=false`，并保证在 `finally` 中释放传输层。
- **修复：输入与编码边界**。`SendAsync(string)` 使用严格 UTF-8（拒绝非法代理对），自定义头名按 RFC 7230 `tchar` 白名单校验，响应头改用 ISO-8859-1 解码，解压预分配受 `MaxMessageLength` 约束，`LimitedMemoryStream` 正确释放内部流。
- **维护**：帧掩码改用全局共享 RNG + 线程本地批量缓冲（不再每线程持有 CSP 句柄）；`WebSocket` 按职责拆分为多个 `partial` 文件并补齐中文注释；新增 25 项离线协议自测（`tests/TlsWebSocket.Tests`）。
- 无公开 API 变更，可直接替换 1.2.5。

### 1.2.5

- **修复：多处可能导致阻塞卡死的问题**。控制帧（回 pong / 回 close）与主动关闭帧现在都带上各自的写 IO 超时（`ControlFrameTimeout` / `CloseTimeout`）并通过 `AbortSocket` 打断，底层写阻塞不再能卡死 `CloseAsync` 或拖住收包线程。
- **修复：`TearDown()` 改为先关 socket 再关 TLS 协议对象**（与 `AbortSocket` 顺序一致），避免 BouncyCastle 的 `Close()` 在半开连接上写 `user_canceled` alert 阻塞。
- **修复：DNS 解析超时不再反复起新线程堆积**。inflight 条目改为保留到解析真正结束，后续重连复用同一次进行中的解析，而不是每轮超时都新建线程。
- **修复：IO 守卫竞态与超时失效**。`IoGuard` 对计时器/取消注册与 `Dispose()` 加锁同步；计时器按每轮重新创建，使 `SendTimeout`/`ReceiveTimeout` 在首次收发之后依然有效（旧实现复用同一个 `Timer`，回调状态永久绑定第一轮，导致后续超时静默失效）。
- 无公开 API 变更，可直接替换 1.2.4。

### 1.2.4

- **修复：握手超时/取消后 `Connect()` 可能永久卡死，导致调用方无法自动重连**。`AbortSocket()` 改为先关闭底层 `TcpClient` socket，再关闭 BouncyCastle 协议对象与 TLS 流。旧实现先关协议对象，其 `HandleClose` 会尝试写出 `user_canceled` alert；在连接半开/写阻塞时这个同步写会卡住，导致 `_tcp.Close()` 永远执行不到、`WithTimeoutAsync` 的 `onTimeout` 无法返回、`Connect()` 抛不出异常，调用方重连循环就此停摆。发送 Upgrade 请求也补上了 `HandshakeTimeout` 超时保护，避免写阻塞卡死 `Connect()`。
- 无公开 API 变更，可直接替换 1.2.3。

### 1.2.3

- **修复：高并发/线程池饱和时误报 `DNS 解析超时`**。DNS 解析与 TLS 握手改为在独立线程上执行，不再排进线程池；
  调用方持有大量长连接把线程池占满时，阻塞操作不会再把 `ConnectTimeout`/`HandshakeTimeout` 的预算耗在排队上。
- 新增 `DnsCacheTimeout`（默认 60 秒）：解析结果按域名缓存、重连复用，同名并发解析合并为一次；
  缓存地址全部连不上时自动丢弃缓存。
- 主机是 IP 字面量时完全跳过 DNS 解析。

### 1.2.2

- **修复：发送不再等待下行数据**。BouncyCastle 的 `TlsStream` 只实现了同步 `Read`/`Write`，而 .NET Framework 的
  `Stream` 异步实现让 `BeginRead`/`BeginWrite` 共用同一个 async-active 信号量，接收端挂起的 `ReadAsync` 会挡住
  所有 `WriteAsync`，直到有帧到达才放行。现在改为在线程池上执行同步写，空闲连接上的心跳、pong、Close 帧也能立即发出。
- 无公开 API 变更，可直接替换 1.2.1。

### 1.2.1

- 面向 NuGet 包页面的中英双语文档。

### 1.2.0

- 出站 permessage-deflate 压缩、双向 TLS（客户端证书）、`net472` + `netstandard2.0` 多目标框架。

## 许可证

[MIT](LICENSE.txt)
