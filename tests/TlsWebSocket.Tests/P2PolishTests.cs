using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace TlsWebSocket.Tests;

/// <summary>第二轮 P2 细节测试：Traffic 时机、共享 RNG 并发、FQDN 末尾点与零载荷帧。</summary>
internal static class P2PolishTests
{
    /// <summary>写 IO 失败时不应通过 Traffic 上报已发送。</summary>
    public static void TrafficNotReportedOnWriteFailure()
    {
        using var ws = ProtocolHelpers.Connect(req => ProtocolHelpers.BuildResponse(req), out var stream);
        int sent = 0;
        ws.Traffic += (dir, label, _) => { if (dir == ">>>" && label == "TEXT") sent++; };
        stream.FailWrites = true;

        ProtocolHelpers.AssertThrows<IOException>(
            () => ws.SendAsync(Encoding.UTF8.GetBytes("fail")).GetAwaiter().GetResult(), "写失败应抛 IOException");
        ProtocolHelpers.Assert(sent == 0, "写失败时 Traffic 不应上报已发送");
    }

    /// <summary>共享 RNG 与线程本地批量缓冲在并发下仍能生成随机掩码。</summary>
    public static void SharedRandomBytesConcurrent()
    {
        var t = typeof(WebSocket).Assembly.GetType("TlsWebSocket.BinaryUtil")!;
        var m = t.GetMethod("RandomBytes", BindingFlags.NonPublic | BindingFlags.Static)!;
        var results = new byte[64][];
        Parallel.For(0, results.Length, i =>
            results[i] = (byte[])m.Invoke(null, new object[] { 4 })!);

        ProtocolHelpers.Assert(results.All(r => r.Length == 4), "掩码长度应为 4");
        ProtocolHelpers.Assert(results.All(r => r.Any(b => b != 0)), "掩码不应全为零");
        var distinct = results.Select(r => (r[0] << 24) | (r[1] << 16) | (r[2] << 8) | r[3]).Distinct().Count();
        ProtocolHelpers.Assert(distinct > 32, $"并发生成的掩码应具备随机性（实际不同掩码 {distinct}/64）");
    }

    /// <summary>证书主机名匹配应接受 FQDN 末尾根点（example.com.）。</summary>
    public static void CertificateHostnameTrailingDot()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=example.com", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("example.com");
        req.CertificateExtensions.Add(san.Build());
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        var t = typeof(WebSocket).Assembly.GetType("TlsWebSocket.Net.ServerCertificateValidator")!;
        var m = t.GetMethod("MatchesHostname", BindingFlags.NonPublic | BindingFlags.Static)!;
        bool Match(string host) => (bool)m.Invoke(null, new object[] { cert, host })!;

        ProtocolHelpers.Assert(Match("example.com"), "精确匹配应通过");
        ProtocolHelpers.Assert(Match("example.com."), "FQDN 末尾点应等价匹配");
        ProtocolHelpers.Assert(!Match("other.com"), "不同主机应拒绝");
    }

    /// <summary>零载荷 Ping 应正确回空 Pong，且不再分配空数组。</summary>
    public static void EmptyPingFrameHandled()
    {
        byte[] ping = ProtocolHelpers.ServerFrame(0x9, Array.Empty<byte>());
        byte[] close = ProtocolHelpers.ServerFrame(0x8, [0x03, 0xE8]);
        using var ws = ProtocolHelpers.Connect(req =>
            ProtocolHelpers.BuildResponse(req, frames: ProtocolHelpers.Concat(ping, close)), out var stream);
        int requestLen = (int)stream.Outbound.Length;

        ProtocolHelpers.Assert(ws.ReceiveAsync().GetAwaiter().GetResult() == null, "收到 Close 应返回 null");
        byte[] pong = stream.Outbound.ToArray()[requestLen..(requestLen + 6)];   // 首个写出帧为空 Pong
        ProtocolHelpers.Assert(pong.Length == 6 && pong[0] == 0x8A && pong[1] == 0x80,
            "空 Ping 应回 2 字节头 + 4 字节掩码的空 Pong");
    }

    /// <summary>接收循环被取消时应关闭连接并通知 OnClose，但不得误报 OnError。</summary>
    public static void ReceiveLoopCancelDoesNotRaiseError()
    {
        using var ws = ProtocolHelpers.Connect(req => ProtocolHelpers.BuildResponse(req), out var stream);
        stream.BlockOnEmptyRead = true;
        int errors = 0, closes = 0;
        ws.OnError += (_, _) => errors++;
        ws.OnClose += (_, _) => closes++;
        using var cts = new CancellationTokenSource();

        Task loop = Task.Run(() => ws.ReceiveLoopAsync(cts.Token));
        Thread.Sleep(100);      // 等待进入阻塞读
        cts.Cancel();
        try { loop.GetAwaiter().GetResult(); }
        catch (OperationCanceledException) { /* 预期：取消原因 */ }

        ProtocolHelpers.Assert(errors == 0, "取消不应触发 OnError");
        ProtocolHelpers.Assert(closes == 1, "取消应触发一次 OnClose");
    }
}
