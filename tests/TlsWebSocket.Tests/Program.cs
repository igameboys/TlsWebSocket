namespace TlsWebSocket.Tests;

/// <summary>零依赖协议自测入口：逐项运行测试并在失败时返回非零退出码。</summary>
internal static class Program
{
    /// <summary>运行全部协议自测用例。</summary>
    /// <returns>全部通过返回 0，否则返回 1。</returns>
    /// <remarks>业务规则：每个用例独立创建内存流连接，互不干扰；异常只记录不中断后续用例。</remarks>
    private static int Main()
    {
        var cases = new (string Name, Action Run)[]
        {
            ("握手/文本消息/Traffic/统计", HandshakeTests.HandshakeAndTextMessage),
            ("未请求扩展拒绝(1010)", HandshakeTests.UnexpectedExtensionRejected),
            ("Accept 不匹配拒绝(1002)", HandshakeTests.InvalidAcceptRejected),
            ("403 保留响应头供诊断", HandshakeTests.Http403ExposesResponseHeaders),
            ("控制帧 RSV1 拒绝(1002)", FrameTests.ControlFrameRsv1Rejected),
            ("续帧 RSV1 拒绝(1002)", FrameTests.ContinuationFrameRsv1Rejected),
            ("分片消息重组", FrameTests.FragmentedMessageReassembled),
            ("permessage-deflate 解压", FrameTests.DeflateMessageInflated),
            ("Ping 回 Pong 并回显", FrameTests.PongReplySent),
            ("严格 UTF-8 发送校验", CloseAndSendTests.StrictUtf8SendRejected),
            ("Close 参数校验", CloseAndSendTests.CloseArgumentsValidated),
            ("对端 Close 帧解析", CloseAndSendTests.PeerCloseFrameParsed),
            ("Close 原因非法 UTF-8(1007)", CloseAndSendTests.InvalidCloseReasonUtf8Rejected),
            ("主动 CloseAsync wasClean", CloseAndSendTests.ActiveCloseReportsClean),
            ("IDN 域名 Host 转 Punycode", HardeningTests.IdnHostUsesPunycode),
            ("IPv6 Host 保留方括号与端口", HardeningTests.IPv6HostKeepsBrackets),
            ("自定义头名 tchar 白名单", HardeningTests.HeaderNameWhitelist),
            ("非 ASCII 响应头无损保留", HardeningTests.ResponseHeaderKeepsNonAscii),
            ("解压上限与预分配约束", HardeningTests.InflateRespectsMaxMessageLength),
            ("写失败不上报 Traffic", P2PolishTests.TrafficNotReportedOnWriteFailure),
            ("共享 RNG 并发生成掩码", P2PolishTests.SharedRandomBytesConcurrent),
            ("证书主机名 FQDN 末尾点", P2PolishTests.CertificateHostnameTrailingDot),
            ("零载荷 Ping 回空 Pong", P2PolishTests.EmptyPingFrameHandled),
            ("接收循环取消不误报 OnError", P2PolishTests.ReceiveLoopCancelDoesNotRaiseError),
            ("FQDN 末尾根点规范化", HardeningTests.FqdnHostStripsRootDot),
        };

        int passed = 0, failed = 0;
        foreach (var (name, run) in cases)
        {
            try
            {
                run();
                passed++;
                Console.WriteLine($"PASS  {name}");
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine($"FAIL  {name}: {ex.GetType().Name}: {ex.Message}");
            }
        }

        Console.WriteLine($"总计 {cases.Length} 项：通过 {passed}，失败 {failed}");
        return failed == 0 ? 0 : 1;
    }
}
