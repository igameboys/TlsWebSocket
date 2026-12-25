using Org.BouncyCastle.Tls;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace TlsWebSocket.Net;

/// <summary>
/// 服务端证书校验（P0-4）。替换原来「只验 list[0] + GetNameInfo 单条 SAN」的做法：
/// <list type="bullet">
/// <item>服务端下发的中间证书全部进 ExtraStore，否则需要中间证书的站点会被误判为不可信；</item>
/// <item>主机名按 SAN 里**每一条** dNSName / iPAddress 比对，通配符只允许匹配一个 label；</item>
/// <item>无 SAN 时才回退到 CN（RFC 6125）。</item>
/// </list>
/// BouncyCastle 的 TLS 层只给出证书 DER，这里自己解一次 SAN 扩展，避免依赖 .NET 版本差异。
/// </summary>
internal static class ServerCertificateValidator
{
    private const string SanOid = "2.5.29.17";
    private const byte TagSequence = 0x30;
    private const byte TagDnsName = 0x82;      // GeneralName [2] dNSName (IA5String)
    private const byte TagIpAddress = 0x87;    // GeneralName [7] iPAddress (OCTET STRING)

    /// <summary>校验整条证书链与主机名；失败抛 TlsFatalAlert 让握手终止。</summary>
    /// <param name="validator">
    /// 调用方提供的自定义校验回调。为 null 时使用内置严格规则；不为 null 时先算出
    /// <see cref="SslPolicyErrors"/> 再交给回调裁决（自签/私有 CA/证书固定场景）。
    /// </param>
    internal static void Validate(byte[][] chainDer, string host, bool checkRevocation,
        RemoteCertificateValidationCallback? validator = null)
    {
        if (chainDer == null || chainDer.Length == 0)
            throw new TlsFatalAlert(AlertCodes.BadCertificate);

        var certs = new List<X509Certificate2>(chainDer.Length);
        try
        {
            for (int i = 0; i < chainDer.Length; i++)
            {
                if (chainDer[i] == null || chainDer[i].Length == 0)
                    throw new TlsFatalAlert(AlertCodes.BadCertificate);
                certs.Add(new X509Certificate2(chainDer[i]));
            }

            X509Certificate2 leaf = certs[0];

            // 1) 主机名（先做，最便宜的失败路径）
            bool nameOk = MatchesHostname(leaf, host);
            // 没有自定义回调时提前失败；有回调时必须继续算链，把完整错误集交给它
            if (!nameOk && validator == null)
                throw new TlsFatalAlert(AlertCodes.BadCertificate);

            // 2) 证书链：叶子 + 服务端下发的中间证书
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = checkRevocation
                ? X509RevocationMode.Online
                : X509RevocationMode.NoCheck;
            for (int i = 1; i < certs.Count; i++)
                chain.ChainPolicy.ExtraStore.Add(certs[i]);

            bool chainOk = chain.Build(leaf);

            if (validator != null)
            {
                var errors = SslPolicyErrors.None;
                if (!nameOk) errors |= SslPolicyErrors.RemoteCertificateNameMismatch;
                if (!chainOk) errors |= SslPolicyErrors.RemoteCertificateChainErrors;

                // 回调是最终裁决：即使 errors 非 None，返回 true 也放行
                if (!validator(null, leaf, chain, errors))
                    throw new TlsFatalAlert(AlertCodes.BadCertificate);
                return;
            }

            if (!chainOk)
                throw new TlsFatalAlert(AlertCodes.UnknownCa);
        }
        finally
        {
            foreach (X509Certificate2 c in certs) c.Dispose();
        }
    }

    // ── 主机名 ──

    /// <summary>
    /// 校验证书主机名与连接目标是否一致。
    /// </summary>
    /// <param name="leaf">服务端叶子证书。</param>
    /// <param name="host">连接主机名，允许 IPv6 字面量带方括号（Uri.Host 的形式）。</param>
    /// <remarks>
    /// 分支：IP 字面量只比对 SAN 的 iPAddress；域名优先逐条比对 SAN 的 dNSName，
    /// 完全没有 SAN 时才按 RFC 6125 §6.4.4 回退到 CN。
    /// </remarks>
    private static bool MatchesHostname(X509Certificate2 leaf, string host)
    {
        if (string.IsNullOrEmpty(host)) return false;

        // Uri.Host 对 IPv6 字面量会保留方括号（"[::1]"），而 SAN 的 iPAddress 存的是裸地址
        if (host.Length >= 2 && host[0] == '[' && host[host.Length - 1] == ']')
            host = host.Substring(1, host.Length - 2);

        if (IPAddress.TryParse(host, out IPAddress? ip))
            return MatchesIp(ReadSan(leaf).Ips, ip);

        // FQDN 末尾根点（"example.com."）与证书 dNSName 的 "example.com" 等价
        if (host.Length > 1 && host[host.Length - 1] == '.')
            host = host.Substring(0, host.Length - 1);

        var (dnsNames, _) = ReadSan(leaf);
        if (dnsNames.Count > 0)
        {
            foreach (string pattern in dnsNames)
                if (MatchesDnsPattern(pattern, host)) return true;
            return false;
        }

        // 完全没有 SAN 时才允许用 CN（RFC 6125 §6.4.4）
        string cn = leaf.GetNameInfo(X509NameType.SimpleName, false) ?? "";
        return cn.Length > 0 && MatchesDnsPattern(cn, host);
    }

    /// <summary>RFC 6125 风格匹配：通配符只允许出现在最左 label，且只能匹配一级。</summary>
    /// <param name="pattern">证书中的 dNSName 或 CN。</param>
    /// <param name="host">已规范化（去方括号/末尾根点）的连接主机名。</param>
    /// <remarks>分支：精确匹配大小写不敏感；以 "*." 开头的模式要求后跟至少一个 label 且不含其他通配符，裸域不匹配。</remarks>
    private static bool MatchesDnsPattern(string pattern, string host)
    {
        if (pattern.Length == 0 || host.Length == 0) return false;

        if (pattern[0] != '*')
            return pattern.Equals(host, StringComparison.OrdinalIgnoreCase);

        // "*.example.com"：必须以 "*." 开头，且星号后面不能再出现通配符
        if (pattern.Length < 3 || pattern[1] != '.' || pattern.IndexOf('*', 1) >= 0) return false;

        string suffix = pattern.Substring(1);            // ".example.com"
        if (host.Length <= suffix.Length) return false;  // 裸域 example.com 不能匹配 *.example.com
        if (!host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) return false;

        string label = host.Substring(0, host.Length - suffix.Length);
        return label.Length > 0 && label.IndexOf('.') < 0;   // 只匹配单个 label
    }

    private static bool MatchesIp(List<byte[]> sanIps, IPAddress ip)
    {
        byte[] expected = ip.GetAddressBytes();
        foreach (byte[] raw in sanIps)
        {
            if (raw.Length == expected.Length && SequenceEqual(raw, expected)) return true;

            // IPv4-mapped IPv6（::ffff:1.2.3.4）与纯 IPv4 视为相同
            if (raw.Length == 16 && expected.Length == 4 &&
                raw[10] == 0xFF && raw[11] == 0xFF && SequenceEqual(raw, 12, expected, 0, 4)) return true;
            if (raw.Length == 4 && expected.Length == 16 && ip.IsIPv4MappedToIPv6 &&
                SequenceEqual(raw, 0, expected, 12, 4)) return true;
        }
        return false;
    }

    private static bool SequenceEqual(byte[] a, byte[] b)
        => SequenceEqual(a, 0, b, 0, b.Length);

    private static bool SequenceEqual(byte[] a, int aOff, byte[] b, int bOff, int len)
    {
        if (aOff + len > a.Length || bOff + len > b.Length) return false;
        for (int i = 0; i < len; i++)
            if (a[aOff + i] != b[bOff + i]) return false;
        return true;
    }

    // ── SAN 扩展解析 ──

    /// <summary>读 subjectAltName 扩展，返回 dNSName 列表与 iPAddress 列表。解析失败按空处理（宁严不宽）。</summary>
    private static (List<string> Dns, List<byte[]> Ips) ReadSan(X509Certificate2 cert)
    {
        var dns = new List<string>();
        var ips = new List<byte[]>();

        foreach (X509Extension ext in cert.Extensions)
        {
            if (ext.Oid?.Value != SanOid) continue;

            byte[] der = ext.RawData;      // 已是 extension value 的 DER（SEQUENCE OF GeneralName）
            int pos = 0;
            if (!TryReadHeader(der, ref pos, out byte tag, out int seqLen) || tag != TagSequence) break;

            int end = pos + seqLen;
            if (end > der.Length || end < pos) end = der.Length;

            while (pos < end)
            {
                if (!TryReadHeader(der, ref pos, out byte t, out int len)) break;
                if (len < 0 || pos + len > der.Length) break;

                if (t == TagDnsName)
                {
                    dns.Add(Encoding.ASCII.GetString(der, pos, len));
                }
                else if (t == TagIpAddress && (len == 4 || len == 16))
                {
                    byte[] raw = new byte[len];
                    Buffer.BlockCopy(der, pos, raw, 0, len);
                    ips.Add(raw);
                }
                pos += len;
            }
            break;      // 只应有一个 SAN 扩展
        }

        return (dns, ips);
    }

    /// <summary>读一个 DER TLV 头（不支持不定长，够用于 SAN）。</summary>
    private static bool TryReadHeader(byte[] der, ref int pos, out byte tag, out int len)
    {
        tag = 0;
        len = 0;
        if (pos + 2 > der.Length) return false;

        tag = der[pos++];
        byte b = der[pos++];

        if (b < 0x80)
        {
            len = b;
            return true;
        }

        int n = b & 0x7F;
        if (n == 0 || n > 4 || pos + n > der.Length) return false;

        long v = 0;
        for (int i = 0; i < n; i++) v = (v << 8) | der[pos++];
        if (v > int.MaxValue) return false;

        len = (int)v;
        return true;
    }
}
