using System.Security.Authentication;

namespace TlsWebSocket.Net;

/// <summary>
/// 客户端 TLS 配置。核心是 ALPN：显式协商 http/1.1，
/// 否则 Cloudflare 会返回 403（ClientWebSocket 直连失败的原因就在这）。
/// </summary>
public sealed class ClientSslConfiguration
{
    /// <summary>
    /// 兼容旧代码保留，当前不生效：TLS 版本由 BouncyCastle 协商（P1-5）。
    /// </summary>
    [Obsolete("TLS 版本由 BouncyCastle 协商，此属性不生效")]
    public SslProtocols EnabledSslProtocols { get; set; } = SslProtocols.Tls12;

    public bool CheckCertificateRevocation { get; set; } = false;

    /// <summary>
    /// ALPN 请求列表，默认只有 http/1.1。
    /// 注意：BouncyCastle 2.7.0 未暴露服务端实际选择的 ALPN，
    /// WebSocket.Negotiated 只能回显此配置，不代表协商结果（P1-5）。
    /// </summary>
    public IReadOnlyList<string> ApplicationProtocols { get; set; } = ["http/1.1"];
}
