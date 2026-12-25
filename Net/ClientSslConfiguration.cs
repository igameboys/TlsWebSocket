using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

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

    /// <summary>
    /// 自定义证书校验回调。为 null 时走内置严格校验（完整链 + 逐条 SAN + 通配符一级）；
    /// 设置后由回调做最终裁决，用于自签证书、私有 CA、证书固定（pinning）等场景。
    /// <para>
    /// 回调的 <c>sender</c> 参数恒为 null（BouncyCastle 的 TLS 层没有对应的 SslStream 对象），
    /// <c>chain</c> 是已完成构建的 X509Chain（可能构建失败，可通过 <c>ChainStatus</c> 查看原因），
    /// <c>errors</c> 由内置校验结果换算而来。返回 true 即放行，false 会以 bad_certificate 终止握手。
    /// </para>
    /// </summary>
    public RemoteCertificateValidationCallback? RemoteCertificateValidationCallback { get; set; }

    /// <summary>
    /// 客户端证书（双向 TLS / mTLS）。服务端在握手时发出 CertificateRequest 才会使用，
    /// 否则配置了也不会发送。
    /// <para>
    /// 集合里的证书会按顺序尝试，取第一张带 RSA 或 ECDSA 可用私钥、
    /// 且签名算法被服务端接受的证书（RSA 支持 PKCS#1 v1.5 与 PSS，ECDSA 签名统一输出 DER）。
    /// 只发送叶子证书，不附带中间证书；若配置了证书却都不可用则握手失败。
    /// </para>
    /// </summary>
    public X509CertificateCollection? ClientCertificates { get; set; }
}
