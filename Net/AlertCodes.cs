namespace TlsWebSocket.Net;

/// <summary>
/// TLS alert description 数值（RFC 5246 / RFC 8446 §6）。
/// BouncyCastle 各版本里 AlertDescription 的常量命名不一致，这里直接用协议数值，
/// 避免因版本差异编译失败。
/// </summary>
internal static class AlertCodes
{
    /// <summary>bad_certificate(42)：证书无效、主机名不匹配等。</summary>
    internal const short BadCertificate = 42;

    /// <summary>unknown_ca(48)：证书链无法构建到受信根。</summary>
    internal const short UnknownCa = 48;
}
