using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TlsWebSocket.Net;
// BC 与 .NET 各有一个 CertificateRequest，这里显式区分：客户端证书用 BC 的那个
using BcCertificateRequest = Org.BouncyCastle.Tls.CertificateRequest;
using BcHashAlgorithm = Org.BouncyCastle.Tls.HashAlgorithm;

namespace TlsWebSocket;

/// <summary>
/// BouncyCastle 的 TLS 客户端：显式加上 ALPN(http/1.1) 和 SNI。
/// .NET Framework 4.7.2 的 SslStream 没有 ALPN API，而 Cloudflare 会因为缺少 ALPN 返回 403，
/// 所以这里用 BouncyCastle 的 TLS 实现来完成握手。
/// </summary>
internal sealed class AlpnTlsClient : DefaultTlsClient, IDisposable
{
    private readonly string _host;
    private readonly IReadOnlyList<string> _protocols;
    private readonly bool _checkRevocation;
    private readonly RemoteCertificateValidationCallback? _validator;
    private readonly X509CertificateCollection? _clientCertificates;

    /// <summary>握手期间创建的签名器，它们持有证书私钥句柄，握手结束后要显式释放。</summary>
    private readonly List<IDisposable> _signers = new List<IDisposable>();

    public AlpnTlsClient(string host, IReadOnlyList<string> protocols, bool checkRevocation = false,
        RemoteCertificateValidationCallback? validator = null, X509CertificateCollection? clientCertificates = null)
        : base(new BcTlsCrypto())
    {
        _host = host;
        _protocols = protocols != null && protocols.Count > 0
            ? protocols
            : new[] { "http/1.1" };
        _checkRevocation = checkRevocation;
        _validator = validator;
        _clientCertificates = clientCertificates;
    }

    /// <summary>
    /// 构造 TLS ClientHello 扩展：ALPN 与 SNI。
    /// 业务规则：RFC 6066 §3 禁止在 SNI 的 HostName 中发送 IP 字面量（含 IPv6 的方括号形式），
    /// 且 HostName 必须是 ASCII 域名（IDN 由 Uri.IdnHost 转成 Punycode）；域名才发送 SNI。
    /// </summary>
    public override IDictionary<int, byte[]> GetClientExtensions()
    {
        var ext = base.GetClientExtensions() ?? new Dictionary<int, byte[]>();

        var names = new List<ProtocolName>(_protocols.Count);
        foreach (string p in _protocols) names.Add(ParseProtocolName(p));
        TlsExtensionsUtilities.AddAlpnExtensionClient(ext, names);

        if (!IPAddress.TryParse(_host, out _))
            TlsExtensionsUtilities.AddServerNameExtensionClient(ext, BuildServerName());

        return ext;
    }

    /// <summary>构造并校验 SNI 扩展内容。</summary>
    /// <returns>仅含一个 HostName 的 SNI 列表。</returns>
    /// <remarks>业务规则：ASCII 域名且长度 1~255，违反则拒绝握手而非发出非法 ClientHello。</remarks>
    private List<ServerName> BuildServerName()
    {
        if (_host.Length == 0 || _host.Length > 255)
            throw new ArgumentException($"SNI 主机名长度非法（1~255）：{_host}");
        foreach (char c in _host)
            if (c >= 0x80)
                throw new ArgumentException($"SNI 主机名必须是 ASCII 域名（IDN 需转 Punycode）：{_host}");
        return new List<ServerName> { new ServerName(0, Encoding.ASCII.GetBytes(_host)) };
    }

    /// <summary>
    /// 按 ALPN 的 1 字节长度前缀构造 ProtocolName（其公开入口只有 Parse(Stream)）。
    /// </summary>
    /// <param name="value">ALPN 协议名，如 http/1.1。</param>
    /// <remarks>
    /// 业务规则：RFC 7301 要求协议名非空且 UTF-8 长度在 1~255 之间；
    /// 直接强转 byte 会静默截断超长名称，因此这里显式拒绝非法输入。
    /// </remarks>
    private static ProtocolName ParseProtocolName(string value)
    {
        if (string.IsNullOrEmpty(value))
            throw new ArgumentException("ALPN 协议名不能为空", nameof(value));
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        if (bytes.Length > 255)
            throw new ArgumentException($"ALPN 协议名长度 {bytes.Length} 超过 255 字节上限：{value}", nameof(value));

        using var ms = new MemoryStream(bytes.Length + 1);
        ms.WriteByte((byte)bytes.Length);
        ms.Write(bytes, 0, bytes.Length);
        ms.Position = 0;
        return ProtocolName.Parse(ms);
    }

    /// <summary>AbstractTlsClient 要求实现：提供服务端证书校验逻辑。</summary>
    public override TlsAuthentication GetAuthentication() =>
        new ValidatingAuthentication(this, _host, _checkRevocation, _validator);

    /// <summary>
    /// 双向 TLS：服务端在握手时发出 CertificateRequest，这里用配置的客户端证书签名。
    /// 由 <see cref="ValidatingAuthentication"/> 回调，因为它才实现 <see cref="TlsAuthentication"/>。
    /// 没有配置证书时返回 null（等价于「不提供客户端证书」）。
    /// </summary>
    internal TlsCredentials? CreateClientCredentials(BcCertificateRequest certificateRequest)
    {
        if (_clientCertificates == null || _clientCertificates.Count == 0) return null;

        foreach (X509Certificate2 cert in _clientCertificates)
        {
            bool isRsa = IsRsaKey(cert);
            bool isEc = IsEcKey(cert);
            if (!isRsa && !isEc) continue;                  // 不支持的密钥类型，换下一张

            SignatureAndHashAlgorithm? alg = ChooseSignatureAlgorithm(certificateRequest, isRsa, isEc);
            if (alg == null) continue;                      // 服务端不接受这类签名，换下一张

            TlsCredentialedSigner? signer = TryCreateSigner(cert, alg);
            if (signer != null) return signer;
        }

        // 配了证书却一张都用不了：显式失败，比静默不回证书更容易排查
        throw new TlsFatalAlert(AlertCodes.HandshakeFailure,
            "client certificate is unusable: it must have an RSA or ECDSA private key whose signature " +
            "algorithm is offered by the server");
    }

    private const string RsaOid = "1.2.840.113549.1.1.1";
    private const string EcOid = "1.2.840.10045.2.1";

    /// <summary>按公钥 OID 判断证书是否为 RSA 密钥。</summary>
    private static bool IsRsaKey(X509Certificate2 cert) =>
        string.Equals(cert.PublicKey?.Oid?.Value, RsaOid, StringComparison.Ordinal);

    /// <summary>按公钥 OID 判断证书是否为 ECDSA 密钥。</summary>
    private static bool IsEcKey(X509Certificate2 cert) =>
        string.Equals(cert.PublicKey?.Oid?.Value, EcOid, StringComparison.Ordinal);

    /// <summary>
    /// 用证书的私钥句柄直接签名，不导出私钥参数。
    /// 这样 CNG/HSM 里不可导出的密钥也能用——.NET Framework 从 PFX 重新导入的证书常常导不出私钥参数。
    /// </summary>
    /// <param name="cert">客户端证书。</param>
    /// <param name="alg">服务端接受的签名算法。</param>
    /// <returns>签名器；哈希算法不支持或私钥不可用时返回 null，调用方换下一张证书。</returns>
    /// <remarks>分支：ecdsa 走 ECDsaCredentialedSigner；rsa 与 rsa_pss_* 按填充方式走 RsaCredentialedSigner。</remarks>
    private TlsCredentialedSigner? TryCreateSigner(X509Certificate2 cert, SignatureAndHashAlgorithm alg)
    {
        var bcCertificate = new Certificate(new[] { Crypto.CreateCertificate(cert.RawData) });
        HashAlgorithmName hash = ToHashAlgorithmName(alg.Hash);
        if (hash.Name == null) return null;

        if (alg.Signature == SignatureAlgorithm.ecdsa)
        {
            ECDsa? ecdsa = cert.GetECDsaPrivateKey();
            return ecdsa == null ? null : Track(new EcdsaCredentialedSigner(bcCertificate, ecdsa, alg, hash));
        }

        RSA? rsa = cert.GetRSAPrivateKey();
        if (rsa == null) return null;

        // rsa_pss_* 系列用 PSS 填充，普通的 rsa 用 PKCS#1 v1.5
        RSASignaturePadding padding = alg.Signature == SignatureAlgorithm.rsa
            ? RSASignaturePadding.Pkcs1
            : RSASignaturePadding.Pss;

        return Track(new RsaCredentialedSigner(bcCertificate, rsa, alg, hash, padding));
    }

    private T Track<T>(T signer) where T : class, IDisposable
    {
        lock (_signers) _signers.Add(signer);
        return signer;
    }

    /// <summary>释放握手期间打开的私钥句柄。握手结束后调用即可。</summary>
    public void Dispose()
    {
        lock (_signers)
        {
            foreach (IDisposable signer in _signers)
            {
                try { signer.Dispose(); } catch { /* 释放失败不影响连接 */ }
            }
            _signers.Clear();
        }
    }

    /// <summary>把 BouncyCastle 的 TLS HashAlgorithm 常量映射为 .NET 的 HashAlgorithmName。</summary>
    /// <param name="bcHash">BC 哈希算法编号。</param>
    /// <returns>对应的 .NET 哈希名；不支持的算法返回 default（Name 为 null，调用方据此放弃）。</returns>
    private static HashAlgorithmName ToHashAlgorithmName(short bcHash)
    {
        switch (bcHash)
        {
            case BcHashAlgorithm.sha1: return HashAlgorithmName.SHA1;
            case BcHashAlgorithm.sha256: return HashAlgorithmName.SHA256;
            case BcHashAlgorithm.sha384: return HashAlgorithmName.SHA384;
            case BcHashAlgorithm.sha512: return HashAlgorithmName.SHA512;
            default: return default;                        // Name 为 null，调用方据此放弃
        }
    }

    /// <summary>
    /// 从服务端给出的算法列表里挑一个与证书密钥类型匹配的签名算法。
    /// </summary>
    /// <param name="request">服务端下发的 CertificateRequest，含支持的签名算法列表。</param>
    /// <param name="isRsa">证书公钥是否为 RSA。</param>
    /// <param name="isEc">证书公钥是否为 ECDSA。</param>
    /// <returns>选中的签名算法；没有可用算法时返回 null，调用方换下一张证书。</returns>
    /// <remarks>
    /// 业务规则：优先 SHA-2 及以上；同一强度下 PKCS#1 v1.5 优先于 PSS（兼容性更好），
    /// SHA-1 只在别无选择时使用。RSA 同时兼容 rsa_pss_rsae_* 与 rsa_pss_pss_* 两组 PSS 算法。
    /// </remarks>
    private static SignatureAndHashAlgorithm? ChooseSignatureAlgorithm(BcCertificateRequest request, bool isRsa, bool isEc)
    {
        IList<SignatureAndHashAlgorithm>? supported = request?.SupportedSignatureAlgorithms;
        if (supported == null || supported.Count == 0) return null;

        SignatureAndHashAlgorithm? pkcs1 = null, pss = null, ec = null;
        SignatureAndHashAlgorithm? sha1 = null;

        foreach (SignatureAndHashAlgorithm alg in supported)
        {
            bool rsaFamily = alg.Signature == SignatureAlgorithm.rsa
                          || alg.Signature == SignatureAlgorithm.rsa_pss_rsae_sha256
                          || alg.Signature == SignatureAlgorithm.rsa_pss_rsae_sha384
                          || alg.Signature == SignatureAlgorithm.rsa_pss_rsae_sha512
                          || alg.Signature == SignatureAlgorithm.rsa_pss_pss_sha256
                          || alg.Signature == SignatureAlgorithm.rsa_pss_pss_sha384
                          || alg.Signature == SignatureAlgorithm.rsa_pss_pss_sha512;

            if (isRsa && rsaFamily)
            {
                if (alg.Hash == BcHashAlgorithm.sha1) { sha1 ??= alg; continue; }
                if (alg.Signature == SignatureAlgorithm.rsa) pkcs1 ??= alg;
                else pss ??= alg;
                continue;
            }

            if (isEc && alg.Signature == SignatureAlgorithm.ecdsa)
            {
                if (alg.Hash == BcHashAlgorithm.sha1) { sha1 ??= alg; continue; }
                ec ??= alg;
            }
        }

        return pkcs1 ?? pss ?? ec ?? sha1;
    }

    /// <summary>RSA 客户端证书签名器：只调 SignHash，私钥始终留在原来的密钥句柄里。</summary>
    private sealed class RsaCredentialedSigner : TlsCredentialedSigner, IDisposable
    {
        private readonly RSA _rsa;
        private readonly SignatureAndHashAlgorithm _alg;
        private readonly HashAlgorithmName _hash;
        private readonly RSASignaturePadding _padding;

        public RsaCredentialedSigner(Certificate certificate, RSA rsa, SignatureAndHashAlgorithm alg,
            HashAlgorithmName hash, RSASignaturePadding padding)
        {
            Certificate = certificate;
            _rsa = rsa;
            _alg = alg;
            _hash = hash;
            _padding = padding;
        }

        public Certificate Certificate { get; }

        public SignatureAndHashAlgorithm SignatureAndHashAlgorithm => _alg;

        public byte[] GenerateRawSignature(byte[] hash) => _rsa.SignHash(hash, _hash, _padding);

        public TlsStreamSigner? GetStreamSigner() => null;   // 交给 GenerateRawSignature

        public void Dispose() => _rsa.Dispose();
    }

    /// <summary>ECDSA 客户端证书签名器。签名结果按 TLS 要求统一成 DER 格式。</summary>
    private sealed class EcdsaCredentialedSigner : TlsCredentialedSigner, IDisposable
    {
        private readonly ECDsa _ecdsa;
        private readonly SignatureAndHashAlgorithm _alg;
        private readonly HashAlgorithmName _hash;

        public EcdsaCredentialedSigner(Certificate certificate, ECDsa ecdsa, SignatureAndHashAlgorithm alg,
            HashAlgorithmName hash)
        {
            Certificate = certificate;
            _ecdsa = ecdsa;
            _alg = alg;
            _hash = hash;
        }

        public Certificate Certificate { get; }

        public SignatureAndHashAlgorithm SignatureAndHashAlgorithm => _alg;

        public byte[] GenerateRawSignature(byte[] hash) => ToDer(_ecdsa.SignHash(hash));

        public TlsStreamSigner? GetStreamSigner() => null;

        public void Dispose() => _ecdsa.Dispose();

        /// <summary>
        /// 把 ECDsa.SignHash 的结果统一成 TLS 要求的 DER ECDSA-Sig-Value。
        /// </summary>
        /// <param name="signature">ECDsa.SignHash 的输出。</param>
        /// <remarks>
        /// 分支：空数组原样返回；已以 0x30(SEQUENCE) 开头说明是 DER，直接返回；
        /// 奇数长度不符合 P1363（r‖s 定长拼接）格式，原样返回交给 TLS 层报错；
        /// 其余按 P1363 拆分 r/s 并编码为 DER。
        /// </remarks>
        private static byte[] ToDer(byte[]? signature)
        {
            if (signature == null || signature.Length == 0) return signature ?? Array.Empty<byte>();
            if (signature[0] == 0x30) return signature;
            if ((signature.Length & 1) != 0) return signature;

            int half = signature.Length / 2;
            byte[] r = TrimLeadingZeros(signature, 0, half);
            byte[] s = TrimLeadingZeros(signature, half, half);
            return EncodeDerSequence(r, s);
        }

        /// <summary>
        /// 将 r、s 两个正整数编码为 DER 的 SEQUENCE { INTEGER r, INTEGER s }。
        /// </summary>
        /// <param name="r">已按 DER INTEGER 规则补齐符号位的 r 字节串。</param>
        /// <param name="s">已按 DER INTEGER 规则补齐符号位的 s 字节串。</param>
        /// <remarks>SEQUENCE 内容长度可能超过 127（如 P-521 约 138 字节），必须走 DER 长形式长度编码。</remarks>
        private static byte[] EncodeDerSequence(byte[] r, byte[] s)
        {
            int bodyLength = 2 + r.Length + 2 + s.Length;
            byte[] lengthBytes = EncodeDerLength(bodyLength);
            var der = new byte[1 + lengthBytes.Length + bodyLength];
            int p = 0;
            der[p++] = 0x30;                        // SEQUENCE tag
            Buffer.BlockCopy(lengthBytes, 0, der, p, lengthBytes.Length);
            p += lengthBytes.Length;

            der[p++] = 0x02;                        // INTEGER r
            der[p++] = (byte)r.Length;              // r/s 最大约 67 字节，单字节长度足够
            Buffer.BlockCopy(r, 0, der, p, r.Length);
            p += r.Length;

            der[p++] = 0x02;                        // INTEGER s
            der[p++] = (byte)s.Length;
            Buffer.BlockCopy(s, 0, der, p, s.Length);
            return der;
        }

        /// <summary>按 ASN.1 DER 规则编码内容长度。</summary>
        /// <param name="length">SEQUENCE 内容字节数。</param>
        /// <remarks>分支：&lt;128 用短形式单字节；否则用长形式 0x80|长度字节数 + 大端长度。</remarks>
        private static byte[] EncodeDerLength(int length)
        {
            if (length < 0x80) return new[] { (byte)length };
            if (length <= 0xFF) return new[] { (byte)0x81, (byte)length };
            if (length <= 0xFFFF) return new[] { (byte)0x82, (byte)(length >> 8), (byte)length };
            return new[] { (byte)0x83, (byte)(length >> 16), (byte)(length >> 8), (byte)length };
        }

        /// <summary>去掉 P1363 的定长前导零，并按 DER INTEGER 规则在最高位为 1 时补一个 0x00。</summary>
        private static byte[] TrimLeadingZeros(byte[] buffer, int offset, int length)
        {
            int start = offset;
            while (start < offset + length - 1 && buffer[start] == 0) start++;

            bool needPad = (buffer[start] & 0x80) != 0;
            int size = offset + length - start + (needPad ? 1 : 0);
            var result = new byte[size];
            int p = 0;
            if (needPad) result[p++] = 0x00;
            Buffer.BlockCopy(buffer, start, result, p, offset + length - start);
            return result;
        }
    }

    // ── 证书校验 ──
    private sealed class ValidatingAuthentication : TlsAuthentication
    {
        private readonly AlpnTlsClient _owner;
        private readonly string _host;
        private readonly bool _checkRevocation;
        private readonly RemoteCertificateValidationCallback? _validator;

        public ValidatingAuthentication(AlpnTlsClient owner, string host, bool checkRevocation,
            RemoteCertificateValidationCallback? validator)
        {
            _owner = owner;
            _host = host;
            _checkRevocation = checkRevocation;
            _validator = validator;
        }

        public TlsCredentials? GetClientCredentials(BcCertificateRequest certificateRequest) =>
            _owner.CreateClientCredentials(certificateRequest);

        public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
        {
            Certificate? chain = serverCertificate?.Certificate;
            if (chain == null || chain.IsEmpty)
                throw new TlsFatalAlert(AlertCodes.BadCertificate);

            var list = chain.GetCertificateList();
            if (list == null || list.Length < 1)
                throw new TlsFatalAlert(AlertCodes.BadCertificate);

            // 整条链都交给校验器：原来只取 list[0] 会丢掉服务端下发的中间证书（P0-4）
            var der = new byte[list.Length][];
            for (int i = 0; i < list.Length; i++)
                der[i] = list[i].GetEncoded();

            ServerCertificateValidator.Validate(der, _host, _checkRevocation, _validator);
        }
    }
}
