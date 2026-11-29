using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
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

    public override IDictionary<int, byte[]> GetClientExtensions()
    {
        var ext = base.GetClientExtensions() ?? new Dictionary<int, byte[]>();

        var names = new List<ProtocolName>();
        foreach (string p in _protocols) names.Add(ParseProtocolName(p));
        TlsExtensionsUtilities.AddAlpnExtensionClient(ext, names);

        var sni = new List<ServerName>();
        sni.Add(new ServerName(0, Encoding.UTF8.GetBytes(_host)));
        TlsExtensionsUtilities.AddServerNameExtensionClient(ext, sni);

        return ext;
    }

    /// <summary>ProtocolName 的公开入口只有 Parse(Stream)，按 ALPN 的 1 字节长度前缀构造。</summary>
    private static ProtocolName ParseProtocolName(string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        using var ms = new MemoryStream();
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

    private static bool IsRsaKey(X509Certificate2 cert) =>
        string.Equals(cert.PublicKey?.Oid?.Value, RsaOid, StringComparison.Ordinal);

    private static bool IsEcKey(X509Certificate2 cert) =>
        string.Equals(cert.PublicKey?.Oid?.Value, EcOid, StringComparison.Ordinal);

    /// <summary>
    /// 用证书的私钥句柄直接签名，不导出私钥参数。
    /// 这样 CNG/HSM 里不可导出的密钥也能用——.NET Framework 从 PFX 重新导入的证书常常导不出私钥参数。
    /// </summary>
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
    /// 优先 SHA-2 及以上；同一强度下 PKCS#1 v1.5 优先于 PSS，兼容性更好。SHA-1 只在别无选择时使用。
    /// </summary>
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
                          || alg.Signature == SignatureAlgorithm.rsa_pss_rsae_sha512;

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
        /// TLS 要求 ECDSA 签名是 DER 的 ECDSA-Sig-Value（SEQUENCE { INTEGER r, INTEGER s }），
        /// 而 .NET Framework 的 ECDsaCng.SignHash 返回的是 IEEE P1363 定长拼接（r‖s）。
        /// 这里按首字节区分：DER 一定以 0x30(SEQUENCE) 开头，否则按 P1363 转一次。
        /// </summary>
        private static byte[] ToDer(byte[]? signature)
        {
            if (signature == null || signature.Length == 0) return signature ?? Array.Empty<byte>();
            if (signature[0] == 0x30) return signature;
            if ((signature.Length & 1) != 0) return signature;      // 长度不对，原样返回

            int half = signature.Length / 2;
            byte[] r = TrimLeadingZeros(signature, 0, half);
            byte[] s = TrimLeadingZeros(signature, half, half);

            int bodyLength = 2 + r.Length + 2 + s.Length;
            var der = new byte[2 + bodyLength];
            int p = 0;
            der[p++] = 0x30;
            der[p++] = (byte)bodyLength;                            // P-256/P-384 的 r、s 都远小于 128 字节
            der[p++] = 0x02;
            der[p++] = (byte)r.Length;
            Buffer.BlockCopy(r, 0, der, p, r.Length);
            p += r.Length;
            der[p++] = 0x02;
            der[p++] = (byte)s.Length;
            Buffer.BlockCopy(s, 0, der, p, s.Length);
            return der;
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
