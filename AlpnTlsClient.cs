using Org.BouncyCastle.Tls;
using System.Net.Security;
using TlsWebSocket.Net;

namespace TlsWebSocket;

/// <summary>
/// BouncyCastle 的 TLS 客户端：显式加上 ALPN(http/1.1) 和 SNI。
/// .NET Framework 4.7.2 的 SslStream 没有 ALPN API，而 Cloudflare 会因为缺少 ALPN 返回 403，
/// 所以这里用 BouncyCastle 的 TLS 实现来完成握手。
/// </summary>
internal sealed class AlpnTlsClient : DefaultTlsClient
{
    private readonly string _host;
    private readonly IReadOnlyList<string> _protocols;
    private readonly bool _checkRevocation;
    private readonly RemoteCertificateValidationCallback? _validator;

    public AlpnTlsClient(string host, IReadOnlyList<string> protocols, bool checkRevocation = false,
        RemoteCertificateValidationCallback? validator = null)
        : base(new Org.BouncyCastle.Tls.Crypto.Impl.BC.BcTlsCrypto())
    {
        _host = host;
        _protocols = protocols != null && protocols.Count > 0
            ? protocols
            : new[] { "http/1.1" };
        _checkRevocation = checkRevocation;
        _validator = validator;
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
    public override TlsAuthentication GetAuthentication() => new ValidatingAuthentication(_host, _checkRevocation, _validator);

    // ── 证书校验 ──
    private sealed class ValidatingAuthentication : TlsAuthentication
    {
        private readonly string _host;
        private readonly bool _checkRevocation;
        private readonly RemoteCertificateValidationCallback? _validator;

        public ValidatingAuthentication(string host, bool checkRevocation, RemoteCertificateValidationCallback? validator)
        {
            _host = host;
            _checkRevocation = checkRevocation;
            _validator = validator;
        }

        public TlsCredentials GetClientCredentials(CertificateRequest certificateRequest) => null!;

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
