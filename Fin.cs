namespace TlsWebSocket;

/// <summary>帧是否为消息的最后一帧（RFC 6455 FIN 位）。</summary>
internal enum Fin
{
    More = 0x0,
    Final = 0x1,
}
