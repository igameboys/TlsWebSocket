namespace TlsWebSocket;

/// <summary>帧的 RSV 保留位是否为 1。RSV1=1 表示用 permessage-deflate 压缩。</summary>
internal enum Rsv
{
    Off = 0x0,
    On = 0x1,
}
