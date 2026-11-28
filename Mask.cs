namespace TlsWebSocket;

/// <summary>帧的载荷是否被掩码（客户端发往服务器的帧必须掩码）。</summary>
internal enum Mask
{
    Off = 0x0,
    On = 0x1,
}
