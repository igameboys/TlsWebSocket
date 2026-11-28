namespace TlsWebSocket;

/// <summary>帧类型（RFC 6455 5.2）。</summary>
internal enum Opcode
{
    Cont = 0x0,     //  continuation：续帧
    Text = 0x1,     //  文本
    Binary = 0x2,   //  二进制
    Close = 0x8,    //  关闭
    Ping = 0x9,     //  ping
    Pong = 0xa,     //  pong
}
