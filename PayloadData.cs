using System.Text;

namespace TlsWebSocket;

/// <summary>
/// 待发送帧的载荷数据：封装原始应用字节，或把 Close 状态码与原因编码为 Close 帧载荷。
/// </summary>
internal sealed class PayloadData
{
    private readonly byte[] _data;

    /// <summary>直接持有调用方提供的载荷字节，不做拷贝（由 WebSocketFrame.ToArray 统一复制）。</summary>
    /// <param name="data">应用数据字节。</param>
    internal PayloadData(byte[] data) => _data = data;

    /// <summary>按 Close 帧格式编码 2 字节大端状态码 + UTF-8 原因文本。</summary>
    /// <param name="code">RFC 6455 §7.4 允许的关闭状态码。</param>
    /// <param name="reason">关闭原因，为空时只写状态码。</param>
    internal PayloadData(ushort code, string reason)
    {
        using var ms = new MemoryStream();
        var head = new byte[2];
        BinaryUtil.WriteUInt16BE(head, 0, code);
        ms.Write(head, 0, head.Length);
        if (!string.IsNullOrEmpty(reason))
        {
            byte[] reasonBytes = Encoding.UTF8.GetBytes(reason);
            ms.Write(reasonBytes, 0, reasonBytes.Length);
        }
        _data = ms.ToArray();
    }

    /// <summary>返回载荷字节数组。</summary>
    internal byte[] ToArray() => _data;
}
