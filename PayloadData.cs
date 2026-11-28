using System.Text;

namespace TlsWebSocket;

/// <summary>
/// 帧的载荷数据。permessage-deflate 下数据分两部分：
/// ExtensionData（压缩数据）+ ApplicationData（解压后的应用数据）。
/// 关闭帧的前 2 字节是状态码，后面是原因文本。
/// </summary>
internal sealed class PayloadData
{
    private readonly byte[] _data;

    internal PayloadData(byte[] data)
    {
        _data = data;
    }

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

    internal byte[] ApplicationData => _data;
    internal ulong Length => (ulong)_data.LongLength;

    internal ushort Code => _data.Length >= 2
        ? BinaryUtil.ReadUInt16BE(_data)
        : (ushort)CloseStatusCode.NoStatus;

    internal string Reason => _data.Length > 2 ? Encoding.UTF8.GetString(_data, 2, _data.Length - 2) : "";

    /// <summary>客户端帧必须掩码：逐字节 XOR 掩码key。</summary>
    internal void Mask(byte[] key)
    {
        for (int i = 0; i < _data.Length; i++) _data[i] ^= key[i % 4];
    }

    internal byte[] ToArray() => _data;
}
