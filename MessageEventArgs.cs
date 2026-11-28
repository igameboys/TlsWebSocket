using System.Text;

namespace TlsWebSocket;

/// <summary>收到消息时的事件参数。用 RawData 拿原始字节，Data 拿 UTF-8 文本。</summary>
public class MessageEventArgs : EventArgs
{
    private readonly byte[] _rawData;
    private string? _data;

    internal MessageEventArgs(byte[] rawData, bool isText)
    {
        _rawData = rawData;
        IsText = isText;
    }

    public bool IsText { get; }

    /// <summary>消息原始字节（bet365 的 F|/U| 数据用这个，避免 UTF-8 解码破坏字节）。</summary>
    public byte[] RawData => _rawData;

    /// <summary>UTF-8 解码后的文本；无法解码则为 null。</summary>
    public string? Data
    {
        get
        {
            if (_data != null) return _data;
            try { _data = Encoding.UTF8.GetString(_rawData); }
            catch { _data = null; }
            return _data;
        }
    }
}
