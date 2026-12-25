using System.Security.Cryptography;

// .NET Framework 4.7.2 没有 System.Index / System.Range，这里给编译器提供最小实现，
// 让源码里的 [..n] / [n..] 语法照常工作。
namespace System
{
    internal readonly struct Index
    {
        private readonly int _value;
        private Index(int value, bool fromEnd) { _value = fromEnd ? ~value : value; }
        public static Index Start => new Index(0, false);
        public static Index End => new Index(0, true);
        public static implicit operator Index(int value) => new Index(value, false);
        public int GetOffset(int length) => _value < 0 ? length + ~_value : _value;
    }

    internal readonly struct Range
    {
        public Range(Index start, Index end) { Start = start; End = end; }
        public Index Start { get; }
        public Index End { get; }
        public static Range All => new Range(Index.Start, Index.End);
        public (int Offset, int Length) GetOffsetAndLength(int length)
        {
            int start = Start.GetOffset(length);
            int end = End.GetOffset(length);
            return (start, end - start);
        }
    }
}

namespace TlsWebSocket
{
    /// <summary>.NET Framework 缺少 KeyValuePair 的 Deconstruct 扩展。</summary>
    internal static class KeyValuePairCompat
    {
        public static void Deconstruct<TKey, TValue>(this KeyValuePair<TKey, TValue> pair, out TKey key, out TValue value)
        {
            key = pair.Key;
            value = pair.Value;
        }
    }

    /// <summary>
    /// .NET Framework 4.7.2 没有 System.Buffers.Binary / RandomNumberGenerator.GetBytes，
    /// 这里提供等价的小工具，保持主逻辑不变。
    /// </summary>
    internal static class BinaryUtil
    {
        // 全局共享一个 RNG，避免每个线程池线程各持有一个 CSP 句柄且随线程长期驻留；
        // .NET Framework 4.7.2 不保证共享 RandomNumberGenerator 实例并发 GetBytes 安全，故统一加锁。
        private static readonly RandomNumberGenerator SharedRng = RandomNumberGenerator.Create();
        private const int BatchBytes = 256;   // 每批可供应 64 个 4 字节帧掩码

        // 每线程随机字节缓冲：把加锁与 CSP 调用从每帧一次降到每 64 帧一次；缓冲随线程结束回收
        [ThreadStatic] private static byte[]? _batch;
        [ThreadStatic] private static int _batchPos;

        /// <summary>生成指定长度的密码学随机字节。</summary>
        /// <param name="count">字节数，&gt;0。</param>
        /// <remarks>
        /// 业务规则：小请求（≤4 字节，如帧掩码）走线程本地批量缓冲以降低锁争用；
        /// 较大请求（如 16 字节 Sec-WebSocket-Key）直接向共享 RNG 取，不消耗缓冲。
        /// </remarks>
        internal static byte[] RandomBytes(int count)
        {
            var bytes = new byte[count];
            if (count <= 4)
                FillFromBatch(bytes);
            else
                lock (SharedRng) SharedRng.GetBytes(bytes);
            return bytes;
        }

        /// <summary>从线程本地随机缓冲填充分配好的小数组。</summary>
        /// <param name="dest">目标数组，长度不超过 BatchBytes。</param>
        /// <remarks>缓冲首次使用或耗尽时，在锁内从共享 RNG 一次补充 256 字节。</remarks>
        private static void FillFromBatch(byte[] dest)
        {
            byte[]? batch = _batch;
            int pos = _batchPos;
            if (batch == null)
            {
                // 首次使用：先向共享 RNG 填充，再建立线程本地缓冲（否则会拷贝全零数组）
                batch = new byte[BatchBytes];
                lock (SharedRng) SharedRng.GetBytes(batch);
                _batch = batch;
                pos = 0;
            }
            else if (pos + dest.Length > batch.Length)
            {
                lock (SharedRng) SharedRng.GetBytes(batch);
                pos = 0;
            }
            Buffer.BlockCopy(batch, pos, dest, 0, dest.Length);
            _batchPos = pos + dest.Length;
        }

        /// <summary>按大端序读取 16 位无符号整数。</summary>
        internal static ushort ReadUInt16BE(byte[] b, int offset = 0)
            => (ushort)((b[offset] << 8) | b[offset + 1]);

        /// <summary>按大端序读取 64 位无符号整数。</summary>
        internal static ulong ReadUInt64BE(byte[] b, int offset = 0)
        {
            ulong v = 0;
            for (int i = 0; i < 8; i++) v = (v << 8) | b[offset + i];
            return v;
        }

        /// <summary>按大端序写入 16 位无符号整数。</summary>
        internal static void WriteUInt16BE(byte[] b, int offset, ushort value)
        {
            b[offset] = (byte)(value >> 8);
            b[offset + 1] = (byte)value;
        }

        /// <summary>按大端序写入 64 位无符号整数。</summary>
        internal static void WriteUInt64BE(byte[] b, int offset, ulong value)
        {
            for (int i = 7; i >= 0; i--)
            {
                b[offset + i] = (byte)value;
                value >>= 8;
            }
        }
    }
}
