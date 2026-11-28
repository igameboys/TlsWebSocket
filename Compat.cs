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
        // 每线程一个 RNG：既避免每帧 new 一个 CSP 句柄（P1-10），又规避 net472 上
        // 共享 RandomNumberGenerator 实例并发 GetBytes 无明确保证的问题（P2-2）。
        // 帧构造在 _sendLock 之外并发执行，因此这里不能依赖共享实例的线程安全性。
        [ThreadStatic]
        private static RandomNumberGenerator? _rng;

        internal static byte[] RandomBytes(int count)
        {
            var bytes = new byte[count];
            var rng = _rng ??= RandomNumberGenerator.Create();
            rng.GetBytes(bytes);
            return bytes;
        }

        internal static ushort ReadUInt16BE(byte[] b, int offset = 0)
            => (ushort)((b[offset] << 8) | b[offset + 1]);

        internal static ulong ReadUInt64BE(byte[] b, int offset = 0)
        {
            ulong v = 0;
            for (int i = 0; i < 8; i++) v = (v << 8) | b[offset + i];
            return v;
        }

        internal static void WriteUInt16BE(byte[] b, int offset, ushort value)
        {
            b[offset] = (byte)(value >> 8);
            b[offset + 1] = (byte)value;
        }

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
