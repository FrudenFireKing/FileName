using System.Threading.Tasks.Dataflow;

namespace Crypto;

// Counter Mode
internal sealed class CtrMode
{
    private readonly IBlockCipher _cipher;
    private readonly byte[] _counter;
    private readonly byte[] _keystream;
    private int _used = int.MaxValue;

    public CtrMode(IBlockCipher cipher, ReadOnlySpan<byte> iv)
    {
        if (iv.Length != cipher.BlockSizebytes) throw new ArgumentException($"IV has to be {cipher.BlockSizeBytes} bytes, get {iv.Length}");

        _cipher = cipher;
        _counter = iv.ToArray();
        _keystream = new byte[cipher.BlockSizeBytes];
        _used = cipher.BlockSizeBytes;
    }

    public void Process(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        if (dst.Length < src.Length) throw new ArgumentException("Destination buffer is less than Source");

        for (int i = 0; i < src.Length; i++)
        {
            if (_used == _keystream.Length)
            {
                _cipher.EncryptBlock(_counter, _keystream);
                IncrementCounter();
                _used = 0;
            }
            dst[i] = (byte)(src[i] ^ _keystream[_used++]);
        }
    }

    private void IncrementCounter()
    {
        for (int i = _counter.Length - 1; i >= 0; i--)
        {
            if (++_counter[i] != 0)
                break;
        }
    }
}