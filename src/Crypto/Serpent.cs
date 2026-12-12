using System.Buffers.Binary;
using System.Numerics;

namespace Crypto;

// Serpent
public sealed class Serpent : IBlockCipher
{
    public const int BlockSize = 16;
    private const uint Phi = 0x9E3779B9;
    private static readonly int[] KeySizes = { 16, 24, 32 };

    private readonly uint[] _roundKeys = new uint[132];
    private bool _hasKey;

    public string Name => "Serpent";
    public int BlockSizeBytes => BlockSize;
    public IReadOnlyList<int> AllowedKeySizes => KeySizes;

    public void SetKey(ReadOnlySpan<byte> key)
    {
        if (!KeySizes.Contains(key.Length)) throw new ArgumentException($"Serpent Key must be 16, 24 or 32 bytes, got {key.Length}");

        Span<uint> w = stackalloc uint[140];
        w.Clear();

        int words = key.Length / 4;
        for (int i = 0; i < words; i++)
        {
            w[i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(4 * i)..]);   
        }

        w[words] |= 1u << ((key.Length % 4) * 8);

        for (int i = 8; i < 140; i++)
        {
            uint wi = w[i - 8] ^ w[i - 5] ^ w[i - 3] ^ w[i - 1] ^ Phi ^ (uint)(i - 8);
            w[i] = BitOperations.RotateLeft(wi, 11);
        }

        ReadOnlySpan<int> order = [3, 2, 1, 0, 7, 6, 5, 4];
        for (int j = 0; j < 33; j++)
        {
            int b = 4 * j + 8;
            SBox(order[j % 8], ref w[b], ref w[b + 1], ref w[b + 2], ref w[b + 3]);
        }

        w[8..].CopyTo(_roundKeys);
        _hasKey = true;
    }

    public void EncryptBlock(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        EnsureKey();
        ValidateBlock(src, dst);

        uint a = BinaryPrimitives.ReadUInt32LittleEndian(src);
        uint b = BinaryPrimitives.ReadUInt32LittleEndian(src[4..]);
        uint c = BinaryPrimitives.ReadUInt32LittleEndian(src[8..]);
        uint d = BinaryPrimitives.ReadUInt32LittleEndian(src[12..]);

        for (int i = 0; i < 31; i++)
        {
            a ^= _roundKeys[4 * i];
            b ^= _roundKeys[4 * i + 1];
            c ^= _roundKeys[4 * i + 2];
            d ^= _roundKeys[4 * i + 3];

            SBox(i % 8, ref a, ref b, ref c, ref d);
            LinearTransform(ref a, ref b, ref c, ref d);
        }

        a ^= _roundKeys[124];
        b ^= _roundKeys[125];
        c ^= _roundKeys[126];
        d ^= _roundKeys[127];
        SBox(7, ref a, ref b, ref c, ref d);
        a ^= _roundKeys[128];
        b ^= _roundKeys[129];
        c ^= _roundKeys[130];
        d ^= _roundKeys[131];

        BinaryPrimitives.WriteUInt32LittleEndian(dst, a);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[4..], b);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[8..], c);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[12..], d);
    }

    public void DecryptBlock(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        EnsureKey();
        ValidateBlock(src, dst);

        uint a = BinaryPrimitives.ReadUInt32LittleEndian(src);
        uint b = BinaryPrimitives.ReadUInt32LittleEndian(src[4..]);
        uint c = BinaryPrimitives.ReadUInt32LittleEndian(src[8..]);
        uint d = BinaryPrimitives.ReadUInt32LittleEndian(src[12..]);

        a ^= _roundKeys[128];
        b ^= _roundKeys[129];
        c ^= _roundKeys[130];
        d ^= _roundKeys[131];
        InvSBox(7, ref a, ref b, ref c, ref d);

        a ^= _roundKeys[124];
        b ^= _roundKeys[125];
        c ^= _roundKeys[126];
        d ^= _roundKeys[127];

        for (int i = 30; i >= 0; i--)
        {
            InvLinearTransform(ref a, ref b, ref c, ref d);
            InvSBox(i % 8, ref a, ref b, ref c, ref d);
            a ^= _roundKeys[4 * i];
            b ^= _roundKeys[4 * i + 1];
            c ^= _roundKeys[4 * i + 2];
            d ^= _roundKeys[4 * i + 3];
        }

        BinaryPrimitives.WriteUInt32LittleEndian(dst, a);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[4..], b);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[8..], c);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[12..], d);
    }

    private void EnsureKey()
    {
        if (!_hasKey) throw new InvalidOperationException("Key is not installed: call SetKey");
    }

    private void ValidateBlock(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        if (src.Length < BlockSize || dst.Length < BlockSize) throw new ArgumentException($"Block {Name} must be {BlockSize} bytes (src={src.Length}, dst={dst.Length})");
    }

     private static void LinearTransform(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        a = BitOperations.RotateLeft(a, 13);
        c = BitOperations.RotateLeft(c, 3);
        b ^= a ^ c;
        d ^= c ^ (a << 3);
        b = BitOperations.RotateLeft(b, 1);
        d = BitOperations.RotateLeft(d, 7);
        a ^= b ^ d;
        c ^= d ^ (b << 7);
        a = BitOperations.RotateLeft(a, 5);
        c = BitOperations.RotateLeft(c, 22);
    }

    private static void InvLinearTransform(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        c = BitOperations.RotateRight(c, 22);
        a = BitOperations.RotateRight(a, 5);
        c ^= d ^ (b << 7);
        a ^= b ^ d;
        d = BitOperations.RotateRight(d, 7);
        b = BitOperations.RotateRight(b, 1);
        d ^= c ^ (a << 3);
        b ^= a ^ c;
        c = BitOperations.RotateRight(c, 3);
        a = BitOperations.RotateRight(a, 13);
    }

    private static void SBox(int i, ref uint a, ref uint b, ref uint c, ref uint d)
    {
        switch (i)
        {
            case 0: S0(ref a, ref b, ref c, ref d); break;
            case 1: S1(ref a, ref b, ref c, ref d); break;
            case 2: S2(ref a, ref b, ref c, ref d); break;
            case 3: S3(ref a, ref b, ref c, ref d); break;
            case 4: S4(ref a, ref b, ref c, ref d); break;
            case 5: S5(ref a, ref b, ref c, ref d); break;
            case 6: S6(ref a, ref b, ref c, ref d); break;
            default: S7(ref a, ref b, ref c, ref d); break;
        }
    }

    private static void InvSBox(int i, ref uint a, ref uint b, ref uint c, ref uint d)
    {
        switch (i)
        {
            case 0: InvS0(ref a, ref b, ref c, ref d); break;
            case 1: InvS1(ref a, ref b, ref c, ref d); break;
            case 2: InvS2(ref a, ref b, ref c, ref d); break;
            case 3: InvS3(ref a, ref b, ref c, ref d); break;
            case 4: InvS4(ref a, ref b, ref c, ref d); break;
            case 5: InvS5(ref a, ref b, ref c, ref d); break;
            case 6: InvS6(ref a, ref b, ref c, ref d); break;
            default: InvS7(ref a, ref b, ref c, ref d); break;
        }
    }

    private static void S0(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        d ^= a;
        uint t0 = b;
        b &= d;
        t0 ^= c;
        b ^= a;
        a |= d;
        a ^= t0;
        t0 ^= d;
        d ^= c;
        c |= b;
        c ^= t0;
        t0 = ~t0;
        t0 |= b;
        b ^= d;
        b ^= t0;
        d |= a;
        b ^= d;
        t0 ^= d;
        d = a; a = b; b = t0;
    }

    private static void S1(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        a = ~a;
        c = ~c;
        uint t0 = a;
        a &= b;
        c ^= a;
        a |= d;
        d ^= c;
        b ^= a;
        a ^= t0;
        t0 |= b;
        b ^= d;
        c |= a;
        c &= t0;
        a ^= b;
        b &= c;
        b ^= a;
        a &= c;
        t0 ^= a;
        a = c; c = d; d = b; b = t0;
    }

    private static void S2(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        uint t0 = a;
        a &= c;
        a ^= d;
        c ^= b;
        c ^= a;
        d |= t0;
        d ^= b;
        t0 ^= c;
        b = d;
        d |= t0;
        d ^= a;
        a &= b;
        t0 ^= a;
        b ^= d;
        b ^= t0;
        a = c; c = b; b = d; d = ~t0;
    }

    private static void S3(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        uint t0 = a;
        a |= d;
        d ^= b;
        b &= t0;
        t0 ^= c;
        c ^= d;
        d &= a;
        t0 |= b;
        d ^= t0;
        a ^= b;
        t0 &= a;
        b ^= d;
        t0 ^= c;
        b |= a;
        b ^= c;
        a ^= d;
        c = b;
        b |= d;
        a ^= b;
        b = c; c = d; d = t0;
    }

    private static void S4(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        b ^= d;
        d = ~d;
        c ^= d;
        d ^= a;
        uint t0 = b;
        b &= d;
        b ^= c;
        t0 ^= d;
        a ^= t0;
        c &= t0;
        c ^= a;
        a &= b;
        d ^= a;
        t0 |= b;
        t0 ^= a;
        a |= d;
        a ^= c;
        c &= d;
        a = ~a;
        t0 ^= c;
        c = a; a = b; b = t0;
    }

    private static void S5(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        a ^= b;
        b ^= d;
        d = ~d;
        uint t0 = b;
        b &= a;
        c ^= d;
        b ^= c;
        c |= t0;
        t0 ^= d;
        d &= b;
        d ^= a;
        t0 ^= b;
        t0 ^= c;
        c ^= a;
        a &= d;
        c = ~c;
        a ^= t0;
        t0 |= d;
        t0 ^= c;
        c = a; a = b; b = d; d = t0;
    }

    private static void S6(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        c = ~c;
        uint t0 = d;
        d &= a;
        a ^= t0;
        d ^= c;
        c |= t0;
        b ^= d;
        c ^= a;
        a |= b;
        c ^= b;
        t0 ^= a;
        a |= d;
        a ^= c;
        t0 ^= d;
        t0 ^= a;
        d = ~d;
        c &= t0;
        d ^= c;
        c = t0;
    }

    private static void S7(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        uint t0 = b;
        b |= c;
        b ^= d;
        t0 ^= c;
        c ^= b;
        d |= t0;
        d &= a;
        t0 ^= c;
        d ^= b;
        b |= t0;
        b ^= a;
        a |= t0;
        a ^= c;
        b ^= t0;
        c ^= b;
        b &= a;
        b ^= t0;
        c = ~c;
        c |= a;
        t0 ^= c;
        c = b; b = d; d = a; a = t0;
    }

    private static void InvS0(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        c = ~c;
        uint t0 = b;
        b |= a;
        t0 = ~t0;
        b ^= c;
        c |= t0;
        b ^= d;
        a ^= t0;
        c ^= a;
        a &= d;
        t0 ^= a;
        a |= b;
        a ^= c;
        d ^= t0;
        c ^= b;
        d ^= a;
        d ^= b;
        c &= d;
        t0 ^= c;
        c = b; b = t0;
    }

    private static void InvS1(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        uint t0 = b;
        b ^= d;
        d &= b;
        t0 ^= c;
        d ^= a;
        a |= b;
        c ^= d;
        a ^= t0;
        a |= c;
        b ^= d;
        a ^= b;
        b |= d;
        b ^= a;
        t0 = ~t0;
        t0 ^= b;
        b |= a;
        b ^= a;
        b |= t0;
        d ^= b;
        b = a; a = t0; t0 = c; c = d; d = t0;
    }

    private static void InvS2(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        c ^= d;
        d ^= a;
        uint t0 = d;
        d &= c;
        d ^= b;
        b |= c;
        b ^= t0;
        t0 &= d;
        c ^= d;
        t0 &= a;
        t0 ^= c;
        c &= b;
        c |= a;
        d = ~d;
        c ^= d;
        a ^= d;
        a &= b;
        d ^= t0;
        d ^= a;
        a = b; b = t0;
    }

    private static void InvS3(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        uint t0 = c;
        c ^= b;
        a ^= c;
        t0 &= c;
        t0 ^= a;
        a &= b;
        b ^= d;
        d |= t0;
        c ^= d;
        a ^= d;
        b ^= t0;
        d &= c;
        d ^= b;
        b ^= a;
        b |= c;
        a ^= d;
        b ^= t0;
        a ^= b;
        t0 = a; a = c; c = d; d = t0;
    }

    private static void InvS4(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        uint t0 = c;
        c &= d;
        c ^= b;
        b |= d;
        b &= a;
        t0 ^= c;
        t0 ^= b;
        b &= c;
        a = ~a;
        d ^= t0;
        b ^= d;
        d &= a;
        d ^= c;
        a ^= b;
        c &= a;
        d ^= a;
        c ^= t0;
        c |= d;
        d ^= a;
        c ^= b;
        b = d; d = t0;
    }

    private static void InvS5(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        b = ~b;
        uint t0 = d;
        c ^= b;
        d |= a;
        d ^= c;
        c |= b;
        c &= a;
        t0 ^= d;
        c ^= t0;
        t0 |= a;
        t0 ^= b;
        b &= c;
        b ^= d;
        t0 ^= c;
        d &= t0;
        t0 ^= b;
        d ^= t0;
        t0 = ~t0;
        d ^= a;
        a = b; b = t0; t0 = d; d = c; c = t0;
    }

    private static void InvS6(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        a ^= c;
        uint t0 = c;
        c &= a;
        t0 ^= d;
        c = ~c;
        d ^= b;
        c ^= d;
        t0 |= a;
        a ^= c;
        d ^= t0;
        t0 ^= b;
        b &= d;
        b ^= a;
        a ^= d;
        a |= c;
        d ^= b;
        t0 ^= a;
        a = b; b = c; c = t0;
    }

    private static void InvS7(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        uint t0 = c;
        c ^= a;
        a &= d;
        t0 |= d;
        c = ~c;
        d ^= b;
        b |= a;
        a ^= c;
        c &= t0;
        d &= t0;
        b ^= c;
        c ^= a;
        a |= c;
        t0 ^= b;
        a ^= d;
        d ^= t0;
        t0 |= a;
        d ^= c;
        t0 ^= c;
        c = b; b = a; a = d; d = t0;
    }
}