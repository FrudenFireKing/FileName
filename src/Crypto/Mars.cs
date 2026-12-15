using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Crypto;

// Mars

public sealed class Mars : IBlockCipher
{
    public const int BlockSize = 16;
    private static readonly int[] KeySizes = { 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56 };

    private static readonly uint[] Sbox = BuildSbox();

    public static IReadOnlyList<uint> SboxTable => Sbox;

    private static uint[] BuildSbox()
    {
        const uint c1 = 0xB7E15162;
        const uint c2 = 0x243F6A88;
        const uint c3 = 0x02917D59;

        var sbox = new uint[512];
        Span<byte> msg = stackalloc byte[16];
        Span<byte> digest = stackalloc byte[20];
        for (int i = 0; i < 103; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(msg, (uint)(5 * i));
            BinaryPrimitives.WriteUInt32LittleEndian(msg[4..], c1);
            BinaryPrimitives.WriteUInt32LittleEndian(msg[8..], c2);
            BinaryPrimitives.WriteUInt32LittleEndian(msg[12..], c3);
            SHA1.HashData(msg, digest);
            for (int j = 0; j < 5 && 5 * i + j < 512; j++)
                sbox[5 * i + j] = BinaryPrimitives.ReadUInt32LittleEndian(digest[(4 * j)..]);
        }

        for (int half = 0; half < 2; half++)
        {
            int lo = half * 256;
            for (int i = lo; i < lo + 256; i++)
            {
                for (int j = lo; j < lo + 256; j++)
                {
                    if (j != i && ZeroByteCount(sbox[i] ^ sbox[j]) >= 2)
                    {
                        sbox[i] = 3 * sbox[i];
                        break;
                    }
                }
            }
        }

        return sbox;
    }

    private static int ZeroByteCount(uint x)
    {
        int n = 0;
        for (int k = 0; k < 4; k++)
            if (((x >> (8 * k)) & 0xFF) == 0) n++;
        return n;
    }

    private readonly uint[] _ek = new uint[40];
    private bool _hasKey;

    public string Name => "MARS";
    public int BlockSizeBytes => BlockSize;
    public IReadOnlyList<int> AllowedKeySizes => KeySizes;

    public void SetKey(ReadOnlySpan<byte> key)
    {
        if (key.Length < 16 || key.Length > 56 || key.Length % 4 != 0) throw new ArgumentException($"MARS must be 16..56 bytes multiple of 4, got {key.Length}");

        Span<uint> t = stackalloc uint[15];
        t.Clear();
        int words = key.Length / 4;
        for (int i = 0; i < words; i++)
            t[i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(4 * i)..]);
        t[words] = (uint)words;

        for (int j = 0; j < 4; j++)
        {
            for (int i = 0; i < 15; i++)
                t[i] ^= Rotl(t[(i + 8) % 15] ^ t[(i + 13) % 15], 3) ^ (uint)(4 * i + j);

            for (int round = 0; round < 4; round++)
                for (int i = 0; i < 15; i++)
                    t[i] = Rotl(t[i] + Sbox[t[(i + 14) % 15] % 512], 9);

            for (int i = 0; i < 10; i++)
                _ek[10 * j + i] = t[(4 * i) % 15];
        }
        
        for (int i = 5; i < 37; i += 2)
        {
            uint w = _ek[i] | 3;
            uint m = (~w ^ (w << 1)) & (~w ^ (w >> 1)) & 0x7ffffffe;
            m &= m >> 1; m &= m >> 2; m &= m >> 4;
            m |= m << 1; m |= m << 2; m |= m << 4;
            m &= 0x7ffffffc;
            w ^= Rotl(Sbox[265 + (_ek[i] & 3)], _ek[i - 1]) & m;
            _ek[i] = w;
        }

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

        a += _ek[0]; b += _ek[1]; c += _ek[2]; d += _ek[3];
        for (int i = 0; i < 8; i++)
        {
            b = (b ^ Sbox[a & 0xFF]) + Sbox[((a >> 8) & 0xFF) + 256];
            c += Sbox[(a >> 16) & 0xFF];
            a = Rotr(a, 24);
            d ^= Sbox[(a & 0xFF) + 256];
            if (i % 4 == 0) a += d;
            if (i % 4 == 1) a += b;
            (a, b, c, d) = (b, c, d, a);
        }

        for (int i = 0; i < 16; i++)
        {
            uint t = Rotl(a, 13);
            uint r = Rotl(t * _ek[2 * i + 5], 10);
            uint m = a + _ek[2 * i + 4];
            uint l = Rotl(Sbox[m & 0x1FF] ^ Rotr(r, 5) ^ r, r);
            c += Rotl(m, Rotr(r, 5));
            if (i < 8) { b += l; d ^= r; }
            else { d += l; b ^= r; }
            (a, b, c, d) = (b, c, d, t);
        }

        for (int i = 0; i < 8; i++)
        {
            if (i % 4 == 2) a -= d;
            if (i % 4 == 3) a -= b;
            b ^= Sbox[(a & 0xFF) + 256];
            c -= Sbox[a >> 24];
            uint t = Rotl(a, 24);
            d = (d - Sbox[((a >> 16) & 0xFF) + 256]) ^ Sbox[t & 0xFF];
            (a, b, c, d) = (b, c, d, t);
        }

        a -= _ek[36]; b -= _ek[37]; c -= _ek[38]; d -= _ek[39];

        BinaryPrimitives.WriteUInt32LittleEndian(dst, a);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[4..], b);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[8..], c);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[12..], d);
    }

     public void DecryptBlock(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        EnsureKey();
        ValidateBlock(src, dst);

        uint d = BinaryPrimitives.ReadUInt32LittleEndian(src);
        uint c = BinaryPrimitives.ReadUInt32LittleEndian(src[4..]);
        uint b = BinaryPrimitives.ReadUInt32LittleEndian(src[8..]);
        uint a = BinaryPrimitives.ReadUInt32LittleEndian(src[12..]);

        d += _ek[36]; c += _ek[37]; b += _ek[38]; a += _ek[39];

        for (int i = 0; i < 8; i++)
        {
            b = (b ^ Sbox[a & 0xFF]) + Sbox[((a >> 8) & 0xFF) + 256];
            c += Sbox[(a >> 16) & 0xFF];
            a = Rotr(a, 24);
            d ^= Sbox[(a & 0xFF) + 256];
            if (i % 4 == 0) a += d;
            if (i % 4 == 1) a += b;
            (a, b, c, d) = (b, c, d, a);
        }

        for (int i = 0; i < 16; i++)
        {
            uint t = Rotr(a, 13);
            uint r = Rotl(a * _ek[35 - 2 * i], 10);
            uint m = t + _ek[34 - 2 * i];
            uint l = Rotl(Sbox[m & 0x1FF] ^ Rotr(r, 5) ^ r, r);
            c -= Rotl(m, Rotr(r, 5));
            if (i < 8) { b -= l; d ^= r; }
            else { d -= l; b ^= r; }
            (a, b, c, d) = (b, c, d, t);
        }

        for (int i = 0; i < 8; i++)
        {
            if (i % 4 == 2) a -= d;
            if (i % 4 == 3) a -= b;
            b ^= Sbox[(a & 0xFF) + 256];
            c -= Sbox[a >> 24];
            uint t = Rotl(a, 24);
            d = (d - Sbox[((a >> 16) & 0xFF) + 256]) ^ Sbox[t & 0xFF];
            (a, b, c, d) = (b, c, d, t);
        }

        d -= _ek[0]; c -= _ek[1]; b -= _ek[2]; a -= _ek[3];

        BinaryPrimitives.WriteUInt32LittleEndian(dst, d);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[4..], c);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[8..], b);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[12..], a);
    }

    private void EnsureKey()
    {
        if (!_hasKey)
            throw new InvalidOperationException("Ключ не установлен: вызовите SetKey");
    }

    private void ValidateBlock(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        if (src.Length < BlockSize || dst.Length < BlockSize)
            throw new ArgumentException(
                $"Блок {Name} должен быть {BlockSize} байт (src={src.Length}, dst={dst.Length})");
    }

    private static uint Rotl(uint x, uint n) => BitOperations.RotateLeft(x, (int)(n & 31));
    private static uint Rotr(uint x, uint n) => BitOperations.RotateRight(x, (int)(n & 31));
}