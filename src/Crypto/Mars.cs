using System.Buffers.Binary;
using System.Numerics;

namespace Crypto;

// Mars

public sealed class Mars : IBlockCipher
{
    public const int BlockSize = 16;
    private static readonly int[] KeySizes = { 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56 };


    private static uint Rotl(uint x, uint n) => BitOperations.RotateLeft(x, (int)(n & 31));
    private static uint Rotr(uint x, uint n) => BitOperations.RotateRight(x, (int)(n & 31));
}