namespace Crypto;

// main interface of block cipher
public interface IBlockCipher
{
    string Name { get; }
    int BlockSizeBytes { get; }
    IReadOnlyList<int> AllowedKeySizes { get; }
    void SetKey(ReadOnlySpan<byte> src);
    void EncryptBlock(ReadOnlySpan<byte> src, Span<byte> dst);
    void DecryptBlock(ReadOnlySpan<byte> src, Span<byte> dst);
}