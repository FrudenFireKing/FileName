using System.Security.Cryptography;
using System.Text;

namespace Crypto;

public static class FileCrypto
{
    public const byte FormatVersion = 1;
    public const int HeaderSize = 44;
    public const int TagSize = 32;
    public const int SaltSize = 16;
    public const int IvSize = 16;
    public const int KeySize = 32;
    public const int MacKeySize = 32;

    public const int DefaultIterations = 200_000;
    private static ReadOnlySpan<byte> Magic => "FNC1"u8;
    public readonly record struct FileInfo(string Algorithm, int Pbkdf2Iterations, byte[] Salt);

    public static FileInfo Encrypt(Stream plaintext, Stream output, string password, IBlockCipher cipher, int iterations = DefaultIterations)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        if (string.IsNullOrEmpty(password)) throw new ArgumentException("Password cannot be empty");
        if (iterations < 1_000) throw new ArgumentException("iterations number PBKDF2 is too small");

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] iv = RandomNumberGenerator.GetBytes(IvSize);
        byte[] keys = DeriveKeys(password, salt, iterationns);

        cipher.SetKey(keys.AsSpan(0, KeySize));
        byte[] macKey = keys.AsSpan(KeySize, MacKeySize).ToArray();
        CryptographicOperations.ZeroMemory(keys);

        byte[] header = BuildHeader(cipher, iterations, salt, iv);
        output.Write(header);

        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);
        mac.AppendData(header);

        var ctr = new CtrMode(cipher, iv);
        var buffer = new byte[64 * 1024];
        var enc = new byte[buffer.Length];
        int read;
        while ((read = plaintext.Read(buffer, 0, buffer.Length)) > 0)
        {
            ctr.Process(buffer.AsSpan(0, read), enc);
            output.Write(enc, 0, read);
            mac.AppendData(enc, 0, read);
        }

        output.Write(mac.GetHashAndReset());
        CryptographicOperations.ZeroMemory(macKey);
        CryptographicOperations.ZeroMemory(buffer);
        CryptographicOperations.ZeroMemory(enc);
        return new FileInfo(cipher.Name, iterations, salt);
    }

    private static void ReadExactly(Stream stream, Span<byte> buffer)
    {
        int total = 0;

        while (total < buffer.Length)
        {
            int read = stream.Read(buffer[total..]);
            if (read == 0) throw new CryptographicException("File is corrupted: data is lost");
            total += read;
        }
    }
}