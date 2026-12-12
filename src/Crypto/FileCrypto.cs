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

    public static FileInfo Decrypt(Stream ciphertext, Stream output, string password)
    {
        if (!ciphertext.CanSeek) throw new ArgumentException("Needed a stream with positioning support (CanSeek)");
        if (ciphertext.Length < HeaderSize + TagSize) throw new CryptographicException("File is corrupted: too small");

        ciphertext.Position = 0;
        var header = new byte[HeaderSize];
        ReadExactly(ciphertext, header);

        if (!header.AsSpan(0, 4).SequenceEqual(Magic)) throw new CryptographicException("File is not encrypted (no FNC1 mark)");
        if (header[4] != FormatVersion) throw new CryptographicException($"Not supported version of format: {header[4]} (expected {FormatVersion})");

        byte algorithmId = header[5];
        int iterations = BitConverter.ToInt32(header, 8);
        if (iterations is < 1_000 or > 10_000_000) throw new CryptographicException("File is corrupted: invalid number of PBKDF2 iterations");

        var salt = new byte[SaltSize];
        header.AsSpan(12, SaltSize).CopyTo(salt);
        var iv = new byte[IvSize];
        header.AsSpan(28, IvSize).CopyTo(iv);

        long dataLength = ciphertext.Length - TagSize;
        byte[] keys = DeriveKeys(password, salt, iterations);
        byte[] macKey = keys.AsSpan(KeySize, MacKeySize).ToArray();
        byte[] expectedTag;
        using (var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey))
        {
            ciphertext.Position = 0;
            var buffer = new byte[64 * 1024];
            long rest = dataLength;
            while (rest > 0)
            {
                int take = (int)Math.Min(buffer.Length, rest);
                ReadExactly(ciphertext, buffer.AsSpan(0, take));
                mac.AppendData(buffer, 0, take);
                rest -= take;
            }
            expectedTag = mac.GetHashAndReset();
        }

        ciphertext.Position = dataLength;
        var actualTag = new byte[TagSize];
        ReadExactly(ciphertext, actualTag);
        if (!CryptographicOperations.FixedTimeEquals(expectedTag, actualTag))
        {
            CryptographicOperations.ZeroMemory(keys);
            CryptographicOperations.ZeroMemory(macKey);
            throw new CryptographicException(
                "File is corrupted or Invalid password: integrity check failed");
        }

        try
        {
            var cipher = Ciphers.Create(algorithmId);
            cipher.SetKey(keys.AsSpan(0, KeySize));
            var ctr = new CtrMode(cipher, iv);

            ciphertext.Position = HeaderSize;
            long remaining = dataLength - HeaderSize;
            var buffer = new byte[64 * 1024];
            var dec = new byte[buffer.Length];
            while (remaining > 0)
            {
                int take = (int)Math.Min(buffer.Length, remaining);
                ReadExactly(ciphertext, buffer.AsSpan(0, take));
                ctr.Process(buffer.AsSpan(0, take), dec);
                output.Write(dec, 0, take);
                remaining -= take;
            }
            CryptographicOperations.ZeroMemory(buffer);
            CryptographicOperations.ZeroMemory(dec);
            return new FileInfo(cipher.Name, iterations, salt);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static byte[] BuildHeader(IBlockCipher cipher, int iterations, byte[] salt, byte[] iv)
    {
        var h = new byte[HeaderSize];
        Magic.CopyTo(h);
        h[4] = FormatVersion;
        h[5] = Ciphers.IdOf(cipher.Name);
        h[6] = 0;
        h[7] = 0;
        BitConverter.TryWriteBytes(h.AsSpan(8), iterations);
        salt.AsSpan().CopyTo(h.AsSpan(12));
        iv.AsSpan().CopyTo(h.AsSpan(28));
        return h;
    }

    private static byte[] DeriveKeys(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(
            password, salt, iterations, HashAlgorithmName.SHA256, KeySize + MacKeySize);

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