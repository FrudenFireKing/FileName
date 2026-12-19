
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

    public const int DefaultIterations = 600_000;

    private static ReadOnlySpan<byte> Magic => "FNC1"u8;

    public readonly record struct FileInfo(
        string Algorithm,
        int Pbkdf2Iterations,
        byte[] Salt,
        int KeySizeBits = 256
    );

    public static FileInfo Encrypt(
        Stream plaintext,
        Stream output,
        string password,
        IBlockCipher cipher,
        int iterations = DefaultIterations,
        Action<long>? onProgress = null,
        int keySizeBytes = KeySize)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        if (string.IsNullOrEmpty(password))
            throw new ArgumentException("Password cannot be empty");

        if (iterations < 1_000)
            throw new ArgumentException("PBKDF2 iterations number is too small");

        if (!cipher.AllowedKeySizes.Contains(keySizeBytes))
            throw new ArgumentException(
                $"Unsupported key size: {keySizeBytes * 8} bits for {cipher.Name}");

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] iv = RandomNumberGenerator.GetBytes(IvSize);

        byte[] keys = DeriveKeys(
            password, salt, iterations, keySizeBytes);

        cipher.SetKey(keys.AsSpan(0, keySizeBytes));

        byte[] macKey = keys
            .AsSpan(keySizeBytes, MacKeySize)
            .ToArray();

        CryptographicOperations.ZeroMemory(keys);

        byte[] header = BuildHeader(
            cipher, iterations, salt, iv, keySizeBytes);

        output.Write(header);

        using var mac = IncrementalHash.CreateHMAC(
            HashAlgorithmName.SHA256, macKey);

        mac.AppendData(header);

        var ctr = new CtrMode(cipher, iv);

        var buffer = new byte[64 * 1024];
        var enc = new byte[buffer.Length];

        int read;
        long totalProcessed = 0;

        while ((read = plaintext.Read(buffer, 0, buffer.Length)) > 0)
        {
            ctr.Process(buffer.AsSpan(0, read), enc);

            output.Write(enc, 0, read);
            mac.AppendData(enc, 0, read);

            totalProcessed += read;
            onProgress?.Invoke(totalProcessed);
        }

        output.Write(mac.GetHashAndReset());

        CryptographicOperations.ZeroMemory(macKey);
        CryptographicOperations.ZeroMemory(buffer);
        CryptographicOperations.ZeroMemory(enc);

        return new FileInfo(
            cipher.Name,
            iterations,
            salt,
            keySizeBytes * 8);
    }

    public static FileInfo Decrypt(
        Stream ciphertext,
        Stream output,
        string password,
        Action<long>? onProgress = null)
    {
        if (string.IsNullOrEmpty(password))
            throw new ArgumentException("Password cannot be empty");

        if (!ciphertext.CanSeek)
            throw new ArgumentException(
                "Needed a stream with positioning support (CanSeek)");

        if (ciphertext.Length < HeaderSize + TagSize)
            throw new CryptographicException("File is corrupted: too small");

        ciphertext.Position = 0;

        var header = new byte[HeaderSize];
        ReadExactly(ciphertext, header);

        if (!header.AsSpan(0, 4).SequenceEqual(Magic))
            throw new CryptographicException(
                "File is not encrypted (no FNC1 mark)");

        if (header[4] != FormatVersion)
            throw new CryptographicException(
                $"Not supported version of format: {header[4]}");

        byte algorithmId = header[5];

        int iterations = BitConverter.ToInt32(header, 8);

        if (iterations is < 1_000 or > 10_000_000)
            throw new CryptographicException(
                "File is corrupted: invalid number of PBKDF2 iterations");

        // Старые файлы содержат 0 в byte 6.
        // Для них используется ключ длиной 32 байта (256 бит).
        int keySizeBytes = header[6] == 0
            ? KeySize
            : header[6];

        var cipher = Ciphers.Create(algorithmId);

        if (!cipher.AllowedKeySizes.Contains(keySizeBytes))
            throw new CryptographicException(
                "File contains an unsupported key size");

        var salt = new byte[SaltSize];
        header.AsSpan(12, SaltSize).CopyTo(salt);

        var iv = new byte[IvSize];
        header.AsSpan(28, IvSize).CopyTo(iv);

        long dataLength = ciphertext.Length - TagSize;

        byte[] keys = DeriveKeys(
            password, salt, iterations, keySizeBytes);

        byte[] macKey = keys
            .AsSpan(keySizeBytes, MacKeySize)
            .ToArray();

        try
        {
            // Проверяем целостность файла до расшифровки.
            byte[] expectedTag;

            using (var mac = IncrementalHash.CreateHMAC(
                HashAlgorithmName.SHA256, macKey))
            {
                ciphertext.Position = 0;

                var buffer = new byte[64 * 1024];
                long rest = dataLength;

                while (rest > 0)
                {
                    int take = (int)Math.Min(buffer.Length, rest);

                    ReadExactly(
                        ciphertext,
                        buffer.AsSpan(0, take));

                    mac.AppendData(buffer, 0, take);
                    rest -= take;
                }

                expectedTag = mac.GetHashAndReset();

                CryptographicOperations.ZeroMemory(buffer);
            }

            ciphertext.Position = dataLength;

            var actualTag = new byte[TagSize];
            ReadExactly(ciphertext, actualTag);

            if (!CryptographicOperations.FixedTimeEquals(
                expectedTag, actualTag))
            {
                throw new CryptographicException(
                    "File is corrupted or Invalid password: integrity check failed");
            }

            // Расшифровка.
            cipher.SetKey(keys.AsSpan(0, keySizeBytes));

            var ctr = new CtrMode(cipher, iv);

            ciphertext.Position = HeaderSize;

            long remaining = dataLength - HeaderSize;

            var decryptBuffer = new byte[64 * 1024];
            var dec = new byte[decryptBuffer.Length];

            long totalProcessed = 0;

            while (remaining > 0)
            {
                int take = (int)Math.Min(
                    decryptBuffer.Length, remaining);

                ReadExactly(
                    ciphertext,
                    decryptBuffer.AsSpan(0, take));

                ctr.Process(
                    decryptBuffer.AsSpan(0, take), dec);

                output.Write(dec, 0, take);

                remaining -= take;
                totalProcessed += take;

                onProgress?.Invoke(totalProcessed);
            }

            CryptographicOperations.ZeroMemory(decryptBuffer);
            CryptographicOperations.ZeroMemory(dec);

            return new FileInfo(
                cipher.Name,
                iterations,
                salt,
                keySizeBytes * 8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static byte[] BuildHeader(
        IBlockCipher cipher,
        int iterations,
        byte[] salt,
        byte[] iv,
        int keySizeBytes)
    {
        var h = new byte[HeaderSize];

        Magic.CopyTo(h);

        h[4] = FormatVersion;
        h[5] = Ciphers.IdOf(cipher.Name);

        // Размер ключа хранится в байтах.
        h[6] = (byte)keySizeBytes;
        h[7] = 0;

        BitConverter.TryWriteBytes(
            h.AsSpan(8), iterations);

        salt.AsSpan().CopyTo(h.AsSpan(12));
        iv.AsSpan().CopyTo(h.AsSpan(28));

        return h;
    }

    private static byte[] DeriveKeys(
        string password,
        byte[] salt,
        int iterations,
        int keySizeBytes)
    {
        return Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            iterations,
            HashAlgorithmName.SHA256,
            keySizeBytes + MacKeySize);
    }

    private static void ReadExactly(
        Stream stream,
        Span<byte> buffer)
    {
        int total = 0;

        while (total < buffer.Length)
        {
            int read = stream.Read(buffer[total..]);

            if (read == 0)
                throw new CryptographicException(
                    "File is corrupted: data is lost");

            total += read;
        }
    }
}
