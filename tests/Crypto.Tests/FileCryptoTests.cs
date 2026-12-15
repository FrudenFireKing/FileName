using System.Security.Cryptography;
using Crypto;
using Xunit;

namespace Crypto.Tests;

// Tests for CTR and format of file: encrypt-decrypt, checks
public class FileCryptoTests
{
    private const int TestIterations = 2_000;

    private static byte[] RoundTrip(byte[] data, string password)
    {
        using var input = new MemoryStream(data);
        using var encrypted = new MemoryStream();
        FileCrypto.Encrypt(input, encrypted, password, new Serpent(), TestIterations);

        using var decrypted = new MemoryStream();
        encrypted.Position = 0;
        FileCrypto.Decrypt(encrypted, decrypted, password);
        return decrypted.ToArray();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(1000)]
    [InlineData(70_000)]
    public void EncryptDecrypt_RoundTrips(int length)
    {
        var data = new byte[length];
        Random.Shared.NextBytes(data);

        Assert.Equal(data, RoundTrip(data, "пароль"));
    }

    [Fact]
    public void Encrypt_UsesFreshIv()
    {
        var data = new byte[100];
        using var a = new MemoryStream();
        using var b = new MemoryStream();

        using (var input = new MemoryStream(data)) FileCrypto.Encrypt(input, a, "pw", new Serpent(), TestIterations);
        using (var input = new MemoryStream(data)) FileCrypto.Encrypt(input, b, "pw", new Serpent(), TestIterations);

        Assert.NotEqual(a.ToArray(), b.ToArray());
    }

    [Fact]
    public void Decrypt_WrongPassword_Fails()
    {
        var data = new byte[100];
        using var encrypted = new MemoryStream();
        using (var input = new MemoryStream(data)) FileCrypto.Encrypt(input, encrypted, "right", new Serpent(), TestIterations);

        encrypted.Position = 0;
        using var output = new MemoryStream();
        Assert.Throws<CryptographicException>(() => FileCrypto.Decrypt(encrypted, output, "wrong"));
    }

    [Fact]
    public void Decrypt_TamperedCiphertext_Fails()
    {
        var data = new byte[100];
        using var encrypted = new MemoryStream();
        using (var input = new MemoryStream(data)) FileCrypto.Encrypt(input, encrypted, "pw", new Serpent(), TestIterations);

        var bytes = encrypted.ToArray();
        bytes[^33] ^= 0xFF;

        using var tampered = new MemoryStream(bytes);
        using var output = new MemoryStream();
        Assert.Throws<CryptographicException>(() => FileCrypto.Decrypt(tampered, output, "pw"));
    }

    [Fact]
    public void Decrypt_TamperedHeader_Fails()
    {
        var data = new byte[100];
        using var encrypted = new MemoryStream();
        using (var input = new MemoryStream(data)) FileCrypto.Encrypt(input, encrypted, "pw", new Serpent(), TestIterations);

        var bytes = encrypted.ToArray();
        bytes[5] ^= 0xFF;

        using var tampered = new MemoryStream(bytes);
        using var output = new MemoryStream();
        Assert.ThrowsAny<CryptographicException>(() => FileCrypto.Decrypt(tampered, output, "pw"));
    }

    [Fact]
    public void Decrypt_NotOurFormat_Fails()
    {
        var garbage = new byte[200];
        Random.Shared.NextBytes(garbage);

        using var input = new MemoryStream(garbage);
        using var output = new MemoryStream();
        Assert.ThrowsAny<CryptographicException>(() => FileCrypto.Decrypt(input, output, "pw"));
    }

    [Theory]
    [InlineData("Serpent")]
    [InlineData("MARS")]
    public void EncryptDecrypt_RoundTrips_BothAlgorithms(string algorithm)
    {
        var data = new byte[1000];
        Random.Shared.NextBytes(data);

        using var input = new MemoryStream(data);
        using var encrypted = new MemoryStream();
        FileCrypto.Encrypt(input, encrypted, "pw", Ciphers.Create(algorithm), TestIterations);

        Assert.Equal(algorithm == "Serpent" ? Ciphers.SerpentId : Ciphers.MarsId, encrypted.ToArray()[5]);

        using var decrypted = new MemoryStream();
        encrypted.Position = 0;
        var info = FileCrypto.Decrypt(encrypted, decrypted, "pw");

        Assert.Equal(algorithm, info.Algorithm);
        Assert.Equal(data, decrypted.ToArray());
    }

    [Fact]
    public void Encrypt_WritesVersionAndAlgorithm()
    {
        using var input = new MemoryStream(new byte[10]);
        using var encrypted = new MemoryStream();
        FileCrypto.Encrypt(input, encrypted, "pw", new Serpent(), TestIterations);

        var bytes = encrypted.ToArray();
        Assert.Equal("FNC1"u8.ToArray(), bytes[..4]);
        Assert.Equal(FileCrypto.FormatVersion, bytes[4]);
        Assert.Equal(Ciphers.SerpentId, bytes[5]);
        Assert.Equal(TestIterations, BitConverter.ToInt32(bytes, 8));
        Assert.Equal(10, bytes.Length - FileCrypto.HeaderSize - FileCrypto.TagSize);
    }
}