using Crypto;
using Xunit;

namespace Crypto.Tests;

// Tests for Serpent
public class SerpentTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Theory]
    // key 128 bit, plaintext, ciphertext
    [InlineData("00000000000000000000000000000000",
               "D29D576FCEA3A3A7ED9099F29273D78E",
               "B2288B968AE8B08648D1CE9606FD992D")]
    // key 192 bits
    [InlineData("000000000000000000000000000000000000000000000000",
               "D29D576FCEABA3A7ED9899F2927BD78E",
               "130E353E1037C22405E8FAEFB2C3C3E9")]
    // key 256 bits
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000",
               "D095576FCEA3E3A7ED98D9F29073D78E",
               "B90EE5862DE69168F2BDD5125B45472B")]
    // key 128 bits, not 0
    [InlineData("000102030405060708090A0B0C0D0E0F",
               "000102030405060708090A0B0C0D0E0F",
               "4C7D8A328072A22C823E4A1F3ACDA16D")]
    // key 192 бbits, not 0
    [InlineData("101112131415161718191A1B1C1D1E1F2021222324252627",
               "0102030405060708090A0B0C0D0E0F10",
               "99A20868861073C0A0125420FD7325A7")]
    // key 256 bits, not 0
    [InlineData("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
               "02030405060708090A0B0C0D0E0F1011",
               "691182D5040FF6B6FBFD105039D4C19D")]
    public void EncryptBlock_MatchesKnownVectors(string keyHex, string plainHex, string cipherHex)
    {
        var serpent = new Serpent();
        serpent.SetKey(Hex(keyHex));

        var dst = new byte[Serpent.BlockSize];
        serpent.EncryptBlock(Hex(plainHex), dst);

        Assert.Equal(Hex(cipherHex), dst);
    }

    [Theory]
    [InlineData("00000000000000000000000000000000",
               "D29D576FCEA3A3A7ED9099F29273D78E",
               "B2288B968AE8B08648D1CE9606FD992D")]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000",
               "D095576FCEA3E3A7ED98D9F29073D78E",
               "B90EE5862DE69168F2BDD5125B45472B")]
    public void DecryptBlock_MatchesKnownVectors(string keyHex, string plainHex, string cipherHex)
    {
        var serpent = new Serpent();
        serpent.SetKey(Hex(keyHex));

        var dst = new byte[Serpent.BlockSize];
        serpent.DecryptBlock(Hex(cipherHex), dst);

        Assert.Equal(Hex(plainHex), dst);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void EncryptThenDecrypt_RoundTrips(int keyLength)
    {
        var key = new byte[keyLength];
        Random.Shared.NextBytes(key);
        var plain = new byte[16];
        Random.Shared.NextBytes(plain);

        var serpent = new Serpent();
        serpent.SetKey(key);

        var cipher = new byte[16];
        var decrypted = new byte[16];
        serpent.EncryptBlock(plain, cipher);
        serpent.DecryptBlock(cipher, decrypted);

        Assert.Equal(plain, decrypted);
    }

    [Fact]
    public void SetKey_RejectsWrongKeyLength()
    {
        var serpent = new Serpent();
        Assert.Throws<ArgumentException>(() => serpent.SetKey(new byte[20]));
        Assert.Throws<ArgumentException>(() => serpent.SetKey(new byte[0]));
    }

    [Fact]
    public void EncryptBlock_RequiresKey()
    {
        var serpent = new Serpent();
        Assert.Throws<InvalidOperationException>(
            () => serpent.EncryptBlock(new byte[16], new byte[16]));
    }
}