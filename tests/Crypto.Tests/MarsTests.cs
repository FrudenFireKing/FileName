using Crypto;
using Xunit;

namespace Crypto.Tests;

// MARS tests

public class MarsTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s);

    [Theory]
    [InlineData("80000000000000000000000000000000",
               "00000000000000000000000000000000",
               "B3E2AD5608AC1B6733A7CB4FDF8F9952")]
    [InlineData("00000000000000000000000000000000",
               "00000000000000000000000000000000",
               "DCC07B8DFB0738D6E30A22DFCF27E886")]
    [InlineData("8A0C8A76296FC6314C156D9DFE96BC72",
               "5F36FD8ADBEA1B49F95FD549B7D59D90",
               "E70263BEE6ABD5E9A0EBC64E7EB01668")]
    [InlineData("25CA4CC05898DE604E8C853DA471F710",
               "C278CE0128675B3B425045E7A80B6F7A",
               "C2FC0F47B2871DD1238CC51BF668877F")]
    [InlineData("41EAACA8C107FAA41967D34D556377345A19A77A3802A078",
               "717721CFF4CFA210B0E411EAD72DB6D3",
               "59E4CBBE16E9B96D3349F0206B4DC499")]
    [InlineData("5D9B4A9B6262E51D481D9FDB094F591E784FB3BBA1C03E53",
               "14DE5390D846AF26E572B95172999763",
               "854CE3C7C8E4AC49DEC30C0091DF4BC1")]
    [InlineData("B4DBCB20160686A54639CB5EF00BEA680EFE64E6AF54F0E8A1D64707DB68E097",
               "59FF8022D0081E5B051DE10DDD1B0897",
               "F301AD1D5B60BD860822141076498DEB")]
    [InlineData("8828C624369E59932D0E61EED1CE69139931F13BC00B071E538076BD8F7CC9BD",
               "C0675F1D24529A8437EAF03B29CA18AC",
               "6C145A2B6A8A578B4120BAEA63D4C63E")]
    public void EncryptBlock_MatchesKnownVectors(string keyHex, string plainHex, string cipherHex)
    {
        var mars = new Mars();
        mars.SetKey(Hex(keyHex));

        var dst = new byte[Mars.BlockSize];
        mars.EncryptBlock(Hex(plainHex), dst);

        Assert.Equal(Hex(cipherHex), dst);
    }

    [Theory]
    [InlineData("80000000000000000000000000000000",
               "00000000000000000000000000000000",
               "B3E2AD5608AC1B6733A7CB4FDF8F9952")]
    [InlineData("41EAACA8C107FAA41967D34D556377345A19A77A3802A078",
               "717721CFF4CFA210B0E411EAD72DB6D3",
               "59E4CBBE16E9B96D3349F0206B4DC499")]
    [InlineData("B4DBCB20160686A54639CB5EF00BEA680EFE64E6AF54F0E8A1D64707DB68E097",
               "59FF8022D0081E5B051DE10DDD1B0897",
               "F301AD1D5B60BD860822141076498DEB")]
    public void DecryptBlock_MatchesKnownVectors(string keyHex, string plainHex, string cipherHex)
    {
        var mars = new Mars();
        mars.SetKey(Hex(keyHex));

        var dst = new byte[Mars.BlockSize];
        mars.DecryptBlock(Hex(cipherHex), dst);

        Assert.Equal(Hex(plainHex), dst);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(20)]
    [InlineData(24)]
    [InlineData(28)]
    [InlineData(32)]
    [InlineData(40)]
    [InlineData(56)]
    public void EncryptThenDecrypt_RoundTrips(int keyLength)
    {
        var key = new byte[keyLength];
        Random.Shared.NextBytes(key);
        var plain = new byte[16];
        Random.Shared.NextBytes(plain);

        var mars = new Mars();
        mars.SetKey(key);

        var cipher = new byte[16];
        var decrypted = new byte[16];
        mars.EncryptBlock(plain, cipher);
        mars.DecryptBlock(cipher, decrypted);

        Assert.Equal(plain, decrypted);
    }

    [Fact]
    public void SetKey_RejectsWrongKeyLength()
    {
        var mars = new Mars();
        Assert.Throws<ArgumentException>(() => mars.SetKey(new byte[12]));   // слишком короткий
        Assert.Throws<ArgumentException>(() => mars.SetKey(new byte[20 - 2])); // не кратно 4
        Assert.Throws<ArgumentException>(() => mars.SetKey(new byte[60]));   // слишком длинный
    }
}