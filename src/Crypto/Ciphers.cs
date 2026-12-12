namespace Crypto;

// Algorithms: MARS and Serpent
public static class Ciphers
{
    public const string SerpentName = "Serpent";
    public const string MarsName = "MARS";

    public const byte SerpentId = 1;
    public const byte MarsId = 2;

    public static IBlockCipher Create(string name)
    {
        var normal = name.Trim().ToUpperInvariant();
        return normal switch
        {
            "SERPENT" => throw new NotSupportedException("Serpent later"),
            "MARS" => throw new NotSupportedException("MARS later"),
            _ => throw new NotSupportedException(
                $"Unrecognised algorithm name: '{name}'")
        };
    }

    public static IBlockCipher Create(byte id) => id switch
    {
        SerpentId => throw new NotSupportedException("Serpent later"),
        MarsId => throw new NotSupportedException("MARS later"),
        _ => throw new NotSupportedException($"Unrecognised algorithm name: {id}")
    };

    public static byte IdOf(string name)
    {
        var normal = name.Trim().ToUpperInvariant();
        return normal switch
        {
            "SERPENT" => SerpentId,
            "MARS" => MarsId,
            _ => throw new NotSupportedException($"Unrecognised algorithm name: '{name}'")
        };
    }

    public static string NameOf(byte id) => id switch
    {
        SerpentId => SerpentName,
        MarsId => MarsName,
        _ => throw new NotSupportedException($"Unrecognised algorithm name: {id}")
    };

    public static IReadOnlyList<string> Supported { get; } = [SerpentName, MarsName];
}