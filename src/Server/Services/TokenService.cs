using System.Security.Cryptography;

using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Server.Models;

// Authorization token
namespace Server.Services;

public class TokenService
{
    private static readonly TimeSpan DefaultLifetime = TimeSpan.FromHours(2);
    private const string Issuer = "FileNameServer";

    private readonly byte[] _secret;

    public TokenService(IWebHostEnvironment env)
    {
        var keyFile = Path.Combine(env.ContentRootPath, "Data", "token.key");
        Directory.CreateDirectory(Path.GetDirectoryName(keyFile)!);

        if (File.Exists(keyFile))
        {
            _secret = File.ReadAllBytes(keyFile);
            if (_secret.Length < 32) throw new InvalidOperationException("The token secret is corrupted: delete Data/token.key and restart the server");
        }
        else
        {
            _secret = RandomNumberGenerator.GetBytes(64);
            File.WriteAllBytes(keyFile, _secret);
        }
    }

    public sealed record TokenIssued(string Token, long ExpiresAtUnix);
    public sealed record TokenInfo(Guid UserId, string Login, long ExpiresAtUnix);

    private sealed record TokenPayload(string Sub, string Login, string Iss, long Iat, long Exp, string Jti);
    
    public TokenIssued IssueToken(UserInfo user)
    {
        var now = DateTimeOffset.UtcNow;
        var expires = now.Add(DefaultLifetime);
        var payload = new TokenPayload(
            Sub: user.Id.ToString(),
            Login: user.Login,
            Iss: Issuer,
            Iat: now.ToUnixTimeSeconds(),
            Exp: expires.ToUnixTimeSeconds(),
            Jti: Guid.NewGuid().ToString("N")
        );
        var payloadB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload)));
        var signature = Sign(Encoding.UTF8.GetBytes(payloadB64));
        return new TokenIssued(payloadB64 + "." + Base64UrlEncode(signature), expires.ToUnixTimeSeconds());
    }

    public TokenInfo? Validate(string? token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;

        var parts = token.Split('.');
        if (parts.Length != 2) return null;

        byte[] payloadBytes;
        byte[] signature;
        try
        {
            payloadBytes = Base64UrlDecode(parts[0]);
            signature = Base64UrlDecode(parts[1]);
        }
        catch (FormatException) { return null; }

        if (!CryptographicOperations.FixedTimeEquals(Sign(Encoding.UTF8.GetBytes(parts[0])), signature)) return null;

        TokenPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<TokenPayload>(payloadBytes);
        }
        catch (JsonException) { return null; }

        if (payload is null || payload.Iss != Issuer) return null;
        if (!Guid.TryParse(payload.Sub, out var userId)) return null;
        if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= payload.Exp) return null;

        return new TokenInfo(userId, payload.Login, payload.Exp);
    }

    private byte[] Sign(byte[] data)
    {
        using var hmac = new HMACSHA256(_secret);
        return hmac.ComputeHash(data);
    }

    private static string Base64UrlEncode(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string text)
    {
        var base64 = text.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(base64.PadRight(base64.Length + (4 - base64.Length % 4) % 4, '='));
    }
}