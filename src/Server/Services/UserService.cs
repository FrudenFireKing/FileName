using System.Security.Cryptography;
using System.Text.Json;
using Server.Models;

namespace Server.Services;

public class UserService
{
    private const int Iterations = 600_000;
    private const int SaltSize = 16;
    private const int HashSize = 32;

    private readonly string _usersFile;
    private readonly SemaphoreSlim _ioLock = new(1, 1);
    private List<UserInfo> _users = new();

    public UserService(IWebHostEnvironment env)
    {
        _usersFile = Path.Combine(env.ContentRootPath, "Data", "users.json");
    }

    private static (string Hash, string Salt) HashPassword(string password, byte[]? salt = null)
    {
        salt ??= RandomNumberGenerator.GetBytes(SaltSize); 
        using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, Iterations, HashAlgorithmName.SHA256);
        return (Convert.ToBase64String(pbkdf2.GetBytes(HashSize)), Convert.ToBase64String(salt));
    }

    public async Task<bool> LoginExistsAsync(string login)
    {
        await _ioLock.WaitAsync();
        try
        {
            await LoadAsync();
            return _users.Any(u => u.Login == login);
        }
        finally { _ioLock.Release(); }
    }

    public async Task<UserInfo> RegisterAsync(string login, string password)
    {
        await _ioLock.WaitAsync();
        try
        {
            await LoadAsync();
            if (_users.Any(u => u.Login == login))
                throw new InvalidOperationException("Login exists");
            
            var (hash, salt) = HashPassword(password);
            var user = new UserInfo
            {
                Id = Guid.NewGuid(),
                Login = login,
                PasswordHash = hash,
                Salt = salt,
                CreatedAt = DateTime.UtcNow
            };
            _users.Add(user);
            await SaveAsync();
            return user;
        }
        finally { _ioLock.Release(); }
    }

    public async Task<UserInfo?> VerifyAsync(string login, string password)
    {
        await _ioLock.WaitAsync();
        try
        {
            await LoadAsync();
            var user = _users.FirstOrDefault(u => u.Login == login);
            if (user is null) return null;
            var salt = Convert.FromBase64String(user.Salt);
            var (hash, _) = HashPassword(password, salt);
            var stored = Convert.FromBase64String(user.PasswordHash);
            return CryptographicOperations.FixedTimeEquals(stored, Convert.FromBase64String(hash)) ? user : null;
        }
        finally { _ioLock.Release(); }
    }

    private async LoadAsync()
    {
        if  (!File.Exists(_userFile))
        {
            _users = new List<UserInfo>();
            return;
        }
        await using var fs = File.openRead(_usersFile);
        _users = await JsonSerialiser.DeserializeAsync<List<UserInfo>>(fs) ?? new List<UserInfo>();
    }

    private async Task SaveAsync()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_usersFile)!);
        await using var fs = File.Create(_usersFile);
        await JsonSerializer.SerializeAsync(fs, _users);
    }
}