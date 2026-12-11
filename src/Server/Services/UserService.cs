using System.Security.Cryptography;
using System.Text.Json;
using Server.Models;

// Сервис учетных записей
namespace Server.Services;

public class UserService
{
    private const int DefaultIterations = 600_000;
    private const int SaltSize = 16;
    private const int HashSize = 32;

    private readonly string _usersFile;
    private readonly SemaphoreSlim _ioLock = new(1, 1);
    private List<UserInfo> _users = new();

    public UserService(IWebHostEnvironment env)
    {
        _usersFile = Path.Combine(env.ContentRootPath, "Data", "users.json");
    }

    private static (string Hash, string Salt, int Iterations) HashPassword(string password, byte[]? salt = null, int iterations = DefaultIterations)
    {
        salt ??= RandomNumberGenerator.GetBytes(SaltSize);
        var derived = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, HashSize);
        return (Convert.ToBase64String(derived), Convert.ToBase64String(salt), iterations);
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
            if (_users.Any(u => u.Login == login)) throw new InvalidOperationException("Login exists");

            var (hash, salt, iterations) = HashPassword(password);
            var user = new UserInfo
            {
                Id = Guid.NewGuid(),
                Login = login,
                PasswordHash = hash,
                Salt = salt,
                Pbkdf2Iterations = iterations,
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
            var stored = Convert.FromBase64String(user.PasswordHash);
            var iterations = user.Pbkdf2Iterations > 0 ? user.Pbkdf2Iterations : DefaultIterations;
            var (hash, _, _) = HashPassword(password, salt, iterations);
            return CryptographicOperations.FixedTimeEquals(stored, Convert.FromBase64String(hash)) ? user : null;
        }
        finally { _ioLock.Release(); }
    }

    public async Task<UserInfo?> GetByIdAsync(Guid id)
    {
        await _ioLock.WaitAsync();
        try
        {
            await LoadAsync();
            return _users.FirstOrDefault(u => u.Id == id);
        }
        finally { _ioLock.Release(); }
    }

    private async Task LoadAsync()
    {
        if  (!File.Exists(_usersFile))
        {
            _users = new List<UserInfo>();
            return;
        }
        await using var fs = File.OpenRead(_usersFile);
        try
        {
            _users = await JsonSerializer.DeserializeAsync<List<UserInfo>>(fs) ?? new List<UserInfo>();  
        }
        catch (JsonException)
        {
            _users = new List<UserInfo>();
        }
    }

    private async Task SaveAsync()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_usersFile)!);
        await using var fs = File.Create(_usersFile);
        await JsonSerializer.SerializeAsync(fs, _users);
    }
}