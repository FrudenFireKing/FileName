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
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, HashSize);

        return (Convert.ToBase64String(hash), Convert.ToBase64String(salt));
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

    public async Task<UserResponse> RegisterAsync(string login, string password)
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
            return ToResponse(user);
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
            byte[] computed = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, HashSize);
            byte[] stored = Convert.FromBase64String(user.PasswordHash);
            return CryptographicOperations.FixedTimeEquals(stored, computed) ? ToResponse(user) : null;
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
        _users = await JsonSerializer.DeserializeAsync<List<UserInfo>>(fs) ?? new List<UserInfo>();
    }

    private async Task SaveAsync()
    {
        string directory = Path.GetDirectoryName(_usersFile)!;
        Directory.CreateDirectory(directory);

        string tempFile = _usersFile + ".tmp";
        await using (var fs = File.Create(tempFile))
        {
            await JsonSerializer.SerializeAsync(fs, _users);
        }
        
        File.Move(tempFile, _usersFile, overwrite: true);
    }

    private static UserResponse ToResponse(UserInfo user)
    {
        return new UserResponse
        {
            Id = user.Id,
            Login = user.Login,
            CreatedAt = user.CreatedAt
        };  
    }
}