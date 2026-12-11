namespace Server.Models;

// Информация зарегистрированного пользователя
public class UserInfo
{
    public Guid Id { get; set; }
    public string Login { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Salt { get; set; } = string.Empty;
    public int Pbkdf2Iterations { get; set; } = 600_000;
    public DateTime CreatedAt { get; set;  }
}