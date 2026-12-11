namespace Server.Models;

public class UserResponse
{
    public Guid Id { get; set; }
    public string Login { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; }
}