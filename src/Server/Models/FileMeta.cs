namespace Server.Models;

// Информация загруженного файла пользователем
public class FileMeta
{
    public Guid Id { get; set; }
    public Guid OwnerId { get; set; }
    public string FileName { get; set; } = string.Empty;
    public string StoredPath { get; set; } = string.Empty;
    public long SizeBytes { set; get; }
    public DateTime CreatedAt { get; set; }
}