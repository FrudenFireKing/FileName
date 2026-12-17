using System.Text.Json;
using Server.Models;

// File storage on server
namespace Server.Services;

public class FileStorageService
{
    public const long MaxFileSizeBytes = 2L * 1024 * 1024 * 1024;

    private readonly string _dataRoot;
    private readonly string _metaFile;
    private readonly SemaphoreSlim _ioLock = new(1, 1);
    private List<FileMeta> _files = new();
    
    public FileStorageService(IWebHostEnvironment env)
    {
        _dataRoot = Path.Combine(env.ContentRootPath, "Data");
        _metaFile = Path.Combine(_dataRoot, "files.json");
    }

    public string GetAbsolutePath(FileMeta meta) => Path.GetFullPath(Path.Combine(_dataRoot, meta.StoredPath));

    public async Task<List<FileMeta>> ListAsync(Guid ownerId)
    {
        await _ioLock.WaitAsync();
        try
        {
            await LoadAsync();
            return _files.Where(f => f.OwnerId == ownerId)
                        .OrderBy(f => f.CreatedAt)
                        .ToList();
        }
        finally { _ioLock.Release(); }
    }

    public async Task<FileMeta> AddAsync(Guid ownerId, string fileName, Stream content)
    {
        fileName = Path.GetFileName(fileName?.Trim() ?? string.Empty);
        if (string.IsNullOrEmpty(fileName))
            throw new ArgumentException("The file name is not specified");
        if (fileName.Length > 255)
            fileName = fileName[..255];

        await _ioLock.WaitAsync();
        try
        {
            await LoadAsync();
            var meta = new FileMeta
            {
                Id = Guid.NewGuid(),
                OwnerId = ownerId,
                FileName = fileName,
                StoredPath = Path.Combine("files", ownerId.ToString("N"), Guid.NewGuid().ToString("N")),
                CreatedAt = DateTime.UtcNow
            };

            var absPath = GetAbsolutePath(meta);
            Directory.CreateDirectory(Path.GetDirectoryName(absPath)!);

            var tmpPath = absPath + ".tmp";
            long size;
            await using (var target = File.Create(tmpPath))
            {
                await content.CopyToAsync(target);
                size = target.Length;
            }

            if (size > MaxFileSizeBytes)
            {
                File.Delete(tmpPath);
                throw new InvalidOperationException($"The file exceeds the limit of {MaxFileSizeBytes} bytes");
            }

            File.Move(tmpPath, absPath);
            meta.SizeBytes = size;
            _files.Add(meta);
            await SaveAsync();
            return meta;
        }
        finally { _ioLock.Release(); }
    }

    public async Task<(FileMeta Meta, FileStream Stream)?> OpenAsync(Guid ownerId, Guid fileId)
    {
        await _ioLock.WaitAsync();
        try
        {
           await LoadAsync();
            var meta = _files.FirstOrDefault(f => f.Id == fileId && f.OwnerId == ownerId);
            if (meta is null) return null;

            var absPath = GetAbsolutePath(meta);
            if (!File.Exists(absPath)) return null;

            return (meta, File.OpenRead(absPath)); 
        }
        finally { _ioLock.Release(); }
    }

    public async Task<bool> DeleteAsync(Guid ownerId, Guid fileId)
    {
        await _ioLock.WaitAsync();
        try
        {
            await LoadAsync();
            var meta = _files.FirstOrDefault(f => f.Id == fileId && f.OwnerId == ownerId);
            if (meta is null) return false;

            var absPath = GetAbsolutePath(meta);
            if (File.Exists(absPath)) File.Delete(absPath);
            _files.Remove(meta);
            await SaveAsync();
            return true;
        }
        finally { _ioLock.Release(); }
    }

    private async Task LoadAsync()
    {
        if (!File.Exists(_metaFile))
        {
            _files = new List<FileMeta>();
            return;
        }
        await using var fs = File.OpenRead(_metaFile);
        try
        {
            _files = await JsonSerializer.DeserializeAsync<List<FileMeta>>(fs) ?? new List<FileMeta>();
        }
        catch (JsonException)
        {
            _files = new List<FileMeta>();
        }
    }

    private async Task SaveAsync()
    {
        Directory.CreateDirectory(_dataRoot);
        await using var fs = File.Create(_metaFile);
        await JsonSerializer.SerializeAsync(fs, _files);
    }
}