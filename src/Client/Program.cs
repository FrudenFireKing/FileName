using Crypto;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Client;

// Console Client of File Storage
public static class Program
{
    private const string SessionFile = "session.json";

    public static async Task<int> Main(string[] args)
    {
        var baseUrl = args.FirstOrDefault(a => !a.StartsWith('-')) ?? "http://localhost:5000";
        var api = new ApiClient(baseUrl);
        LoadSession(api);

        Console.OutputEncoding = System.Text.Encoding.UTF8;
        Console.WriteLine("=== FileName — Encrypted File Storage ===");
        Console.WriteLine($"Server: {api.BaseUrl}   (the address can be passed as an argument)");

        while (true)
        {
            PrintMenu(api);
            Console.Write("> ");
            var choice = Console.ReadLine()?.Trim();
            try
            {
                switch (choice)
                {
                    case "1": await DoRegister(api); break;
                    case "2": await DoLogin(api); break;
                    case "3": await DoList(api); break;
                    case "4": await DoUpload(api); break;
                    case "5": await DoDownload(api); break;
                    case "6": await DoDelete(api); break;
                    case "7": api.Logout(); SaveSession(api); Console.WriteLine("Exit done successfully"); break;
                    case "0": case null: return 0;
                }
            }
            catch (ApiClient.ApiException ex)
            {
                Console.WriteLine($"Error: {ex.Message}");
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException or NotSupportedException)
            {
                Console.WriteLine($"Error: {ex.Message}");
            }
            catch (HttpRequestException ex)
            {
                Console.WriteLine(
                    $"Error to connect with server: {ex.Message}");
            }
        }
    }

    private static void PrintMenu(ApiClient api)
    {
        Console.WriteLine();
        Console.WriteLine(api.IsLoggedIn
            ? $"User: {api.Login} (token by {DateTimeOffset.FromUnixTimeSeconds(api.ExpiresAtUnix).ToLocalTime():HH:mm})"
            : "Not authorized");
        Console.WriteLine("""
            [1] Registration     [5] Download file
            [2] Entry            [6] Delete file
            [3] List of files    [7] Exit from the account
            [4] Upload file      [0] Exit
            """);
    }

    private static async Task DoRegister(ApiClient api)
    {
        var (login, password) = AskCredentials();
        await api.RegisterAsync(login, password);
        Console.WriteLine($"User «{login}» is authorized. Now complete the Entry.");
    }

    private static async Task DoLogin(ApiClient api)
    {
        var (login, password) = AskCredentials();
        await api.LoginAsync(login, password);
        SaveSession(api);
        Console.WriteLine("Entry is down, token is got.");
    }

    private static async Task DoList(ApiClient api)
    {
        var files = await api.ListAsync();
        if (files.Count == 0)
        {
            Console.WriteLine("No files.");
            return;
        }
        PrintFiles(files);
    }

    private static int AskKeySize(IBlockCipher cipher)
    {
        var allowedSizes = cipher.AllowedKeySizes;

        Console.WriteLine($"Available key sizes for {cipher.Name}:");

        foreach (var size in allowedSizes)
            Console.WriteLine($"[{size * 8}] {size * 8} bits");

        Console.Write("Key size in bits (Enter = 256): ");

        while (true)
        {
            var input = Console.ReadLine()?.Trim();

            if (string.IsNullOrEmpty(input))
            {
                if (allowedSizes.Contains(32))
                    return 32;

                Console.WriteLine("Default key size is not supported. Choose another.");
            }
            else if (int.TryParse(input, out var bits) &&
                    bits % 8 == 0 &&
                    allowedSizes.Contains(bits / 8))
            {
                return bits / 8;
            }

            Console.Write("Invalid key size. Enter one of the listed values: ");
        }
    }

    private static async Task DoUpload(ApiClient api)
    {
        Console.Write("Path to file: ");
        var fileName = Console.ReadLine()?.Trim();

        if (string.IsNullOrWhiteSpace(fileName))
        {
            Console.WriteLine("File name not given.");
            return;
        }

        var uploadsDirectory = @"F:\CryptoCoursework";
        var path = Path.Combine(uploadsDirectory, fileName);

        if (!File.Exists(path))
        {
            Console.WriteLine($"File not found: {path}");
            return;
        }

        Console.Write("Encryption Algorithm — [1] Serpent, [2] MARS (Enter = 1): ");
        var algorithm = Console.ReadLine()?.Trim() == "2"
            ? Ciphers.MarsName
            : Ciphers.SerpentName;

        var cipher = Ciphers.Create(algorithm);
        var keySizeBytes = AskKeySize(cipher);

        Console.Write("Password for file encryption: ");
        var password = ReadPassword();

        var name = Path.GetFileName(path);
        var encryptedPath = Path.Combine(
            Path.GetTempPath(),
            $"upload-{Guid.NewGuid():N}.enc");

        try
        {
            var fileLength = new FileInfo(path).Length;

            Console.WriteLine(
                $"Encryption ({algorithm}, {keySizeBytes * 8}-bit key)…");

            await using (var input = File.OpenRead(path))
            await using (var output = File.Create(encryptedPath))
            {
                FileCrypto.Encrypt(
                    input,
                    output,
                    password,
                    cipher,
                    iterations: FileCrypto.DefaultIterations,
                    onProgress: done => ShowProgress(done, fileLength),
                    keySizeBytes: keySizeBytes);
            }

            Console.WriteLine();

            var encryptedLength = new FileInfo(encryptedPath).Length;

            const long maxUploadSize = 2L * 1024 * 1024 * 1024;

            if (encryptedLength > maxUploadSize)
            {
                Console.WriteLine("Error: encrypted file is more than 2 GB.");
                return;
            }

            await using var encrypted = File.OpenRead(encryptedPath);

            Console.WriteLine("Sending to server…");

            var item = await api.UploadAsync(
                name,
                encrypted,
                encryptedLength,
                progress => ShowProgress(progress, encryptedLength));

            Console.WriteLine();
            Console.WriteLine(
                $"Uploaded: id={item.id:D}, name={item.fileName}, size={FormatSize(item.sizeBytes)}");
            Console.WriteLine($"Stored on server: {item.absolutePath}");
        }
        finally
        {
            File.Delete(encryptedPath);
        }
    }

    private static async Task DoDownload(ApiClient api)
    {
        var files = await api.ListAsync();
        if (files.Count == 0) { Console.WriteLine("Файлов нет."); return; }

        var item = PickFile(files);
        if (item is null) return;

        Console.Write("Where to save decrypted file ( Enter = near the program)");
        var target = Console.ReadLine()?.Trim().Trim('"');
        if (string.IsNullOrEmpty(target)) target = item.fileName;

        Console.Write("Password encryption of file: ");
        var password = ReadPassword();

        var encryptedPath = Path.Combine(Path.GetTempPath(), $"download-{Guid.NewGuid():N}.enc");
        try
        {
            await using (var encFile = File.Create(encryptedPath))
            {
                Console.WriteLine("Downloading…");
                await api.DownloadAsync(item.id, encFile, progress => ShowProgress(progress, item.sizeBytes));
            }
            Console.WriteLine();

            Console.WriteLine("Decryption…");
            var plainLength = Math.Max(0, item.sizeBytes - FileCrypto.HeaderSize - FileCrypto.TagSize);
            await using var input = File.OpenRead(encryptedPath);
            await using var output = File.Create(target);
            var info = FileCrypto.Decrypt(input, output, password,
                done => ShowProgress(done, plainLength));
            Console.WriteLine();
            Console.WriteLine(
                $"Ready: {Path.GetFullPath(target)} " +
                $"(algorithm {info.Algorithm}, " +
                $"key size {info.KeySizeBits} bits, " +
                $"PBKDF2 {info.Pbkdf2Iterations} iterations)");
        }
        catch (CryptographicException)
        {
            Console.WriteLine("Error: file is corrupted or invalid password encryptio");
            try { File.Delete(target); } catch { /* partial file has not been created */ }
        }
        finally
        {
            File.Delete(encryptedPath);
        }
    }

    private static async Task DoDelete(ApiClient api)
    {
        var files = await api.ListAsync();
        if (files.Count == 0) { Console.WriteLine("No files."); return; }

        var item = PickFile(files);
        if (item is null) return;

        Console.Write($"Delete «{item.fileName}»? (y/N): ");
        if (Console.ReadLine()?.Trim().Equals("y", StringComparison.OrdinalIgnoreCase) == true)
        {
            await api.DeleteAsync(item.id);
            Console.WriteLine("Deleted.");
        }
    }

    private static void PrintFiles(List<ApiClient.FileItem> files)
    {
        Console.WriteLine($"{"№",-3} {"ID",-38} {"Size",12}  Name");
        for (int i = 0; i < files.Count; i++)
            Console.WriteLine($"{i + 1,-3} {files[i].id,-38:D} {FormatSize(files[i].sizeBytes),12}  {files[i].fileName}");
    }

    private static ApiClient.FileItem? PickFile(List<ApiClient.FileItem> files)
    {
        PrintFiles(files);
        Console.Write("Number of the file (or all id, Enter = Cancel): ");
        var answer = Console.ReadLine()?.Trim();
        if (string.IsNullOrEmpty(answer)) return null;

        if (Guid.TryParse(answer, out var id)) return files.FirstOrDefault(f => f.id == id);
        if (int.TryParse(answer, out var n) && n >= 1 && n <= files.Count) return files[n - 1];

        Console.WriteLine("Incorrect choice.");
        return null;
    }

    private static (string login, string password) AskCredentials()
    {
        Console.Write("Login: ");
        var login = Console.ReadLine()?.Trim() ?? "";
        Console.Write("Password: ");
        var password = ReadPassword();
        return (login, password);
    }

    private static string ReadPassword()
    {
        if (Console.IsInputRedirected)
            return Console.ReadLine() ?? "";

        var password = new List<char>();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); break; }
            if (key.Key == ConsoleKey.Backspace && password.Count > 0)
            {
                password.RemoveAt(password.Count - 1);
                continue;
            }
            if (!char.IsControl(key.KeyChar))
                password.Add(key.KeyChar);
        }
        return new string(password.ToArray());
    }

    private static string FormatSize(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024L * 1024 => $"{bytes / 1024.0:F1} KB",
        < 1024L * 1024 * 1024 => $"{bytes / (1024.0 * 1024):F1} MB",
        _ => $"{bytes / (1024.0 * 1024 * 1024):F2} GB",
    };

    private static int _lastShownPercent = -1;

    private static void ShowProgress(long done, long total)
    {
        int width = 30;
        int filled = total > 0 ? (int)Math.Min(width, width * done / total) : width;
        int percent = total > 0 ? (int)Math.Min(100, 100 * done / total) : 100;
        if (percent == _lastShownPercent && percent is not 0 and not 100) return;
        _lastShownPercent = percent;
        Console.Write($"\r[{new string('#', filled)}{new string('.', width - filled)}] {percent,3}%");
    }

    private static void SaveSession(ApiClient api)
    {
        if (!api.IsLoggedIn)
        {
            File.Delete(SessionFile);
            return;
        }
        var session = new Session(api.BaseUrl, api.Token, api.Login, api.ExpiresAtUnix);
        File.WriteAllText(SessionFile, JsonSerializer.Serialize(session));
    }

    private static void LoadSession(ApiClient api)
    {
        try
        {
            if (!File.Exists(SessionFile)) return;
            var session = JsonSerializer.Deserialize<Session>(File.ReadAllText(SessionFile));
            if (session is null) return;

            if (api.BaseUrl != session.BaseUrl) return;
            api.Token = session.Token;
            api.Login = session.Login;
            api.ExpiresAtUnix = session.ExpiresAtUnix;
            if (api.IsLoggedIn) Console.WriteLine($"User session restored ({api.Login}).");
        }
        catch { /* corrupted session.json — starting without sessi */ }
    }

    private sealed record Session(
        [property: JsonPropertyName("baseUrl")] string BaseUrl,
        [property: JsonPropertyName("token")] string? Token,
        [property: JsonPropertyName("login")] string? Login,
        [property: JsonPropertyName("expiresAtUnix")] long ExpiresAtUnix);
}