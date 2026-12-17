using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Client;

// REST-client of server FileName
public sealed class ApiClient : IDisposable
{
    private readonly HttpClient _http;

    public string BaseUrl { get; }
    public string? Token { get; set; }
    public string? Login { get; set; }
    public long ExpiresAtUnix { get; set; }

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    public ApiClient(string baseUrl)
    {
        BaseUrl = baseUrl.TrimEnd('/');
        _http = new HttpClient
        {
            BaseAddress = new Uri(BaseUrl),
            Timeout = TimeSpan.FromMinutes(60),
        };
    }

    public bool IsLoggedIn =>
        !string.IsNullOrEmpty(Token) && DateTimeOffset.UtcNow.ToUnixTimeSeconds() < ExpiresAtUnix;

    public async Task RegisterAsync(string login, string password)
    {
        var response = await _http.PostAsJsonAsync("/api/v1/auth/register", new { login, password });
        await EnsureSuccess(response);
        Login = login;
    }

    public async Task LoginAsync(string login, string password)
    {
        var response = await _http.PostAsJsonAsync("/api/v1/auth/login", new { login, password });
        await EnsureSuccess(response);

        var body = await response.Content.ReadFromJsonAsync<LoginResponse>(Json) ?? throw new InvalidOperationException("Server returned an empty response");
        Token = body.token;
        ExpiresAtUnix = body.expiresAtUnix;
        Login = body.login;
    }

    public void Logout()
    {
        Token = null;
        Login = null;
        ExpiresAtUnix = 0;
    }

    public async Task<List<FileItem>> ListAsync()
    {
        var response = await AuthorizedGet("/api/v1/files");
        var body = await response.Content.ReadFromJsonAsync<List<FileItem>>(Json) ?? [];
        return body;
    }

    public async Task<FileItem> UploadAsync(
        string name, Stream encrypted, long length, Action<long>? progress = null)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Post, $"/api/v1/files?name={Uri.EscapeDataString(name)}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        request.Content = new StreamContent(new ProgressStream(encrypted, length, progress));
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        request.Content.Headers.ContentLength = length;

        var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        await EnsureSuccess(response);

        var body = await response.Content.ReadFromJsonAsync<FileItem>(Json) ?? throw new InvalidOperationException("Server returned an empty response");
        return body;
    }

    public async Task DownloadAsync(Guid id, Stream target, Action<long>? progress = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/files/{id}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        await EnsureSuccess(response);

        var total = response.Content.Headers.ContentLength;
        await using var source = await response.Content.ReadAsStreamAsync();

        var buffer = new byte[64 * 1024];
        long read = 0;
        int taken;
        while ((taken = await source.ReadAsync(buffer)) > 0)
        {
            await target.WriteAsync(buffer.AsMemory(0, taken));
            read += taken;
            progress?.Invoke(read);
        }
        if (total is long expected && read != expected)
            throw new InvalidOperationException($"Server transmitted {read} bytes out of {expected}");
    }

    public async Task DeleteAsync(Guid id)
    {
        using var request = new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/files/{id}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        var response = await _http.SendAsync(request);
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound)
            throw new InvalidOperationException("File was not found (it may have been deleted already)");
        await EnsureSuccess(response);
    }

    private async Task<HttpResponseMessage> AuthorizedGet(
        string url, HttpCompletionOption option = HttpCompletionOption.ResponseContentRead)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        var response = await _http.SendAsync(request, option);
        await EnsureSuccess(response);
        return response;
    }

    private async Task EnsureSuccess(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode) return;

        try
        {
            var body = await response.Content.ReadFromJsonAsync<ErrorResponse>(Json);
            throw new ApiException(
                (int)response.StatusCode, body?.error ?? response.ReasonPhrase ?? "Error server");
        }
        catch (ApiException) { throw; }
        catch (Exception ex) when (ex is not ApiException)
        {
            throw new ApiException((int)response.StatusCode, $"{(int)response.StatusCode} {response.ReasonPhrase}");
        }
    }

    public void Dispose() => _http.Dispose();

    private sealed class ProgressStream(Stream inner, long total, Action<long>? progress) : Stream
    {
        private long _read;
        private int _lastPercent = -1;

        public override int Read(byte[] buffer, int offset, int count)
        {
            int taken = inner.Read(buffer, offset, count);
            if (taken > 0) Report(taken);
            return taken;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            int taken = await inner.ReadAsync(buffer, ct);
            if (taken > 0) Report(taken);
            return taken;
        }

        private void Report(int taken)
        {
            _read += taken;
            int percent = total > 0 ? (int)(100 * _read / total) : 0;
            if (percent != _lastPercent)
            {
                _lastPercent = percent;
                progress?.Invoke(_read);
            }
        }

        public override void Flush() { }
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _read; set => throw new NotSupportedException(); }
    }

    private sealed record LoginResponse(
        [property: JsonPropertyName("token")] string token,
        [property: JsonPropertyName("expiresAtUnix")] long expiresAtUnix,
        [property: JsonPropertyName("userId")] Guid userId,
        [property: JsonPropertyName("login")] string login);

    private sealed record ErrorResponse(
        [property: JsonPropertyName("error")] string error);

    public sealed record FileItem(
        [property: JsonPropertyName("id")] Guid id,
        [property: JsonPropertyName("fileName")] string fileName,
        [property: JsonPropertyName("sizeBytes")] long sizeBytes,
        [property: JsonPropertyName("absolutePath")] string absolutePath,
        [property: JsonPropertyName("createdAt")] DateTime createdAt);

    public sealed class ApiException(int status, string message) : Exception($"[{status}] {message}")
    {
        public int Status { get; } = status;
    }
}