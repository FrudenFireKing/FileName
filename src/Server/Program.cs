using Microsoft.AspNetCore.Diagnostics;
using Server;
using Server.Models;
using Server.Services;

var builder = WebApplication.CreateBuilder(args);

// All services (Entry point)
builder.Services.AddSingleton<UserService>();
builder.Services.AddSingleton<TokenService>();
builder.Services.AddSingleton<FileStorageService>();

builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxRequestBodySize = FileStorageService.MaxFileSizeBytes + 1024 * 1024;
});

var app = builder.Build();

app.UseExceptionHandler(handler => handler.Run(async http =>
{
    var feature = http.Features[typeof(IExceptionHandlerFeature)] as IExceptionHandlerFeature;
    var error = feature?.Error;
    Console.Error.WriteLine($"[500] {error?.GetType().Name}: {error?.Message}");
    http.Response.StatusCode = StatusCodes.Status500InternalServerError;
    await http.Response.WriteAsJsonAsync(new ErrorResponse("Internal server error"));
}));

app.MapGet("/", () => Results.Json(new
{
    service = "FileName — File Storage (CW --- MARS + SERPENT)",
    status = "ok",
    api = new[]
    {
        "POST /api/v1/auth/register  {login, password}",
        "POST /api/v1/auth/login     {login, password} -> token",
        "GET  /api/v1/files          -> list of files",
        "POST /api/v1/files?name=X   X - content which encrypted on the client",
        "GET  /api/v1/files/{id}     -> file content",
        "DELETE /api/v1/files/{id}"
    }
}));

app.MapPost("/api/v1/auth/register", async (RegisterRequest req, UserService users) =>
{
    var login = req.Login?.Trim() ?? string.Empty;
    if (login.Length < 3 || login.Length > 64) return JsonError(400, "Login must contain from 3 to 64 characters");
    if (string.IsNullOrEmpty(req.Password) || req.Password.Length < 6 || req.Password.Length > 128) return JsonError(400, "Password must contain from 6 to 128 characters");

    try
    {
        var user = await users.RegisterAsync(login, req.Password);
        return Results.Json(new RegisterResponse(user.Id, user.Login), statusCode: 201);
    }
    catch (InvalidOperationException)
    {
        return JsonError(409, "Login is already taken");
    }
});

app.MapPost("/api/v1/auth/login", async (LoginRequest req, UserService users, TokenService tokens) =>
{
    if (string.IsNullOrWhiteSpace(req.Login) || string.IsNullOrEmpty(req.Password)) return JsonError(400, "Login and Password are required");

    var user = await users.VerifyAsync(req.Login.Trim(), req.Password);
    if (user is null) return JsonError(401, "Incorrect Login or Password");

    var issued = tokens.IssueToken(user);
    return Results.Json(new LoginResponse(issued.Token, issued.ExpiresAtUnix, user.Id, user.Login));
});

app.MapGet("/api/v1/files", async (HttpContext http, FileStorageService storage) =>
{
    var userId = (Guid)http.Items["UserId"]!;
    var files = await storage.ListAsync(userId);
    return Results.Json(files.Select(f => new FileItemResponse(
        f.Id, f.FileName, f.SizeBytes, storage.GetAbsolutePath(f), f.CreatedAt)));
}).AddEndpointFilter<AuthFilter>();

app.MapPost("/api/v1/files", async (HttpContext http, FileStorageService storage) =>
{
    var userId = (Guid)http.Items["UserId"]!;

    var name = http.Request.Query["name"].ToString();
    if (string.IsNullOrWhiteSpace(name))
        return JsonError(400, "Имя файла передаётся в query-параметре: POST /api/v1/files?name=file.enc");

    if (http.Request.ContentLength is long length && length > FileStorageService.MaxFileSizeBytes)
        return JsonError(413, "Файл превышает лимит 100 МБ");

    try
    {
        var meta = await storage.AddAsync(userId, name, http.Request.Body);
        return Results.Json(new FileItemResponse(
            meta.Id, meta.FileName, meta.SizeBytes, storage.GetAbsolutePath(meta), meta.CreatedAt),
            statusCode: 201);
    }
    catch (ArgumentException ex) { return JsonError(400, ex.Message); }
    catch (InvalidOperationException ex) { return JsonError(400, ex.Message); }
}).AddEndpointFilter<AuthFilter>();

app.MapGet("/api/v1/files/{id:guid}", async (HttpContext http, Guid id, FileStorageService storage) =>
{
    var userId = (Guid)http.Items["UserId"]!;

    var opened = await storage.OpenAsync(userId, id);
    if (opened is null) return JsonError(404, "File is not found");

    var (meta, stream) = opened.Value;
    return Results.File(stream, "application/octet-stream", meta.FileName);
}).AddEndpointFilter<AuthFilter>();

app.MapDelete("/api/v1/files/{id:guid}", async (HttpContext http, Guid id, FileStorageService storage) =>
{
    var userId = (Guid)http.Items["UserId"]!;
    return await storage.DeleteAsync(userId, id) ? Results.NoContent() : JsonError(404, "File is not found");
}).AddEndpointFilter<AuthFilter>();

app.Run();

static IResult JsonError(int status, string message) =>
    Results.Json(new ErrorResponse(message), statusCode: status);