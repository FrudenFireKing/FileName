namespace Server.Models;

// Requests--------------------------------------------

// Registration: login + password (in hash)
public record RegisterRequest(string Login, string Password);

// Authorization: login + password -> token
public record LoginRequest(string Login, string Password);

// Answers----------------------------------------------

public record RegisterResponse(Guid UserId, string Login);

// Token + expire time (unix time, секунды)
public record LoginResponse(string Token, long ExpiresAtUnix, Guid UserId, string Login);

// File list item
public record FileItemResponse(Guid Id, string FileName, long SizeBytes, string AbsolutePath, DateTime CreatedAt);

// Error
public record ErrorResponse(string Error);