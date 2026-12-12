using Server.Services;

namespace Server;

// Authorization filter for secure endpoints

public sealed class AuthFilter : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var userId = GetUserId(context.HttpContext);
        if (userId is null) return Results.Json(new Models.ErrorResponse("Authorization is required: header \" Authorization: Bearer <token> \" "), statusCode: 401);

        context.HttpContext.Items["UserId"] = userId.Value;
        return await next(context);
    }

    internal static Guid? GetUserId(HttpContext http)
    {
        var header = http.Request.Headers.Authorization.ToString();
        if (header.Length <= 7 || !header.StartsWith("Bearer", StringComparison.OrdinalIgnoreCase)) return null;

        var info = http.RequestServices.GetRequiredService<TokenService>().Validate(header["Bearer ".Length..].Trim());
        return info?.UserId;
    }
}