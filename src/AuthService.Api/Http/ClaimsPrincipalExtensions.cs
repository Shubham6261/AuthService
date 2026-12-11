using System.Security.Claims;
using AuthService.Application.Common;

namespace AuthService.Api.Http;

public static class ClaimsPrincipalExtensions
{
    public static Guid GetUserId(this ClaimsPrincipal user) =>
        Guid.TryParse(user.FindFirst(AuthClaims.Subject)?.Value, out var id)
            ? id
            : throw new UnauthorizedAccessException("The token does not identify a user.");

    public static Guid? GetSessionId(this ClaimsPrincipal user) =>
        Guid.TryParse(user.FindFirst(AuthClaims.SessionId)?.Value, out var sid) ? sid : null;

    public static string? GetJwtId(this ClaimsPrincipal user) => user.FindFirst(AuthClaims.JwtId)?.Value;

    public static DateTime? GetExpiry(this ClaimsPrincipal user) =>
        long.TryParse(user.FindFirst("exp")?.Value, out var exp) ? DateTimeOffset.FromUnixTimeSeconds(exp).UtcDateTime : null;
}
