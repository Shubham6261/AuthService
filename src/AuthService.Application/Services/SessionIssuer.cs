using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Dtos;
using AuthService.Application.Options;
using AuthService.Application.Security;
using AuthService.Domain.Tokens;
using AuthService.Domain.Users;
using Microsoft.Extensions.Options;

namespace AuthService.Application.Services;

/// <summary>
/// Creates a "session": an access JWT plus an opaque refresh token. The refresh token family id doubles as the
/// session id ("sid" claim), so one session can be revoked everywhere at once.
/// </summary>
public sealed class SessionIssuer(
    IAccessTokenIssuer accessTokens,
    IRefreshTokenRepository refreshTokens,
    IRequestContext request,
    TimeProvider time,
    IOptions<JwtOptions> jwtOptions)
{
    private readonly JwtOptions _jwt = jwtOptions.Value;

    /// <param name="previous">The refresh token being rotated, or null for a new sign-in (new session).</param>
    public async Task<(TokenResponse Response, RefreshToken RefreshToken)> IssueAsync(
        User user, string authMethod, RefreshToken? previous, CancellationToken ct)
    {
        var sessionId = previous?.FamilyId ?? Guid.CreateVersion7();
        var rawRefresh = SecureToken.Generate();
        var refresh = RefreshToken.Create(
            user.Id,
            SecureToken.Hash(rawRefresh),
            sessionId,
            authMethod,
            time.GetUtcNow().UtcDateTime,
            _jwt.RefreshTokenLifetime,
            request.IpAddress,
            request.UserAgent,
            previous?.SessionStartedAtUtc,
            _jwt.SessionAbsoluteLifetime);
        refreshTokens.Add(refresh);

        var access = await accessTokens.IssueForUserAsync(user, authMethod, sessionId, ct);
        AuthTelemetry.TokensIssued.Add(1, new KeyValuePair<string, object?>("grant", "user"));
        return (new TokenResponse(access.Token, "Bearer", access.ExpiresInSeconds, rawRefresh, null), refresh);
    }
}
