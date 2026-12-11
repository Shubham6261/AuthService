using System.Security.Claims;
using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Options;
using AuthService.Domain.Clients;
using AuthService.Domain.Users;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthService.Infrastructure.Tokens;

/// <summary>Creates and validates RS256-signed access tokens (JWT, "at+jwt" per RFC 9068).</summary>
public sealed class JwtTokenService(
    SigningKeyStore keys,
    AccessTokenRevocationChecker revocationChecker,
    TimeProvider time,
    IOptions<JwtOptions> options) : IAccessTokenIssuer, IAccessTokenValidator
{
    private static readonly JsonWebTokenHandler Handler = new() { MapInboundClaims = false };
    private readonly JwtOptions _options = options.Value;

    public Task<IssuedAccessToken> IssueForUserAsync(User user, string authMethod, Guid sessionId, CancellationToken ct)
    {
        var claims = new Dictionary<string, object>
        {
            [AuthClaims.Subject] = user.Id.ToString(),
            [AuthClaims.Email] = user.Email,
            [AuthClaims.EmailVerified] = user.EmailConfirmed,
            [AuthClaims.SessionId] = sessionId.ToString(),
            [AuthClaims.SecurityStamp] = user.SecurityStamp,
            [AuthClaims.AuthMethod] = new[] { authMethod },
            [AuthClaims.TokenUse] = "user",
        };

        var roles = user.RoleNames();
        if (roles.Count > 0)
        {
            claims[AuthClaims.Role] = roles.ToArray();
        }

        var permissions = user.PermissionNames();
        if (permissions.Count > 0)
        {
            claims[AuthClaims.Permission] = permissions.ToArray();
        }

        return CreateAsync(claims, ct);
    }

    public Task<IssuedAccessToken> IssueForClientAsync(ServiceClient client, IReadOnlyList<string> scopes, CancellationToken ct)
    {
        var claims = new Dictionary<string, object>
        {
            [AuthClaims.Subject] = client.ClientId,
            [AuthClaims.ClientId] = client.ClientId,
            [AuthClaims.Scope] = string.Join(' ', scopes),
            [AuthClaims.TokenUse] = "client",
        };
        return CreateAsync(claims, ct);
    }

    public async Task<ClaimsPrincipal?> ValidateAsync(string token, CancellationToken ct)
    {
        var parameters = JwtValidation.CreateParameters(_options, time);
        parameters.IssuerSigningKeys = await keys.GetValidationKeysAsync(ct);

        var result = await Handler.ValidateTokenAsync(token, parameters);
        if (!result.IsValid)
        {
            return null;
        }

        var principal = new ClaimsPrincipal(result.ClaimsIdentity);
        return await revocationChecker.IsRevokedAsync(principal, ct) ? null : principal;
    }

    private async Task<IssuedAccessToken> CreateAsync(Dictionary<string, object> claims, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var expires = now + _options.AccessTokenLifetime;
        var jti = Guid.NewGuid().ToString("N");
        claims[AuthClaims.JwtId] = jti;

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = _options.Issuer,
            Audience = _options.Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = expires,
            Claims = claims,
            TokenType = "at+jwt",
            SigningCredentials = await keys.GetSigningCredentialsAsync(ct),
        };

        var token = Handler.CreateToken(descriptor);
        return new IssuedAccessToken(token, jti, expires, (int)_options.AccessTokenLifetime.TotalSeconds);
    }
}

/// <summary>Shared token validation rules, used by both the JwtBearer middleware and introspection.</summary>
public static class JwtValidation
{
    public static TokenValidationParameters CreateParameters(JwtOptions options, TimeProvider timeProvider) => new()
    {
        // Lifetime is checked against the service's own clock (TimeProvider), so tests can move time forward.
        LifetimeValidator = (notBefore, expires, _, parameters) =>
        {
            var now = timeProvider.GetUtcNow().UtcDateTime;
            var skew = parameters.ClockSkew;
            return expires is { } exp
                && exp.ToUniversalTime() > now - skew
                && (notBefore is not { } nbf || nbf.ToUniversalTime() <= now + skew);
        },
        ValidateIssuer = true,
        ValidIssuer = options.Issuer,
        ValidateAudience = true,
        ValidAudience = options.Audience,
        ValidateLifetime = true,
        RequireExpirationTime = true,
        RequireSignedTokens = true,
        ValidateIssuerSigningKey = true,
        ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
        ClockSkew = TimeSpan.FromSeconds(options.ClockSkewSeconds),
        NameClaimType = AuthClaims.Subject,
        RoleClaimType = AuthClaims.Role,
    };
}

/// <summary>
/// Checks the shared revocation store for a validated token. A token is rejected when:
/// its jti was denylisted (logout), its session (sid) was revoked (logout / refresh reuse), or the user's security
/// stamp changed after it was issued (password change/reset, logout-all, admin lock, role removal).
/// </summary>
public sealed class AccessTokenRevocationChecker(ITokenRevocationStore store)
{
    public async Task<bool> IsRevokedAsync(ClaimsPrincipal principal, CancellationToken ct)
    {
        var jti = principal.FindFirst(AuthClaims.JwtId)?.Value;
        if (string.IsNullOrEmpty(jti) || await store.IsAccessTokenRevokedAsync(jti, ct))
        {
            return true;
        }

        if (principal.FindFirst(AuthClaims.TokenUse)?.Value != "user")
        {
            return false;
        }

        if (Guid.TryParse(principal.FindFirst(AuthClaims.SessionId)?.Value, out var sid) && await store.IsSessionRevokedAsync(sid, ct))
        {
            return true;
        }

        if (Guid.TryParse(principal.FindFirst(AuthClaims.Subject)?.Value, out var userId))
        {
            var currentStamp = await store.GetSecurityStampAsync(userId, ct);
            var tokenStamp = principal.FindFirst(AuthClaims.SecurityStamp)?.Value;
            if (currentStamp is not null && !string.Equals(currentStamp, tokenStamp, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
