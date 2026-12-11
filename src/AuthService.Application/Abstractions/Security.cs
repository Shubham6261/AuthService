using System.Security.Claims;
using AuthService.Domain.Clients;
using AuthService.Domain.Users;

namespace AuthService.Application.Abstractions;

public enum PasswordCheck
{
    Failed,
    Success,
    SuccessRehashNeeded,
}

public interface IPasswordHasher
{
    string Hash(User user, string password);
    PasswordCheck Verify(User user, string hash, string password);

    /// <summary>Burns the same CPU time as a real check, so unknown emails are not faster to reject (timing side channel).</summary>
    void SimulateVerification(string password);
}

public sealed record IssuedAccessToken(string Token, string JwtId, DateTime ExpiresAtUtc, int ExpiresInSeconds);

public interface IAccessTokenIssuer
{
    Task<IssuedAccessToken> IssueForUserAsync(User user, string authMethod, Guid sessionId, CancellationToken ct);
    Task<IssuedAccessToken> IssueForClientAsync(ServiceClient client, IReadOnlyList<string> scopes, CancellationToken ct);
}

public interface IAccessTokenValidator
{
    /// <summary>Validates signature, issuer, audience, lifetime and the revocation lists. Null when invalid.</summary>
    Task<ClaimsPrincipal?> ValidateAsync(string token, CancellationToken ct);
}

/// <summary>
/// Fast shared store (Redis in production) used to reject access tokens before they expire:
/// a jti denylist, a session (sid) denylist and the latest security stamp per user.
/// </summary>
public interface ITokenRevocationStore
{
    Task RevokeAccessTokenAsync(string jwtId, DateTime expiresAtUtc, CancellationToken ct);
    Task<bool> IsAccessTokenRevokedAsync(string jwtId, CancellationToken ct);
    Task RevokeSessionAsync(Guid sessionId, CancellationToken ct);
    Task<bool> IsSessionRevokedAsync(Guid sessionId, CancellationToken ct);
    Task PublishSecurityStampAsync(Guid userId, string securityStamp, CancellationToken ct);
    Task<string?> GetSecurityStampAsync(Guid userId, CancellationToken ct);
}

public interface ISecretProtector
{
    string Protect(string plaintext);
    string Unprotect(string protectedText);
}

public interface ITotpService
{
    string GenerateSecret();
    string BuildProvisioningUri(string secret, string accountName);

    /// <summary>Checks a 6 digit code (current step +/- 1). Returns the matched time step for replay protection.</summary>
    bool VerifyCode(string secret, string code, out long timeStep);
}

public interface ISigningKeyManager
{
    /// <summary>Creates a new active signing key and retires the previous one (still published in JWKS for a grace period).</summary>
    Task<string> RotateAsync(CancellationToken ct);
}

public sealed record EmailMessage(string To, string Subject, string TextBody);

public interface IEmailSender
{
    Task SendAsync(EmailMessage message, CancellationToken ct);
}

/// <summary>Information about the current HTTP request, for audit logs and session metadata.</summary>
public interface IRequestContext
{
    string? IpAddress { get; }
    string? UserAgent { get; }
}
