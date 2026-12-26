using System.Text.Json.Serialization;

namespace AuthService.Application.Dtos;

/// <summary>OAuth 2.0 style token response (RFC 6749 section 5.1), used by login, refresh and /oauth/token.</summary>
public sealed record TokenResponse(
    [property: JsonPropertyName("access_token")] string AccessToken,
    [property: JsonPropertyName("token_type")] string TokenType,
    [property: JsonPropertyName("expires_in")] int ExpiresIn,
    [property: JsonPropertyName("refresh_token"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? RefreshToken,
    [property: JsonPropertyName("scope"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Scope);

/// <summary>Returned by login when the password was right but a second factor is needed.</summary>
public sealed record MfaChallengeResponse(
    [property: JsonPropertyName("mfa_required")] bool MfaRequired,
    [property: JsonPropertyName("mfa_token")] string MfaToken,
    [property: JsonPropertyName("expires_in")] int ExpiresIn);

/// <summary>Login has two possible successful outcomes: tokens, or an MFA challenge.</summary>
public sealed record LoginOutcome(TokenResponse? Tokens, MfaChallengeResponse? Mfa);

public sealed record MessageResponse(string Message);

public sealed record MfaEnrollmentResponse(string Secret, string OtpAuthUri);

public sealed record RecoveryCodesResponse(IReadOnlyList<string> RecoveryCodes);

public sealed record UserProfileResponse(
    Guid Id,
    string Email,
    bool EmailConfirmed,
    bool MfaEnabled,
    bool HasPassword,
    IReadOnlyList<string> Roles,
    IReadOnlyList<string> Permissions,
    IReadOnlyList<string> ExternalLogins,
    DateTime CreatedAtUtc,
    DateTime? LastLoginAtUtc);

public sealed record UserSummaryResponse(
    Guid Id,
    string Email,
    bool EmailConfirmed,
    bool MfaEnabled,
    bool IsDisabled,
    DateTime? LockoutEndUtc,
    IReadOnlyList<string> Roles,
    DateTime CreatedAtUtc);

public sealed record PagedResponse<T>(IReadOnlyList<T> Items, int Page, int PageSize, int Total);

public sealed record AuditLogResponse(Guid Id, string EventType, Guid? UserId, string? Subject, string? IpAddress, string? Details, DateTime OccurredAtUtc);

public sealed record CreateClientResponse(
    [property: JsonPropertyName("client_id")] string ClientId,
    [property: JsonPropertyName("client_secret")] string ClientSecret,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("scopes")] IReadOnlyList<string> Scopes);

public sealed record KeyRotationResponse(string ActiveKeyId);

/// <summary>
/// One signed-in session (a refresh-token family) of the current user, for a "devices" screen.
/// IP and user agent are those of the latest sign-in or refresh in that session.
/// </summary>
public sealed record SessionResponse(
    Guid Id,
    string AuthMethod,
    DateTime StartedAtUtc,
    DateTime LastActiveAtUtc,
    DateTime ExpiresAtUtc,
    string? IpAddress,
    string? UserAgent,
    bool Current);
