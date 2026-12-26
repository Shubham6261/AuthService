namespace AuthService.Domain.Auditing;

/// <summary>Append-only record of a security-relevant event.</summary>
public sealed class AuditLog
{
    private AuditLog()
    {
        EventType = string.Empty;
    }

    public AuditLog(string eventType, Guid? userId, string? subject, string? ipAddress, string? userAgent, string? details, DateTime nowUtc)
    {
        Id = Guid.CreateVersion7();
        EventType = eventType;
        UserId = userId;
        Subject = subject is { Length: > 256 } ? subject[..256] : subject;
        IpAddress = ipAddress is { Length: > 64 } ? ipAddress[..64] : ipAddress;
        UserAgent = userAgent is { Length: > 256 } ? userAgent[..256] : userAgent;
        Details = details is { Length: > 2000 } ? details[..2000] : details;
        OccurredAtUtc = nowUtc;
    }

    /// <summary>Rebuilds an entry read back from a store (e.g. MongoDB) without re-applying the input limits.</summary>
    public static AuditLog Rehydrate(Guid id, string eventType, Guid? userId, string? subject, string? ipAddress, string? userAgent, string? details, DateTime occurredAtUtc) => new()
    {
        Id = id,
        EventType = eventType,
        UserId = userId,
        Subject = subject,
        IpAddress = ipAddress,
        UserAgent = userAgent,
        Details = details,
        OccurredAtUtc = occurredAtUtc,
    };

    public Guid Id { get; private set; }
    public string EventType { get; private set; }
    public Guid? UserId { get; private set; }

    /// <summary>Who or what the event is about when there is no user id (e.g. a client id).</summary>
    public string? Subject { get; private set; }
    public string? IpAddress { get; private set; }
    public string? UserAgent { get; private set; }
    public string? Details { get; private set; }
    public DateTime OccurredAtUtc { get; private set; }
}

public static class AuditEvents
{
    public const string UserRegistered = "user.registered";
    public const string EmailVerified = "user.email_verified";
    public const string LoginSucceeded = "login.succeeded";
    public const string LoginFailed = "login.failed";
    public const string AccountLocked = "account.locked";
    public const string MfaChallengeFailed = "mfa.challenge_failed";
    public const string MfaStepUpFailed = "mfa.step_up_failed";
    public const string MfaEnabled = "mfa.enabled";
    public const string MfaDisabled = "mfa.disabled";
    public const string RecoveryCodeUsed = "mfa.recovery_code_used";
    public const string RecoveryCodesRegenerated = "mfa.recovery_codes_regenerated";
    public const string PasswordChanged = "password.changed";
    public const string PasswordResetRequested = "password.reset_requested";
    public const string PasswordReset = "password.reset";
    public const string RefreshTokenReuseDetected = "token.refresh_reuse_detected";
    public const string Logout = "session.logout";
    public const string LogoutAll = "session.logout_all";
    public const string SessionRevoked = "session.revoked";
    public const string ExternalLoginLinked = "external.linked";
    public const string RoleAssigned = "admin.role_assigned";
    public const string RoleRemoved = "admin.role_removed";
    public const string UserDisabled = "admin.user_disabled";
    public const string UserEnabled = "admin.user_enabled";
    public const string ClientCreated = "admin.client_created";
    public const string SigningKeyRotated = "admin.signing_key_rotated";
    public const string ClientTokenIssued = "client.token_issued";
    public const string ClientAuthFailed = "client.auth_failed";
}
