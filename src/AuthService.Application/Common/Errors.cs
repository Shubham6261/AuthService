namespace AuthService.Application.Common;

/// <summary>
/// Catalogue of expected errors. Messages are deliberately generic where a precise message
/// would tell an attacker whether an email is registered.
/// </summary>
public static class Errors
{
    public static readonly Error InvalidCredentials =
        new("auth.invalid_credentials", "Invalid email or password, or the account is temporarily locked.", ErrorType.Unauthorized);

    public static readonly Error EmailNotVerified =
        new("auth.email_not_verified", "Email address is not verified. Check your inbox for the verification link.", ErrorType.Forbidden);

    public static readonly Error InvalidOrExpiredToken =
        new("auth.invalid_token", "The token is invalid, expired or already used.", ErrorType.Validation);

    public static readonly Error InvalidMfaChallenge =
        new("mfa.invalid_challenge", "The MFA challenge is invalid or expired. Sign in again.", ErrorType.Unauthorized);

    public static readonly Error InvalidMfaCode =
        new("mfa.invalid_code", "The verification code is invalid.", ErrorType.Unauthorized);

    public static readonly Error MfaTemporarilyLocked =
        new("mfa.locked", "Too many wrong verification codes. The account is temporarily locked; try again later.", ErrorType.Forbidden);

    public static readonly Error MfaAlreadyEnabled =
        new("mfa.already_enabled", "MFA is already enabled for this account.", ErrorType.Conflict);

    public static readonly Error MfaNotEnabled =
        new("mfa.not_enabled", "MFA is not enabled for this account.", ErrorType.Conflict);

    public static readonly Error MfaEnrollmentNotStarted =
        new("mfa.enrollment_not_started", "Start MFA enrollment first.", ErrorType.Conflict);

    public static readonly Error CurrentPasswordIncorrect =
        new("password.current_incorrect", "The current password is incorrect.", ErrorType.Validation);

    public static readonly Error PasswordNotSet =
        new("password.not_set", "This account has no password. Use 'forgot password' to set one.", ErrorType.Conflict);

    public static readonly Error UserNotFound =
        new("user.not_found", "User not found.", ErrorType.NotFound);

    public static readonly Error SessionNotFound =
        new("session.not_found", "Session not found.", ErrorType.NotFound);

    public static readonly Error RoleNotFound =
        new("role.not_found", "Role not found.", ErrorType.NotFound);

    public static readonly Error CannotModifySelf =
        new("admin.cannot_modify_self", "Administrators cannot disable themselves or remove their own Admin role.", ErrorType.Conflict);

    public static readonly Error ExternalEmailRequired =
        new("external.email_required", "The external provider did not share an email address.", ErrorType.Validation);

    public static readonly Error ExternalEmailNotVerified =
        new("external.email_not_verified", "The external provider did not confirm the email address, so it cannot be linked to an existing account.", ErrorType.Conflict);

    // OAuth 2.0 (RFC 6749 section 5.2) error codes. The code is the wire value.
    public static readonly Error InvalidGrant =
        new("invalid_grant", "The refresh token is invalid, expired or revoked.", ErrorType.Unauthorized);

    public static readonly Error InvalidClient =
        new("invalid_client", "Client authentication failed.", ErrorType.Unauthorized);

    public static readonly Error InvalidScope =
        new("invalid_scope", "The requested scope is not allowed for this client.", ErrorType.Validation);

    public static readonly Error UnsupportedGrantType =
        new("unsupported_grant_type", "Supported grant types: client_credentials, refresh_token. The password grant is intentionally not supported (see README).", ErrorType.Validation);

    public static Error InvalidRequest(string message) => new("invalid_request", message, ErrorType.Validation);

    public static Error WeakPassword(IReadOnlyList<string> problems) =>
        new("password.policy", "The password does not meet the password policy.", ErrorType.Validation)
        {
            Details = new Dictionary<string, string[]> { ["password"] = [.. problems] },
        };
}
