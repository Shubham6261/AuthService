using System.ComponentModel.DataAnnotations;

namespace AuthService.Application.Options;

/// <summary>JWT and token lifetimes. Section: "Jwt".</summary>
public sealed class JwtOptions
{
    public const string SectionName = "Jwt";

    [Required, Url]
    public string Issuer { get; set; } = string.Empty;

    [Required]
    public string Audience { get; set; } = string.Empty;

    [Range(1, 60)]
    public int AccessTokenLifetimeMinutes { get; set; } = 15;

    [Range(1, 90)]
    public int RefreshTokenLifetimeDays { get; set; } = 7;

    /// <summary>
    /// Absolute session lifetime: however often a session is refreshed, the user must sign in again after this many
    /// days (OWASP ASVS 3.3). Each refresh token is still limited by <see cref="RefreshTokenLifetimeDays"/> too.
    /// </summary>
    [Range(1, 365)]
    public int SessionAbsoluteLifetimeDays { get; set; } = 30;

    /// <summary>Automatically rotate the signing key when it is older than this. 0 disables automatic rotation.</summary>
    [Range(0, 3650)]
    public int KeyRotationDays { get; set; } = 90;

    /// <summary>How long a retired key stays in JWKS. Must be longer than the access token lifetime.</summary>
    [Range(1, 720)]
    public int RetiredKeyPublishHours { get; set; } = 24;

    /// <summary>How long each instance caches signing keys in memory before re-reading the database.</summary>
    [Range(1, 3600)]
    public int KeyCacheSeconds { get; set; } = 60;

    [Range(0, 300)]
    public int ClockSkewSeconds { get; set; } = 30;

    public TimeSpan AccessTokenLifetime => TimeSpan.FromMinutes(AccessTokenLifetimeMinutes);
    public TimeSpan RefreshTokenLifetime => TimeSpan.FromDays(RefreshTokenLifetimeDays);
    public TimeSpan SessionAbsoluteLifetime => TimeSpan.FromDays(SessionAbsoluteLifetimeDays);
}

/// <summary>Password rules. Section: "PasswordPolicy".</summary>
public sealed class PasswordPolicyOptions
{
    public const string SectionName = "PasswordPolicy";

    [Range(8, 128)]
    public int MinLength { get; set; } = 10;

    [Range(16, 1024)]
    public int MaxLength { get; set; } = 128;

    public bool RequireUppercase { get; set; } = true;
    public bool RequireLowercase { get; set; } = true;
    public bool RequireDigit { get; set; } = true;
    public bool RequireNonAlphanumeric { get; set; } = true;
    public bool BlockCommonPasswords { get; set; } = true;
}

/// <summary>Brute-force protection. Section: "Lockout".</summary>
public sealed class LockoutOptions
{
    public const string SectionName = "Lockout";

    [Range(1, 100)]
    public int MaxFailedAttempts { get; set; } = 5;

    [Range(1, 86400)]
    public int BaseLockoutSeconds { get; set; } = 60;

    [Range(1, 10080)]
    public int MaxLockoutMinutes { get; set; } = 60;
}

/// <summary>Account flows. Section: "Account".</summary>
public sealed class AccountOptions
{
    public const string SectionName = "Account";

    public bool RequireConfirmedEmail { get; set; } = true;

    /// <summary>Base URL of the front-end that hosts the "verify email" and "reset password" pages.</summary>
    [Required, Url]
    public string FrontendBaseUrl { get; set; } = "http://localhost:3000";

    [Range(1, 168)]
    public int EmailVerificationTokenLifetimeHours { get; set; } = 24;

    [Range(5, 1440)]
    public int PasswordResetTokenLifetimeMinutes { get; set; } = 30;

    [Range(1, 30)]
    public int MfaChallengeLifetimeMinutes { get; set; } = 5;

    [Required]
    public string MfaIssuer { get; set; } = "AuthService";

    [Range(5, 20)]
    public int RecoveryCodeCount { get; set; } = 10;
}
