namespace AuthService.Domain.Tokens;

/// <summary>
/// An opaque refresh token. Only its SHA-256 hash is stored. Every token belongs to a "family"
/// (one sign-in session). Using a token consumes it and issues a child in the same family;
/// presenting an already-consumed token means it was stolen, so the whole family is revoked.
/// </summary>
public sealed class RefreshToken
{
    private RefreshToken()
    {
        TokenHash = string.Empty;
        AuthMethod = string.Empty;
    }

    public Guid Id { get; private set; }

    /// <summary>The owning user. Null is never used today but keeps room for client-bound tokens.</summary>
    public Guid UserId { get; private set; }
    public string TokenHash { get; private set; }
    public Guid FamilyId { get; private set; }
    public string AuthMethod { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }

    /// <summary>
    /// When the session (token family) started, i.e. the original sign-in. It is copied to every rotated token, so
    /// the session can be capped at an absolute lifetime no matter how often it is refreshed.
    /// </summary>
    public DateTime SessionStartedAtUtc { get; private set; }

    public DateTime ExpiresAtUtc { get; private set; }
    public DateTime? ConsumedAtUtc { get; private set; }
    public Guid? ReplacedByTokenId { get; private set; }
    public DateTime? RevokedAtUtc { get; private set; }
    public string? RevokedReason { get; private set; }
    public string? CreatedByIp { get; private set; }
    public string? UserAgent { get; private set; }

    /// <summary>Optimistic concurrency token: two parallel refreshes of the same token cannot both win.</summary>
    public Guid ConcurrencyStamp { get; private set; }

    /// <param name="sessionStartedAtUtc">Start of the session this token continues; null for a new sign-in (= now).</param>
    /// <param name="absoluteSessionLifetime">
    /// Optional hard cap for the whole session. The token never outlives <c>sessionStarted + absoluteSessionLifetime</c>,
    /// so a stolen-but-refreshed session cannot be kept alive forever by rotating it every few days.
    /// </param>
    public static RefreshToken Create(
        Guid userId,
        string tokenHash,
        Guid familyId,
        string authMethod,
        DateTime nowUtc,
        TimeSpan lifetime,
        string? ip,
        string? userAgent,
        DateTime? sessionStartedAtUtc = null,
        TimeSpan? absoluteSessionLifetime = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenHash);
        var sessionStarted = sessionStartedAtUtc ?? nowUtc;
        var expires = nowUtc + lifetime;
        if (absoluteSessionLifetime is { } cap && sessionStarted + cap < expires)
        {
            expires = sessionStarted + cap;
        }

        return new RefreshToken
        {
            Id = Guid.CreateVersion7(),
            UserId = userId,
            TokenHash = tokenHash,
            FamilyId = familyId,
            AuthMethod = authMethod,
            CreatedAtUtc = nowUtc,
            SessionStartedAtUtc = sessionStarted,
            ExpiresAtUtc = expires,
            CreatedByIp = Truncate(ip, 64),
            UserAgent = Truncate(userAgent, 256),
            ConcurrencyStamp = Guid.NewGuid(),
        };
    }

    public bool IsExpired(DateTime nowUtc) => nowUtc >= ExpiresAtUtc;
    public bool IsConsumed => ConsumedAtUtc is not null;
    public bool IsRevoked => RevokedAtUtc is not null;
    public bool IsActive(DateTime nowUtc) => !IsConsumed && !IsRevoked && !IsExpired(nowUtc);

    public void MarkConsumed(Guid replacedByTokenId, DateTime nowUtc)
    {
        if (IsConsumed)
        {
            throw new InvalidOperationException("Refresh token was already used.");
        }

        ConsumedAtUtc = nowUtc;
        ReplacedByTokenId = replacedByTokenId;
        ConcurrencyStamp = Guid.NewGuid();
    }

    public void Revoke(string reason, DateTime nowUtc)
    {
        if (IsRevoked)
        {
            return;
        }

        RevokedAtUtc = nowUtc;
        RevokedReason = reason;
        ConcurrencyStamp = Guid.NewGuid();
    }

    private static string? Truncate(string? value, int max) =>
        value is null || value.Length <= max ? value : value[..max];
}

public static class RevocationReasons
{
    public const string Logout = "logout";
    public const string LogoutAll = "logout_all";
    public const string ReuseDetected = "reuse_detected";
    public const string PasswordChanged = "password_changed";
    public const string PasswordReset = "password_reset";
    public const string AdminAction = "admin_action";
    public const string ClientRevocation = "client_revocation";
}
