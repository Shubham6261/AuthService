namespace AuthService.Domain.Tokens;

public enum OneTimeTokenPurpose
{
    EmailVerification = 1,
    PasswordReset = 2,
    MfaChallenge = 3,
    ExternalLoginExchange = 4,
}

/// <summary>
/// A single-use, time-limited token (email verification, password reset, MFA challenge...).
/// The raw value is sent to the user; only the SHA-256 hash is stored.
/// </summary>
public sealed class OneTimeToken
{
    private OneTimeToken()
    {
        TokenHash = string.Empty;
    }

    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public OneTimeTokenPurpose Purpose { get; private set; }
    public string TokenHash { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }
    public DateTime ExpiresAtUtc { get; private set; }
    public DateTime? ConsumedAtUtc { get; private set; }

    /// <summary>Small extra payload, e.g. the provider name for an external login exchange.</summary>
    public string? Data { get; private set; }

    public static OneTimeToken Create(
        Guid userId,
        OneTimeTokenPurpose purpose,
        string tokenHash,
        DateTime nowUtc,
        TimeSpan lifetime,
        string? data = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenHash);
        return new OneTimeToken
        {
            Id = Guid.CreateVersion7(),
            UserId = userId,
            Purpose = purpose,
            TokenHash = tokenHash,
            CreatedAtUtc = nowUtc,
            ExpiresAtUtc = nowUtc + lifetime,
            Data = data,
        };
    }

    public bool IsUsable(DateTime nowUtc) => ConsumedAtUtc is null && nowUtc < ExpiresAtUtc;

    public void Consume(DateTime nowUtc)
    {
        if (!IsUsable(nowUtc))
        {
            throw new InvalidOperationException("Token is expired or already used.");
        }

        ConsumedAtUtc = nowUtc;
    }
}
