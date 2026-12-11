namespace AuthService.Domain.Tokens;

/// <summary>MFA recovery code, stored hashed. Each code works once.</summary>
public sealed class RecoveryCode
{
    private RecoveryCode()
    {
        CodeHash = string.Empty;
    }

    public RecoveryCode(Guid userId, string codeHash, DateTime nowUtc)
    {
        Id = Guid.CreateVersion7();
        UserId = userId;
        CodeHash = codeHash;
        CreatedAtUtc = nowUtc;
    }

    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public string CodeHash { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }
    public DateTime? UsedAtUtc { get; private set; }

    public bool IsUsed => UsedAtUtc is not null;

    public void MarkUsed(DateTime nowUtc) => UsedAtUtc ??= nowUtc;
}
