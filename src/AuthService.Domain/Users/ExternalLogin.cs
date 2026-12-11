namespace AuthService.Domain.Users;

/// <summary>Links a local user to an account at an external provider such as Google or GitHub.</summary>
public sealed class ExternalLogin
{
    private ExternalLogin()
    {
        Provider = string.Empty;
        ProviderKey = string.Empty;
    }

    public ExternalLogin(Guid userId, string provider, string providerKey, string? email, DateTime nowUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(provider);
        ArgumentException.ThrowIfNullOrWhiteSpace(providerKey);
        Id = Guid.CreateVersion7();
        UserId = userId;
        Provider = provider.ToLowerInvariant();
        ProviderKey = providerKey;
        Email = email;
        CreatedAtUtc = nowUtc;
    }

    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public string Provider { get; private set; }
    public string ProviderKey { get; private set; }
    public string? Email { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }
}
