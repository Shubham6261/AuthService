namespace AuthService.Domain.Clients;

/// <summary>
/// A machine client (another service) that uses the client-credentials grant.
/// The secret is shown once on creation; only its hash is stored.
/// </summary>
public sealed class ServiceClient
{
    private ServiceClient()
    {
        ClientId = string.Empty;
        Name = string.Empty;
        SecretHash = string.Empty;
        Scopes = string.Empty;
    }

    public ServiceClient(string clientId, string name, string secretHash, IEnumerable<string> scopes, DateTime nowUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        ArgumentException.ThrowIfNullOrWhiteSpace(secretHash);
        Id = Guid.CreateVersion7();
        ClientId = clientId;
        Name = name;
        SecretHash = secretHash;
        Scopes = string.Join(' ', scopes.Distinct(StringComparer.Ordinal));
        IsActive = true;
        CreatedAtUtc = nowUtc;
    }

    public Guid Id { get; private set; }
    public string ClientId { get; private set; }
    public string Name { get; private set; }
    public string SecretHash { get; private set; }

    /// <summary>Space separated list of scopes this client may request.</summary>
    public string Scopes { get; private set; }
    public bool IsActive { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }

    public IReadOnlyList<string> ScopeList() =>
        Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public void Deactivate() => IsActive = false;
}
