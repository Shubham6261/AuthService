using AuthService.Domain.Auditing;
using AuthService.Domain.Clients;
using AuthService.Domain.Tokens;
using AuthService.Domain.Users;

namespace AuthService.Application.Abstractions;

public interface IUserRepository
{
    /// <summary>Loads the user with roles and permissions.</summary>
    Task<User?> FindByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Same as <see cref="FindByIdAsync"/> but not tracked: for read-only paths (profile) that never save.</summary>
    Task<User?> FindByIdReadOnlyAsync(Guid id, CancellationToken ct);

    Task<User?> FindByEmailAsync(string email, CancellationToken ct);
    Task<User?> FindByExternalLoginAsync(string provider, string providerKey, CancellationToken ct);
    Task<IReadOnlyList<ExternalLogin>> GetExternalLoginsAsync(Guid userId, CancellationToken ct);
    Task<(IReadOnlyList<User> Items, int Total)> ListAsync(int page, int pageSize, string? search, CancellationToken ct);
    void Add(User user);
    void AddExternalLogin(ExternalLogin login);
}

public interface IRoleRepository
{
    Task<Role?> FindByNameAsync(string name, CancellationToken ct);
}

public interface IRefreshTokenRepository
{
    Task<RefreshToken?> FindByHashAsync(string tokenHash, CancellationToken ct);
    Task<IReadOnlyList<RefreshToken>> GetActiveByFamilyAsync(Guid familyId, DateTime nowUtc, CancellationToken ct);
    Task<IReadOnlyList<RefreshToken>> GetActiveByUserAsync(Guid userId, DateTime nowUtc, CancellationToken ct);

    /// <summary>The active token of each live session (family) of the user, read-only, newest activity first.</summary>
    Task<IReadOnlyList<RefreshToken>> GetActiveSessionsAsync(Guid userId, DateTime nowUtc, CancellationToken ct);
    void Add(RefreshToken token);
}

public interface IOneTimeTokenRepository
{
    Task<OneTimeToken?> FindByHashAsync(string tokenHash, OneTimeTokenPurpose purpose, CancellationToken ct);
    Task<IReadOnlyList<OneTimeToken>> GetUsableAsync(Guid userId, OneTimeTokenPurpose purpose, DateTime nowUtc, CancellationToken ct);
    void Add(OneTimeToken token);
}

public interface IRecoveryCodeRepository
{
    Task<IReadOnlyList<RecoveryCode>> GetUnusedAsync(Guid userId, CancellationToken ct);
    Task DeleteAllAsync(Guid userId, CancellationToken ct);
    void AddRange(IEnumerable<RecoveryCode> codes);
}

public interface IServiceClientRepository
{
    Task<ServiceClient?> FindByClientIdAsync(string clientId, CancellationToken ct);
    void Add(ServiceClient client);
}

public interface IAuditLogRepository
{
    void Add(AuditLog entry);
    Task<(IReadOnlyList<AuditLog> Items, int Total)> ListAsync(int page, int pageSize, Guid? userId, string? eventType, CancellationToken ct);
}

public interface IUnitOfWork
{
    /// <summary>Saves all tracked changes in one transaction.</summary>
    /// <exception cref="Common.ConcurrencyConflictException">An optimistic concurrency check failed.</exception>
    /// <exception cref="Common.UniqueConstraintException">A unique index was violated.</exception>
    Task SaveChangesAsync(CancellationToken ct);
}
