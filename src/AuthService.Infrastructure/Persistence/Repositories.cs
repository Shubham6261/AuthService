using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Domain.Auditing;
using AuthService.Domain.Clients;
using AuthService.Domain.Tokens;
using AuthService.Domain.Users;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Data.SqlClient;

namespace AuthService.Infrastructure.Persistence;

internal sealed class UserRepository(AuthDbContext db) : IUserRepository
{
    // Compiled queries for the lookups on every login / refresh / profile call: EF Core skips the LINQ-expression
    // compile and query-cache lookup on each call. Same SQL as the uncompiled version.
    private static readonly CompiledQuery<Func<AuthDbContext, Guid, CancellationToken, Task<User?>>> ById = new(() =>
        EF.CompileAsyncQuery((AuthDbContext ctx, Guid id, CancellationToken _) => ctx.Users
            .Include(u => u.Roles).ThenInclude(ur => ur.Role).ThenInclude(r => r!.Permissions)
            .FirstOrDefault(u => u.Id == id)));

    private static readonly CompiledQuery<Func<AuthDbContext, Guid, CancellationToken, Task<User?>>> ByIdReadOnly = new(() =>
        EF.CompileAsyncQuery((AuthDbContext ctx, Guid id, CancellationToken _) => ctx.Users.AsNoTracking()
            .Include(u => u.Roles).ThenInclude(ur => ur.Role).ThenInclude(r => r!.Permissions)
            .FirstOrDefault(u => u.Id == id)));

    private static readonly CompiledQuery<Func<AuthDbContext, string, CancellationToken, Task<User?>>> ByNormalizedEmail = new(() =>
        EF.CompileAsyncQuery((AuthDbContext ctx, string normalized, CancellationToken _) => ctx.Users
            .Include(u => u.Roles).ThenInclude(ur => ur.Role).ThenInclude(r => r!.Permissions)
            .FirstOrDefault(u => u.NormalizedEmail == normalized)));

    public Task<User?> FindByIdAsync(Guid id, CancellationToken ct) => ById.For(db)(db, id, ct);

    public Task<User?> FindByIdReadOnlyAsync(Guid id, CancellationToken ct) => ByIdReadOnly.For(db)(db, id, ct);

    public Task<User?> FindByEmailAsync(string email, CancellationToken ct) =>
        ByNormalizedEmail.For(db)(db, User.NormalizeEmail(email), ct);

    public async Task<User?> FindByExternalLoginAsync(string provider, string providerKey, CancellationToken ct)
    {
        var p = provider.ToLowerInvariant();
        var userId = await db.ExternalLogins
            .Where(e => e.Provider == p && e.ProviderKey == providerKey)
            .Select(e => (Guid?)e.UserId)
            .FirstOrDefaultAsync(ct);
        return userId is null ? null : await FindByIdAsync(userId.Value, ct);
    }

    public async Task<IReadOnlyList<ExternalLogin>> GetExternalLoginsAsync(Guid userId, CancellationToken ct) =>
        await db.ExternalLogins.AsNoTracking().Where(e => e.UserId == userId).ToListAsync(ct);

    public async Task<(IReadOnlyList<User> Items, int Total)> ListAsync(int page, int pageSize, string? search, CancellationToken ct)
    {
        var query = db.Users.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim().ToUpperInvariant();
            query = query.Where(u => u.NormalizedEmail.Contains(term));
        }

        var total = await query.CountAsync(ct);
        var items = await query
            .Include(u => u.Roles).ThenInclude(ur => ur.Role)
            .OrderBy(u => u.CreatedAtUtc).ThenBy(u => u.Id)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
        return (items, total);
    }

    public void Add(User user) => db.Users.Add(user);

    public void AddExternalLogin(ExternalLogin login) => db.ExternalLogins.Add(login);
}

internal sealed class RoleRepository(AuthDbContext db) : IRoleRepository
{
    public Task<Role?> FindByNameAsync(string name, CancellationToken ct)
    {
        var normalized = Role.Normalize(name);
        return db.Roles.Include(r => r.Permissions).FirstOrDefaultAsync(r => r.NormalizedName == normalized, ct);
    }
}

internal sealed class RefreshTokenRepository(AuthDbContext db) : IRefreshTokenRepository
{
    private static readonly CompiledQuery<Func<AuthDbContext, string, CancellationToken, Task<RefreshToken?>>> ByHash = new(() =>
        EF.CompileAsyncQuery((AuthDbContext ctx, string hash, CancellationToken _) => ctx.RefreshTokens.FirstOrDefault(t => t.TokenHash == hash)));

    public Task<RefreshToken?> FindByHashAsync(string tokenHash, CancellationToken ct) => ByHash.For(db)(db, tokenHash, ct);

    public async Task<IReadOnlyList<RefreshToken>> GetActiveByFamilyAsync(Guid familyId, DateTime nowUtc, CancellationToken ct) =>
        await db.RefreshTokens
            .Where(t => t.FamilyId == familyId && t.RevokedAtUtc == null && t.ConsumedAtUtc == null && t.ExpiresAtUtc > nowUtc)
            .ToListAsync(ct);

    public async Task<IReadOnlyList<RefreshToken>> GetActiveByUserAsync(Guid userId, DateTime nowUtc, CancellationToken ct) =>
        await db.RefreshTokens
            .Where(t => t.UserId == userId && t.RevokedAtUtc == null && t.ConsumedAtUtc == null && t.ExpiresAtUtc > nowUtc)
            .ToListAsync(ct);

    public async Task<IReadOnlyList<RefreshToken>> GetActiveSessionsAsync(Guid userId, DateTime nowUtc, CancellationToken ct) =>
        // Rotation keeps exactly one active token per family, so the active tokens ARE the sessions.
        // Uses the (UserId, ExpiresAtUtc) index.
        await db.RefreshTokens.AsNoTracking()
            .Where(t => t.UserId == userId && t.RevokedAtUtc == null && t.ConsumedAtUtc == null && t.ExpiresAtUtc > nowUtc)
            .OrderByDescending(t => t.CreatedAtUtc)
            .ToListAsync(ct);

    public void Add(RefreshToken token) => db.RefreshTokens.Add(token);
}

internal sealed class OneTimeTokenRepository(AuthDbContext db) : IOneTimeTokenRepository
{
    public Task<OneTimeToken?> FindByHashAsync(string tokenHash, OneTimeTokenPurpose purpose, CancellationToken ct) =>
        db.OneTimeTokens.FirstOrDefaultAsync(t => t.TokenHash == tokenHash && t.Purpose == purpose, ct);

    public async Task<IReadOnlyList<OneTimeToken>> GetUsableAsync(Guid userId, OneTimeTokenPurpose purpose, DateTime nowUtc, CancellationToken ct) =>
        await db.OneTimeTokens
            .Where(t => t.UserId == userId && t.Purpose == purpose && t.ConsumedAtUtc == null && t.ExpiresAtUtc > nowUtc)
            .ToListAsync(ct);

    public void Add(OneTimeToken token) => db.OneTimeTokens.Add(token);
}

internal sealed class RecoveryCodeRepository(AuthDbContext db) : IRecoveryCodeRepository
{
    public async Task<IReadOnlyList<RecoveryCode>> GetUnusedAsync(Guid userId, CancellationToken ct) =>
        await db.RecoveryCodes.Where(c => c.UserId == userId && c.UsedAtUtc == null).ToListAsync(ct);

    public async Task DeleteAllAsync(Guid userId, CancellationToken ct)
    {
        var existing = await db.RecoveryCodes.Where(c => c.UserId == userId).ToListAsync(ct);
        db.RecoveryCodes.RemoveRange(existing);
    }

    public void AddRange(IEnumerable<RecoveryCode> codes) => db.RecoveryCodes.AddRange(codes);
}

internal sealed class ServiceClientRepository(AuthDbContext db) : IServiceClientRepository
{
    public Task<ServiceClient?> FindByClientIdAsync(string clientId, CancellationToken ct) =>
        db.ServiceClients.FirstOrDefaultAsync(c => c.ClientId == clientId, ct);

    public void Add(ServiceClient client) => db.ServiceClients.Add(client);
}

internal sealed class AuditLogRepository(AuthDbContext db) : IAuditLogRepository
{
    public void Add(AuditLog entry) => db.AuditLogs.Add(entry);

    public async Task<(IReadOnlyList<AuditLog> Items, int Total)> ListAsync(int page, int pageSize, Guid? userId, string? eventType, CancellationToken ct)
    {
        var query = db.AuditLogs.AsNoTracking();
        if (userId is { } id)
        {
            query = query.Where(a => a.UserId == id);
        }

        if (!string.IsNullOrWhiteSpace(eventType))
        {
            query = query.Where(a => a.EventType == eventType);
        }

        var total = await query.CountAsync(ct);
        var items = await query.OrderByDescending(a => a.OccurredAtUtc).ThenByDescending(a => a.Id)
            .Skip((page - 1) * pageSize).Take(pageSize).ToListAsync(ct);
        return (items, total);
    }
}

internal sealed class UnitOfWork(AuthDbContext db, Outbox.OutboxWriter? outbox = null, Outbox.OutboxSignal? signal = null) : IUnitOfWork
{
    public async Task SaveChangesAsync(CancellationToken ct)
    {
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException ex)
        {
            throw new ConcurrencyConflictException("The data was changed by another request.", ex);
        }
        catch (DbUpdateException ex) when (IsUniqueViolation(ex))
        {
            throw new UniqueConstraintException("A unique constraint was violated.", ex);
        }

        // Emails and MongoDB audit events were saved in the same transaction (outbox); wake the worker to deliver them now.
        if (outbox?.TakePending() == true)
        {
            signal?.Notify();
        }
    }

    private static bool IsUniqueViolation(DbUpdateException ex) => ex.InnerException switch
    {
        // 2601: duplicate key in unique index, 2627: unique/primary key constraint.
        SqlException sql => sql.Number is 2601 or 2627,
        SqliteException sqlite => sqlite.SqliteErrorCode == 19 && sqlite.Message.Contains("UNIQUE", StringComparison.OrdinalIgnoreCase),
        _ => false,
    };
}
