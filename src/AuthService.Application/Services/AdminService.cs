using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Dtos;
using AuthService.Domain.Auditing;
using AuthService.Domain.Tokens;
using AuthService.Domain.Users;

namespace AuthService.Application.Services;

/// <summary>Administrative operations, protected by permission-based policies at the API layer.</summary>
public sealed class AdminService(
    IUserRepository users,
    IRoleRepository roles,
    IAuditLogRepository auditLogs,
    IUnitOfWork unitOfWork,
    ISigningKeyManager signingKeys,
    AuthenticationService authentication,
    AuditTrail audit,
    TimeProvider time)
{
    private DateTime Now => time.GetUtcNow().UtcDateTime;

    public async Task<PagedResponse<UserSummaryResponse>> ListUsersAsync(int page, int pageSize, string? search, CancellationToken ct)
    {
        page = Math.Max(1, page);
        pageSize = Math.Clamp(pageSize, 1, 100);
        var (items, total) = await users.ListAsync(page, pageSize, search, ct);
        return new PagedResponse<UserSummaryResponse>(
            items.Select(u => new UserSummaryResponse(u.Id, u.Email, u.EmailConfirmed, u.MfaEnabled, u.IsDisabled, u.LockoutEndUtc, u.RoleNames(), u.CreatedAtUtc)).ToList(),
            page,
            pageSize,
            total);
    }

    public async Task<Result> AssignRoleAsync(Guid actorId, Guid userId, string roleName, CancellationToken ct)
    {
        var user = await users.FindByIdAsync(userId, ct);
        if (user is null)
        {
            return Errors.UserNotFound;
        }

        var role = await roles.FindByNameAsync(roleName, ct);
        if (role is null)
        {
            return Errors.RoleNotFound;
        }

        user.AddRole(role, Now);
        audit.Record(AuditEvents.RoleAssigned, user.Id, details: $"role={role.Name};by={actorId}");
        await unitOfWork.SaveChangesAsync(ct);
        return Result.Success();
    }

    /// <summary>Removing a role rotates the security stamp so tokens with the old role claim stop working.</summary>
    public async Task<Result> RemoveRoleAsync(Guid actorId, Guid userId, string roleName, CancellationToken ct)
    {
        var user = await users.FindByIdAsync(userId, ct);
        if (user is null)
        {
            return Errors.UserNotFound;
        }

        var role = await roles.FindByNameAsync(roleName, ct);
        if (role is null)
        {
            return Errors.RoleNotFound;
        }

        if (actorId == userId && role.Name == Roles.Admin)
        {
            return Errors.CannotModifySelf;
        }

        if (user.RemoveRole(role.Id, Now))
        {
            await authentication.RevokeAllSessionsAsync(user, RevocationReasons.AdminAction, ct);
            audit.Record(AuditEvents.RoleRemoved, user.Id, details: $"role={role.Name};by={actorId}");
            await unitOfWork.SaveChangesAsync(ct);
        }

        return Result.Success();
    }

    /// <summary>Locks (disables) a user: no sign-in, no refresh, existing access tokens rejected.</summary>
    public async Task<Result> LockUserAsync(Guid actorId, Guid userId, CancellationToken ct)
    {
        if (actorId == userId)
        {
            return Errors.CannotModifySelf;
        }

        var user = await users.FindByIdAsync(userId, ct);
        if (user is null)
        {
            return Errors.UserNotFound;
        }

        user.Disable(Now);
        await authentication.RevokeAllSessionsAsync(user, RevocationReasons.AdminAction, ct);
        audit.Record(AuditEvents.UserDisabled, user.Id, details: $"by={actorId}");
        await unitOfWork.SaveChangesAsync(ct);
        return Result.Success();
    }

    public async Task<Result> UnlockUserAsync(Guid actorId, Guid userId, CancellationToken ct)
    {
        var user = await users.FindByIdAsync(userId, ct);
        if (user is null)
        {
            return Errors.UserNotFound;
        }

        user.Enable(Now);
        audit.Record(AuditEvents.UserEnabled, user.Id, details: $"by={actorId}");
        await unitOfWork.SaveChangesAsync(ct);
        return Result.Success();
    }

    public async Task<PagedResponse<AuditLogResponse>> ListAuditLogsAsync(int page, int pageSize, Guid? userId, string? eventType, CancellationToken ct)
    {
        page = Math.Max(1, page);
        pageSize = Math.Clamp(pageSize, 1, 200);
        var (items, total) = await auditLogs.ListAsync(page, pageSize, userId, eventType, ct);
        return new PagedResponse<AuditLogResponse>(
            items.Select(a => new AuditLogResponse(a.Id, a.EventType, a.UserId, a.Subject, a.IpAddress, a.Details, a.OccurredAtUtc)).ToList(),
            page,
            pageSize,
            total);
    }

    public async Task<KeyRotationResponse> RotateSigningKeyAsync(Guid actorId, CancellationToken ct)
    {
        var kid = await signingKeys.RotateAsync(ct);
        audit.Record(AuditEvents.SigningKeyRotated, actorId, details: $"kid={kid}");
        await unitOfWork.SaveChangesAsync(ct);
        return new KeyRotationResponse(kid);
    }
}
