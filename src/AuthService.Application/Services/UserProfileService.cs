using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Dtos;

namespace AuthService.Application.Services;

public sealed class UserProfileService(IUserRepository users)
{
    public async Task<Result<UserProfileResponse>> GetAsync(Guid userId, CancellationToken ct)
    {
        var user = await users.FindByIdReadOnlyAsync(userId, ct);
        if (user is null)
        {
            return Errors.UserNotFound;
        }

        var logins = await users.GetExternalLoginsAsync(userId, ct);
        return new UserProfileResponse(
            user.Id,
            user.Email,
            user.EmailConfirmed,
            user.MfaEnabled,
            user.HasPassword,
            user.RoleNames(),
            user.PermissionNames(),
            logins.Select(l => l.Provider).Distinct().ToList(),
            user.CreatedAtUtc,
            user.LastLoginAtUtc);
    }
}
