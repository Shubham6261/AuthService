using AuthService.Application.Common;
using AuthService.Domain.Users;
using Microsoft.AspNetCore.Authorization;

namespace AuthService.Api;

/// <summary>
/// RBAC: roles give permissions; endpoints require permissions. Each permission is a policy with the same name.
/// </summary>
public static class AuthorizationPolicies
{
    /// <summary>A human user token (not a machine client token).</summary>
    public const string User = "user";

    public static AuthorizationBuilder AddAuthPolicies(this AuthorizationBuilder builder)
    {
        builder.AddPolicy(User, p => p.RequireAuthenticatedUser().RequireClaim(AuthClaims.TokenUse, "user"));
        foreach (var permission in Permissions.All)
        {
            builder.AddPolicy(permission, p => p.RequireAuthenticatedUser().RequireClaim(AuthClaims.Permission, permission));
        }

        return builder;
    }
}
