using System.Security.Claims;
using AuthService.Api.Http;
using AuthService.Application.Dtos;
using AuthService.Application.Services;

namespace AuthService.Api.Endpoints;

public static class UserEndpoints
{
    public static IEndpointRouteBuilder MapUserEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/users/me", async (ClaimsPrincipal user, UserProfileService profiles, CancellationToken ct) =>
                (await profiles.GetAsync(user.GetUserId(), ct)).ToHttp())
            .WithTags("Users")
            .RequireAuthorization(AuthorizationPolicies.User)
            .WithSummary("Profile of the signed-in user (also the OIDC userinfo endpoint).")
            .Produces<UserProfileResponse>();

        return app;
    }
}
