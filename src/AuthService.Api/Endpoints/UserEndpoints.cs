using System.Security.Claims;
using AuthService.Api.Http;
using AuthService.Api.Security;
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

        app.MapGet("/api/v1/users/me/sessions", async (ClaimsPrincipal user, AuthenticationService auth, CancellationToken ct) =>
                TypedResults.Ok(await auth.ListSessionsAsync(user.GetUserId(), user.GetSessionId(), ct)))
            .WithTags("Users")
            .RequireAuthorization(AuthorizationPolicies.User)
            .WithSummary("Signed-in sessions (devices) of the current user, newest activity first; the caller's own session has current = true.")
            .Produces<IReadOnlyList<SessionResponse>>();

        app.MapDelete("/api/v1/users/me/sessions/{sessionId:guid}", async (Guid sessionId, ClaimsPrincipal user, AuthenticationService auth, CancellationToken ct) =>
                (await auth.RevokeSessionAsync(user.GetUserId(), sessionId, ct)).ToHttp())
            .WithTags("Users")
            .RequireAuthorization(AuthorizationPolicies.User)
            .WithSummary("Sign out one session (device): revokes its refresh tokens and its access tokens. 404 if it is not one of yours.")
            .Produces(StatusCodes.Status204NoContent)
            .ProducesProblem(StatusCodes.Status404NotFound);

        return app;
    }
}
