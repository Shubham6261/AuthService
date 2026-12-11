using System.Security.Claims;
using AuthService.Api.Http;
using AuthService.Application.Dtos;
using AuthService.Application.Services;
using AuthService.Domain.Users;

namespace AuthService.Api.Endpoints;

public static class AdminEndpoints
{
    public static IEndpointRouteBuilder MapAdminEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/admin").WithTags("Admin").RequireAuthorization(AuthorizationPolicies.User);

        group.MapGet("/users", async (AdminService admin, CancellationToken ct, int page = 1, int pageSize = 20, string? search = null) =>
                TypedResults.Ok(await admin.ListUsersAsync(page, pageSize, search, ct)))
            .RequireAuthorization(Permissions.UsersRead)
            .WithSummary("List users (paged, optional email search).");

        group.MapPost("/users/{userId:guid}/roles", async (Guid userId, AssignRoleRequest request, ClaimsPrincipal user, AdminService admin, CancellationToken ct) =>
                (await admin.AssignRoleAsync(user.GetUserId(), userId, request.Role, ct)).ToHttp())
            .Validate<AssignRoleRequest>()
            .RequireAuthorization(Permissions.RolesAssign)
            .WithSummary("Give a role to a user.");

        group.MapDelete("/users/{userId:guid}/roles/{role}", async (Guid userId, string role, ClaimsPrincipal user, AdminService admin, CancellationToken ct) =>
                (await admin.RemoveRoleAsync(user.GetUserId(), userId, role, ct)).ToHttp())
            .RequireAuthorization(Permissions.RolesAssign)
            .WithSummary("Take a role away from a user (their current tokens stop working).");

        group.MapPost("/users/{userId:guid}/lock", async (Guid userId, ClaimsPrincipal user, AdminService admin, CancellationToken ct) =>
                (await admin.LockUserAsync(user.GetUserId(), userId, ct)).ToHttp())
            .RequireAuthorization(Permissions.UsersManage)
            .WithSummary("Lock (disable) a user and end all their sessions.");

        group.MapPost("/users/{userId:guid}/unlock", async (Guid userId, ClaimsPrincipal user, AdminService admin, CancellationToken ct) =>
                (await admin.UnlockUserAsync(user.GetUserId(), userId, ct)).ToHttp())
            .RequireAuthorization(Permissions.UsersManage)
            .WithSummary("Unlock a user (clears admin lock and failed-login lockout).");

        group.MapGet("/audit-logs", async (AdminService admin, CancellationToken ct, int page = 1, int pageSize = 50, Guid? userId = null, string? eventType = null) =>
                TypedResults.Ok(await admin.ListAuditLogsAsync(page, pageSize, userId, eventType, ct)))
            .RequireAuthorization(Permissions.AuditRead)
            .WithSummary("Security audit log, newest first.");

        group.MapPost("/clients", async (CreateClientRequest request, ClientCredentialsService clients, CancellationToken ct) =>
                TypedResults.Created((string?)null, await clients.CreateClientAsync(request, ct)))
            .Validate<CreateClientRequest>()
            .RequireAuthorization(Permissions.ClientsManage)
            .WithSummary("Register a machine client for the client-credentials grant. The secret is shown only once.");

        group.MapPost("/keys/rotate", async (ClaimsPrincipal user, AdminService admin, CancellationToken ct) =>
                TypedResults.Ok(await admin.RotateSigningKeyAsync(user.GetUserId(), ct)))
            .RequireAuthorization(Permissions.KeysManage)
            .WithSummary("Rotate the JWT signing key. Old keys stay in JWKS for Jwt:RetiredKeyPublishHours.");

        return app;
    }
}
