using System.Security.Claims;
using AuthService.Api.Http;
using AuthService.Api.Security;
using AuthService.Application.Dtos;
using AuthService.Application.Services;
using Microsoft.AspNetCore.Http.HttpResults;

namespace AuthService.Api.Endpoints;

public static class AuthEndpoints
{
    public static IEndpointRouteBuilder MapAuthEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/auth").WithTags("Authentication");

        group.MapPost("/register", async (RegisterRequest request, AccountService accounts, CancellationToken ct) =>
                (await accounts.RegisterAsync(request, ct)).ToHttp(r => TypedResults.Accepted((string?)null, r)))
            .Validate<RegisterRequest>()
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.Register))
            .WithSummary("Register with email and password. Always 202, whether or not the email exists.")
            .Produces<MessageResponse>(StatusCodes.Status202Accepted);

        group.MapPost("/verify-email", async (VerifyEmailRequest request, AccountService accounts, CancellationToken ct) =>
                (await accounts.VerifyEmailAsync(request, ct)).ToHttp())
            .Validate<VerifyEmailRequest>()
            .WithSummary("Confirm the email address with the token from the verification email.")
            .Produces<MessageResponse>();

        group.MapPost("/resend-verification", async (EmailOnlyRequest request, AccountService accounts, CancellationToken ct) =>
                (await accounts.ResendVerificationAsync(request, ct)).ToHttp(r => TypedResults.Accepted((string?)null, r)))
            .Validate<EmailOnlyRequest>()
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.ForgotPassword))
            .WithSummary("Send a new verification email. Always 202.")
            .Produces<MessageResponse>(StatusCodes.Status202Accepted);

        group.MapPost("/login", async (LoginRequest request, AuthenticationService auth, CancellationToken ct) =>
                (await auth.LoginAsync(request, ct)).ToHttp(outcome => outcome.Mfa is not null ? TypedResults.Ok(outcome.Mfa) : TypedResults.Ok(outcome.Tokens)))
            .Validate<LoginRequest>()
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.Login))
            .WithSummary("Sign in. Returns tokens, or {mfa_required, mfa_token} when MFA is enabled.")
            .Produces<TokenResponse>()
            .Produces<MfaChallengeResponse>()
            .ProducesProblem(StatusCodes.Status401Unauthorized);

        group.MapPost("/login/mfa", async (MfaLoginRequest request, AuthenticationService auth, CancellationToken ct) =>
                (await auth.CompleteMfaLoginAsync(request, ct)).ToHttp())
            .Validate<MfaLoginRequest>()
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.Login))
            .WithSummary("Second step of an MFA login: send the mfa_token with a TOTP code or a recovery code.")
            .Produces<TokenResponse>();

        group.MapPost("/refresh", async (RefreshRequest request, AuthenticationService auth, CancellationToken ct) =>
                (await auth.RefreshAsync(request.RefreshToken, ct)).ToHttp())
            .Validate<RefreshRequest>()
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.Token))
            .WithSummary("Rotate a refresh token. The old token stops working; reusing it revokes the whole session.")
            .Produces<TokenResponse>();

        group.MapPost("/logout", async (LogoutRequest? request, ClaimsPrincipal user, AuthenticationService auth, CancellationToken ct) =>
                (await auth.LogoutAsync(user.GetUserId(), user.GetJwtId(), user.GetExpiry(), user.GetSessionId(), request?.RefreshToken, ct)).ToHttp())
            .Validate<LogoutRequest>()
            .RequireAuthorization()
            .WithSummary("End the current session (refresh-token family) and revoke the current access token.")
            .Produces(StatusCodes.Status204NoContent);

        group.MapPost("/logout-all", async (ClaimsPrincipal user, AuthenticationService auth, CancellationToken ct) =>
                (await auth.LogoutAllAsync(user.GetUserId(), ct)).ToHttp())
            .RequireAuthorization()
            .WithSummary("End every session of the user on every device.")
            .Produces(StatusCodes.Status204NoContent);

        group.MapPost("/forgot-password", async (EmailOnlyRequest request, AccountService accounts, CancellationToken ct) =>
                (await accounts.ForgotPasswordAsync(request, ct)).ToHttp(r => TypedResults.Accepted((string?)null, r)))
            .Validate<EmailOnlyRequest>()
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.ForgotPassword))
            .WithSummary("Email a password reset link. Always 202.")
            .Produces<MessageResponse>(StatusCodes.Status202Accepted);

        group.MapPost("/reset-password", async (ResetPasswordRequest request, AccountService accounts, CancellationToken ct) =>
                (await accounts.ResetPasswordAsync(request, ct)).ToHttp())
            .Validate<ResetPasswordRequest>()
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.ForgotPassword))
            .WithSummary("Set a new password with the reset token. Signs out every session.")
            .Produces<MessageResponse>();

        group.MapPost("/change-password", async (ChangePasswordRequest request, ClaimsPrincipal user, AccountService accounts, CancellationToken ct) =>
                (await accounts.ChangePasswordAsync(user.GetUserId(), request, ct)).ToHttp())
            .Validate<ChangePasswordRequest>()
            .RequireAuthorization()
            .WithSummary("Change the password of the signed-in user. Signs out every session.")
            .Produces<MessageResponse>();

        return app;
    }
}
