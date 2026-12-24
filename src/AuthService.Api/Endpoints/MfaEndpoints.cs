using System.Security.Claims;
using AuthService.Api.Http;
using AuthService.Api.Security;
using AuthService.Application.Dtos;
using AuthService.Application.Services;

namespace AuthService.Api.Endpoints;

public static class MfaEndpoints
{
    public static IEndpointRouteBuilder MapMfaEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/mfa").WithTags("MFA").RequireAuthorization();

        group.MapPost("/enroll", async (ClaimsPrincipal user, MfaService mfa, CancellationToken ct) =>
                (await mfa.BeginEnrollmentAsync(user.GetUserId(), ct)).ToHttp())
            .WithSummary("Start TOTP enrollment. Returns the secret and an otpauth:// URI to show as a QR code.")
            .Produces<MfaEnrollmentResponse>();

        group.MapPost("/enroll/verify", async (MfaCodeRequest request, ClaimsPrincipal user, MfaService mfa, CancellationToken ct) =>
                (await mfa.ConfirmEnrollmentAsync(user.GetUserId(), request.Code, ct)).ToHttp())
            .Validate<MfaCodeRequest>()
            .WithSummary("Confirm enrollment with a code from the app. Turns MFA on and returns recovery codes (shown once).")
            .Produces<RecoveryCodesResponse>();

        group.MapPost("/disable", async (MfaCodeRequest request, ClaimsPrincipal user, MfaService mfa, CancellationToken ct) =>
                (await mfa.DisableAsync(user.GetUserId(), request.Code, ct)).ToHttp())
            .Validate<MfaCodeRequest>()
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.Login))
            .WithSummary("Turn MFA off. Requires a current TOTP code; wrong codes count towards the account lockout.")
            .Produces(StatusCodes.Status204NoContent);

        group.MapPost("/recovery-codes", async (MfaCodeRequest request, ClaimsPrincipal user, MfaService mfa, CancellationToken ct) =>
                (await mfa.RegenerateRecoveryCodesAsync(user.GetUserId(), request.Code, ct)).ToHttp())
            .Validate<MfaCodeRequest>()
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.Login))
            .WithSummary("Replace all recovery codes. Requires a current TOTP code.")
            .Produces<RecoveryCodesResponse>();

        return app;
    }
}
