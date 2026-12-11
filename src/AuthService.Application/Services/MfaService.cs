using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Dtos;
using AuthService.Application.Options;
using AuthService.Application.Security;
using AuthService.Domain.Auditing;
using AuthService.Domain.Tokens;
using AuthService.Domain.Users;
using Microsoft.Extensions.Options;

namespace AuthService.Application.Services;

/// <summary>TOTP (RFC 6238) multi-factor authentication: enroll, confirm, disable, recovery codes.</summary>
public sealed class MfaService(
    IUserRepository users,
    IRecoveryCodeRepository recoveryCodes,
    IUnitOfWork unitOfWork,
    ITotpService totp,
    ISecretProtector protector,
    AuditTrail audit,
    TimeProvider time,
    IOptions<AccountOptions> accountOptions)
{
    private readonly AccountOptions _account = accountOptions.Value;

    private DateTime Now => time.GetUtcNow().UtcDateTime;

    /// <summary>Step 1: create a secret. The user scans the otpauth:// URI (QR code) with an authenticator app.</summary>
    public async Task<Result<MfaEnrollmentResponse>> BeginEnrollmentAsync(Guid userId, CancellationToken ct)
    {
        var user = await users.FindByIdAsync(userId, ct);
        if (user is null)
        {
            return Errors.UserNotFound;
        }

        if (user.MfaEnabled)
        {
            return Errors.MfaAlreadyEnabled;
        }

        var secret = totp.GenerateSecret();
        user.BeginMfaEnrollment(protector.Protect(secret), Now);
        await unitOfWork.SaveChangesAsync(ct);
        return new MfaEnrollmentResponse(secret, totp.BuildProvisioningUri(secret, user.Email));
    }

    /// <summary>Step 2: the user proves the app works by sending a code. MFA turns on and recovery codes are returned once.</summary>
    public async Task<Result<RecoveryCodesResponse>> ConfirmEnrollmentAsync(Guid userId, string code, CancellationToken ct)
    {
        var user = await users.FindByIdAsync(userId, ct);
        if (user is null)
        {
            return Errors.UserNotFound;
        }

        if (user.MfaEnabled)
        {
            return Errors.MfaAlreadyEnabled;
        }

        if (user.PendingMfaSecretProtected is null)
        {
            return Errors.MfaEnrollmentNotStarted;
        }

        if (!totp.VerifyCode(protector.Unprotect(user.PendingMfaSecretProtected), code, out var step))
        {
            return Errors.InvalidMfaCode;
        }

        user.CompleteMfaEnrollment(step, Now);
        var codes = await ReplaceRecoveryCodesAsync(user, ct);
        audit.Record(AuditEvents.MfaEnabled, user.Id);
        await unitOfWork.SaveChangesAsync(ct);
        return new RecoveryCodesResponse(codes);
    }

    public async Task<Result> DisableAsync(Guid userId, string code, CancellationToken ct)
    {
        var (user, error) = await LoadWithValidCodeAsync(userId, code, ct);
        if (error is not null)
        {
            return error;
        }

        user!.DisableMfa(Now);
        await recoveryCodes.DeleteAllAsync(user.Id, ct);
        audit.Record(AuditEvents.MfaDisabled, user.Id);
        await unitOfWork.SaveChangesAsync(ct);
        return Result.Success();
    }

    public async Task<Result<RecoveryCodesResponse>> RegenerateRecoveryCodesAsync(Guid userId, string code, CancellationToken ct)
    {
        var (user, error) = await LoadWithValidCodeAsync(userId, code, ct);
        if (error is not null)
        {
            return error;
        }

        var codes = await ReplaceRecoveryCodesAsync(user!, ct);
        audit.Record(AuditEvents.RecoveryCodesRegenerated, user!.Id);
        await unitOfWork.SaveChangesAsync(ct);
        return new RecoveryCodesResponse(codes);
    }

    private async Task<(User? User, Error? Error)> LoadWithValidCodeAsync(Guid userId, string code, CancellationToken ct)
    {
        var user = await users.FindByIdAsync(userId, ct);
        if (user is null)
        {
            return (null, Errors.UserNotFound);
        }

        if (!user.MfaEnabled || user.MfaSecretProtected is null)
        {
            return (null, Errors.MfaNotEnabled);
        }

        var ok = totp.VerifyCode(protector.Unprotect(user.MfaSecretProtected), code, out var step) && user.TryUseTotpTimeStep(step, Now);
        return ok ? (user, null) : (null, Errors.InvalidMfaCode);
    }

    private async Task<IReadOnlyList<string>> ReplaceRecoveryCodesAsync(User user, CancellationToken ct)
    {
        await recoveryCodes.DeleteAllAsync(user.Id, ct);
        var codes = RecoveryCodes.Generate(_account.RecoveryCodeCount);
        recoveryCodes.AddRange(codes.Select(c => new RecoveryCode(user.Id, RecoveryCodes.Hash(c), Now)));
        return codes;
    }
}
