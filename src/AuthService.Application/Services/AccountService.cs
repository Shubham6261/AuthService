using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Dtos;
using AuthService.Application.Options;
using AuthService.Application.Security;
using AuthService.Domain.Auditing;
using AuthService.Domain.Tokens;
using AuthService.Domain.Users;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthService.Application.Services;

/// <summary>Registration, email verification and password management.</summary>
public sealed class AccountService(
    IUserRepository users,
    IRoleRepository roles,
    IOneTimeTokenRepository oneTimeTokens,
    IUnitOfWork unitOfWork,
    IPasswordHasher hasher,
    IPasswordPolicy passwordPolicy,
    IEmailSender email,
    AuthenticationService authentication,
    AuditTrail audit,
    TimeProvider time,
    IOptions<AccountOptions> accountOptions,
    ILogger<AccountService> logger)
{
    /// <summary>Same response whether or not the email was new, so registration cannot be used to probe for accounts.</summary>
    public const string RegisterAcceptedMessage =
        "If the email address can be registered, a verification link has been sent to it.";

    public const string GenericEmailSentMessage =
        "If an account exists for that email, a message has been sent to it.";

    private readonly AccountOptions _account = accountOptions.Value;

    private DateTime Now => time.GetUtcNow().UtcDateTime;

    public async Task<Result<MessageResponse>> RegisterAsync(RegisterRequest request, CancellationToken ct)
    {
        var existing = await users.FindByEmailAsync(request.Email, ct);
        if (existing is not null)
        {
            // Tell the real owner instead of telling the caller.
            await SendSafelyAsync(new EmailMessage(
                existing.Email,
                "Someone tried to register with your email",
                "Someone tried to create an account with this email address. If it was you, sign in or use 'forgot password'. Otherwise you can ignore this message."), ct);
            return new MessageResponse(RegisterAcceptedMessage);
        }

        var user = new User(request.Email, Now);
        user.SetPasswordHash(hasher.Hash(user, request.Password), Now);
        var defaultRole = await roles.FindByNameAsync(Roles.User, ct);
        if (defaultRole is not null)
        {
            user.AddRole(defaultRole, Now);
        }

        users.Add(user);
        var rawToken = CreateOneTimeToken(user, OneTimeTokenPurpose.EmailVerification, TimeSpan.FromHours(_account.EmailVerificationTokenLifetimeHours));
        audit.Record(AuditEvents.UserRegistered, user.Id);

        try
        {
            await unitOfWork.SaveChangesAsync(ct);
        }
        catch (UniqueConstraintException)
        {
            // Lost a race with a parallel registration for the same email. Same generic answer.
            return new MessageResponse(RegisterAcceptedMessage);
        }

        AuthTelemetry.Registrations.Add(1);
        await SendSafelyAsync(VerificationEmail(user.Email, rawToken), ct);
        return new MessageResponse(RegisterAcceptedMessage);
    }

    public async Task<Result<MessageResponse>> VerifyEmailAsync(VerifyEmailRequest request, CancellationToken ct)
    {
        var token = await oneTimeTokens.FindByHashAsync(SecureToken.Hash(request.Token), OneTimeTokenPurpose.EmailVerification, ct);
        if (token is null || !token.IsUsable(Now))
        {
            return Errors.InvalidOrExpiredToken;
        }

        var user = await users.FindByIdAsync(token.UserId, ct);
        if (user is null)
        {
            return Errors.InvalidOrExpiredToken;
        }

        token.Consume(Now);
        user.ConfirmEmail(Now);
        audit.Record(AuditEvents.EmailVerified, user.Id);
        await unitOfWork.SaveChangesAsync(ct);
        return new MessageResponse("Email address verified. You can now sign in.");
    }

    public async Task<Result<MessageResponse>> ResendVerificationAsync(EmailOnlyRequest request, CancellationToken ct)
    {
        var user = await users.FindByEmailAsync(request.Email, ct);
        if (user is not null && !user.EmailConfirmed)
        {
            await InvalidateOutstandingAsync(user.Id, OneTimeTokenPurpose.EmailVerification, ct);
            var rawToken = CreateOneTimeToken(user, OneTimeTokenPurpose.EmailVerification, TimeSpan.FromHours(_account.EmailVerificationTokenLifetimeHours));
            await unitOfWork.SaveChangesAsync(ct);
            await SendSafelyAsync(VerificationEmail(user.Email, rawToken), ct);
        }

        return new MessageResponse(GenericEmailSentMessage);
    }

    public async Task<Result<MessageResponse>> ForgotPasswordAsync(EmailOnlyRequest request, CancellationToken ct)
    {
        var user = await users.FindByEmailAsync(request.Email, ct);
        if (user is not null && !user.IsDisabled)
        {
            // Only the newest link works.
            await InvalidateOutstandingAsync(user.Id, OneTimeTokenPurpose.PasswordReset, ct);
            var rawToken = CreateOneTimeToken(user, OneTimeTokenPurpose.PasswordReset, TimeSpan.FromMinutes(_account.PasswordResetTokenLifetimeMinutes));
            audit.Record(AuditEvents.PasswordResetRequested, user.Id);
            await unitOfWork.SaveChangesAsync(ct);

            var link = $"{_account.FrontendBaseUrl.TrimEnd('/')}/reset-password?token={Uri.EscapeDataString(rawToken)}";
            await SendSafelyAsync(new EmailMessage(
                user.Email,
                "Reset your password",
                $"Use this link to choose a new password. It expires in {_account.PasswordResetTokenLifetimeMinutes} minutes and works once:\n\n{link}\n\nIf you did not ask for this, ignore this email."), ct);
        }

        return new MessageResponse(GenericEmailSentMessage);
    }

    /// <summary>Sets a new password from a reset link. Every session of the user is revoked.</summary>
    public async Task<Result<MessageResponse>> ResetPasswordAsync(ResetPasswordRequest request, CancellationToken ct)
    {
        var token = await oneTimeTokens.FindByHashAsync(SecureToken.Hash(request.Token), OneTimeTokenPurpose.PasswordReset, ct);
        if (token is null || !token.IsUsable(Now))
        {
            return Errors.InvalidOrExpiredToken;
        }

        var user = await users.FindByIdAsync(token.UserId, ct);
        if (user is null || user.IsDisabled)
        {
            return Errors.InvalidOrExpiredToken;
        }

        var problems = passwordPolicy.Validate(request.NewPassword, user.Email);
        if (problems.Count > 0)
        {
            return Errors.WeakPassword(problems);
        }

        token.Consume(Now);
        user.SetPasswordHash(hasher.Hash(user, request.NewPassword), Now);
        user.ResetLockout(Now);

        // Receiving the email proves the user owns the address.
        user.ConfirmEmail(Now);
        await authentication.RevokeAllSessionsAsync(user, RevocationReasons.PasswordReset, ct);
        audit.Record(AuditEvents.PasswordReset, user.Id);
        await unitOfWork.SaveChangesAsync(ct);

        await SendSafelyAsync(PasswordChangedEmail(user.Email), ct);
        return new MessageResponse("Password has been reset. Sign in with the new password.");
    }

    /// <summary>Changes the password of a signed-in user. All sessions (including the current one) are ended.</summary>
    public async Task<Result<MessageResponse>> ChangePasswordAsync(Guid userId, ChangePasswordRequest request, CancellationToken ct)
    {
        var user = await users.FindByIdAsync(userId, ct);
        if (user is null)
        {
            return Errors.UserNotFound;
        }

        if (user.PasswordHash is null)
        {
            return Errors.PasswordNotSet;
        }

        if (hasher.Verify(user, user.PasswordHash, request.CurrentPassword) == PasswordCheck.Failed)
        {
            return Errors.CurrentPasswordIncorrect;
        }

        var problems = passwordPolicy.Validate(request.NewPassword, user.Email);
        if (problems.Count > 0)
        {
            return Errors.WeakPassword(problems);
        }

        user.SetPasswordHash(hasher.Hash(user, request.NewPassword), Now);
        await authentication.RevokeAllSessionsAsync(user, RevocationReasons.PasswordChanged, ct);
        audit.Record(AuditEvents.PasswordChanged, user.Id);
        await unitOfWork.SaveChangesAsync(ct);

        await SendSafelyAsync(PasswordChangedEmail(user.Email), ct);
        return new MessageResponse("Password changed. All sessions were signed out; sign in again.");
    }

    private string CreateOneTimeToken(User user, OneTimeTokenPurpose purpose, TimeSpan lifetime)
    {
        var raw = SecureToken.Generate();
        oneTimeTokens.Add(OneTimeToken.Create(user.Id, purpose, SecureToken.Hash(raw), Now, lifetime));
        return raw;
    }

    private async Task InvalidateOutstandingAsync(Guid userId, OneTimeTokenPurpose purpose, CancellationToken ct)
    {
        foreach (var old in await oneTimeTokens.GetUsableAsync(userId, purpose, Now, ct))
        {
            old.Consume(Now);
        }
    }

    private EmailMessage VerificationEmail(string to, string rawToken)
    {
        var link = $"{_account.FrontendBaseUrl.TrimEnd('/')}/verify-email?token={Uri.EscapeDataString(rawToken)}";
        return new EmailMessage(
            to,
            "Verify your email address",
            $"Welcome! Confirm your email address by opening this link (valid for {_account.EmailVerificationTokenLifetimeHours} hours):\n\n{link}");
    }

    private static EmailMessage PasswordChangedEmail(string to) =>
        new(to, "Your password was changed", "The password for your account was just changed and all devices were signed out. If this was not you, reset your password immediately.");

    /// <summary>Email problems must not break the flow (or reveal anything); they are logged and can be retried.</summary>
    private async Task SendSafelyAsync(EmailMessage message, CancellationToken ct)
    {
        try
        {
            await email.SendAsync(message, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Failed to send email '{Subject}'", message.Subject);
        }
    }
}
