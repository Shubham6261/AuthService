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

/// <summary>Sign-in, MFA challenge, refresh-token rotation and logout.</summary>
public sealed class AuthenticationService(
    IUserRepository users,
    IRefreshTokenRepository refreshTokens,
    IOneTimeTokenRepository oneTimeTokens,
    IRecoveryCodeRepository recoveryCodes,
    IUnitOfWork unitOfWork,
    IPasswordHasher hasher,
    ITotpService totp,
    ISecretProtector protector,
    ITokenRevocationStore revocations,
    SessionIssuer sessions,
    AuditTrail audit,
    TimeProvider time,
    IOptions<AccountOptions> accountOptions,
    IOptions<LockoutOptions> lockoutOptions,
    ILogger<AuthenticationService> logger)
{
    private readonly AccountOptions _account = accountOptions.Value;
    private readonly LockoutPolicy _lockout = new(
        lockoutOptions.Value.MaxFailedAttempts,
        TimeSpan.FromSeconds(lockoutOptions.Value.BaseLockoutSeconds),
        TimeSpan.FromMinutes(lockoutOptions.Value.MaxLockoutMinutes));

    private DateTime Now => time.GetUtcNow().UtcDateTime;

    public async Task<Result<LoginOutcome>> LoginAsync(LoginRequest request, CancellationToken ct)
    {
        using var activity = AuthTelemetry.ActivitySource.StartActivity("auth.login");
        var user = await users.FindByEmailAsync(request.Email, ct);

        // Unknown email, locked, disabled or password-less accounts all get the SAME answer and roughly the
        // same response time, so the endpoint cannot be used to find out which emails are registered.
        if (user is null || user.IsDisabled || user.IsLockedOut(Now) || user.PasswordHash is null)
        {
            hasher.SimulateVerification(request.Password);
            audit.Record(AuditEvents.LoginFailed, user?.Id, request.Email, Reason(user));
            await unitOfWork.SaveChangesAsync(ct);
            AuthTelemetry.LoginsFailed.Add(1);
            return Errors.InvalidCredentials;
        }

        var check = hasher.Verify(user, user.PasswordHash, request.Password);
        if (check == PasswordCheck.Failed)
        {
            await RegisterFailureAsync(user, AuditEvents.LoginFailed, "bad_password", ct);
            return Errors.InvalidCredentials;
        }

        if (check == PasswordCheck.SuccessRehashNeeded)
        {
            user.UpgradePasswordHash(hasher.Hash(user, request.Password), Now);
        }

        if (_account.RequireConfirmedEmail && !user.EmailConfirmed)
        {
            await unitOfWork.SaveChangesAsync(ct);
            return Errors.EmailNotVerified;
        }

        if (user.MfaEnabled)
        {
            var rawChallenge = SecureToken.Generate();
            var lifetime = TimeSpan.FromMinutes(_account.MfaChallengeLifetimeMinutes);
            oneTimeTokens.Add(OneTimeToken.Create(user.Id, OneTimeTokenPurpose.MfaChallenge, SecureToken.Hash(rawChallenge), Now, lifetime));
            await unitOfWork.SaveChangesAsync(ct);
            return new LoginOutcome(null, new MfaChallengeResponse(true, rawChallenge, (int)lifetime.TotalSeconds));
        }

        return new LoginOutcome(await CompleteSignInAsync(user, AuthMethods.Password, ct), null);
    }

    public async Task<Result<TokenResponse>> CompleteMfaLoginAsync(MfaLoginRequest request, CancellationToken ct)
    {
        var challenge = await oneTimeTokens.FindByHashAsync(SecureToken.Hash(request.MfaToken), OneTimeTokenPurpose.MfaChallenge, ct);
        if (challenge is null || !challenge.IsUsable(Now))
        {
            return Errors.InvalidMfaChallenge;
        }

        var user = await users.FindByIdAsync(challenge.UserId, ct);
        if (user is null || user.IsDisabled || !user.MfaEnabled || user.IsLockedOut(Now))
        {
            challenge.Consume(Now);
            await unitOfWork.SaveChangesAsync(ct);
            return Errors.InvalidMfaChallenge;
        }

        var verified = !string.IsNullOrWhiteSpace(request.Code)
            ? VerifyTotp(user, request.Code)
            : await TryUseRecoveryCodeAsync(user, request.RecoveryCode!, ct);

        if (!verified)
        {
            var locked = await RegisterFailureAsync(user, AuditEvents.MfaChallengeFailed, "bad_mfa_code", ct);
            if (locked)
            {
                challenge.Consume(Now);
                await unitOfWork.SaveChangesAsync(ct);
            }

            return Errors.InvalidMfaCode;
        }

        challenge.Consume(Now);
        return await CompleteSignInAsync(user, AuthMethods.Mfa, ct);
    }

    /// <summary>
    /// Refresh-token rotation. A valid token is consumed and replaced by a new one in the same family.
    /// If a token that was ALREADY consumed comes back, someone kept a copy of it (theft or replay), so the
    /// whole family (session) is revoked for both the attacker and the legitimate user.
    /// </summary>
    public async Task<Result<TokenResponse>> RefreshAsync(string rawRefreshToken, CancellationToken ct)
    {
        using var activity = AuthTelemetry.ActivitySource.StartActivity("auth.refresh");
        var token = await refreshTokens.FindByHashAsync(SecureToken.Hash(rawRefreshToken), ct);
        if (token is null)
        {
            return Errors.InvalidGrant;
        }

        if (token.IsConsumed)
        {
            logger.LogWarning("Refresh token reuse detected for user {UserId}, family {FamilyId}. Revoking the family.", token.UserId, token.FamilyId);
            await RevokeFamilyAsync(token.FamilyId, RevocationReasons.ReuseDetected, ct);
            audit.Record(AuditEvents.RefreshTokenReuseDetected, token.UserId, details: $"family={token.FamilyId}");
            await unitOfWork.SaveChangesAsync(ct);
            AuthTelemetry.RefreshReuseDetected.Add(1);
            return Errors.InvalidGrant;
        }

        if (token.IsRevoked || token.IsExpired(Now))
        {
            return Errors.InvalidGrant;
        }

        var user = await users.FindByIdAsync(token.UserId, ct);
        if (user is null || user.IsDisabled)
        {
            await RevokeFamilyAsync(token.FamilyId, RevocationReasons.AdminAction, ct);
            await unitOfWork.SaveChangesAsync(ct);
            return Errors.InvalidGrant;
        }

        var (response, next) = await sessions.IssueAsync(user, token.AuthMethod, token, ct);
        token.MarkConsumed(next.Id, Now);

        try
        {
            await unitOfWork.SaveChangesAsync(ct);
        }
        catch (ConcurrencyConflictException)
        {
            // Another request rotated this token at the same moment (e.g. two browser tabs). One of them wins;
            // the loser gets invalid_grant. We do not treat this as theft, so the family stays alive.
            return Errors.InvalidGrant;
        }

        return response;
    }

    /// <summary>Ends one session: revokes its refresh-token family and denylists the current access token.</summary>
    public async Task<Result> LogoutAsync(Guid userId, string? jwtId, DateTime? accessTokenExpiresUtc, Guid? sessionId, string? rawRefreshToken, CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(rawRefreshToken))
        {
            var token = await refreshTokens.FindByHashAsync(SecureToken.Hash(rawRefreshToken), ct);
            if (token is not null && token.UserId == userId)
            {
                await RevokeFamilyAsync(token.FamilyId, RevocationReasons.Logout, ct);
            }
        }

        if (sessionId is { } sid)
        {
            await RevokeFamilyAsync(sid, RevocationReasons.Logout, ct);
        }

        if (jwtId is not null && accessTokenExpiresUtc is { } exp)
        {
            await revocations.RevokeAccessTokenAsync(jwtId, exp, ct);
        }

        audit.Record(AuditEvents.Logout, userId);
        await unitOfWork.SaveChangesAsync(ct);
        return Result.Success();
    }

    /// <summary>Ends every session of the user on every device.</summary>
    public async Task<Result> LogoutAllAsync(Guid userId, CancellationToken ct)
    {
        var user = await users.FindByIdAsync(userId, ct);
        if (user is null)
        {
            return Errors.UserNotFound;
        }

        await RevokeAllSessionsAsync(user, RevocationReasons.LogoutAll, ct);
        audit.Record(AuditEvents.LogoutAll, userId);
        await unitOfWork.SaveChangesAsync(ct);
        return Result.Success();
    }

    /// <summary>The user's signed-in sessions (devices), newest activity first. The caller's own session is flagged.</summary>
    public async Task<IReadOnlyList<SessionResponse>> ListSessionsAsync(Guid userId, Guid? currentSessionId, CancellationToken ct)
    {
        var active = await refreshTokens.GetActiveSessionsAsync(userId, Now, ct);
        return active
            .GroupBy(t => t.FamilyId)
            .Select(family => family.MaxBy(t => t.CreatedAtUtc)!)
            .OrderByDescending(t => t.CreatedAtUtc)
            .Select(t => new SessionResponse(
                t.FamilyId,
                t.AuthMethod,
                t.SessionStartedAtUtc,
                t.CreatedAtUtc,
                t.ExpiresAtUtc,
                t.CreatedByIp,
                t.UserAgent,
                t.FamilyId == currentSessionId))
            .ToList();
    }

    /// <summary>
    /// Signs out one session of the user ("log out that device"): its refresh tokens are revoked and its access
    /// tokens are denylisted by sid. Another user's session id gives 404, so ids cannot be probed.
    /// </summary>
    public async Task<Result> RevokeSessionAsync(Guid userId, Guid sessionId, CancellationToken ct)
    {
        var members = await refreshTokens.GetActiveByFamilyAsync(sessionId, Now, ct);
        if (members.Count == 0 || members.Any(t => t.UserId != userId))
        {
            return Errors.SessionNotFound;
        }

        await RevokeFamilyAsync(sessionId, RevocationReasons.Logout, ct);
        audit.Record(AuditEvents.SessionRevoked, userId, details: $"session={sessionId}");
        await unitOfWork.SaveChangesAsync(ct);
        return Result.Success();
    }

    /// <summary>Issues tokens for an already-authenticated user (used by the external-login code exchange).</summary>
    public Task<TokenResponse> SignInExternalAsync(User user, string provider, CancellationToken ct) =>
        CompleteSignInAsync(user, AuthMethods.ExternalPrefix + provider, ct);

    /// <summary>
    /// Revokes every refresh token and rotates the security stamp. The new stamp is published to the shared cache,
    /// so access tokens that carry the old stamp are rejected right away on every instance.
    /// </summary>
    internal async Task RevokeAllSessionsAsync(User user, string reason, CancellationToken ct)
    {
        foreach (var token in await refreshTokens.GetActiveByUserAsync(user.Id, Now, ct))
        {
            token.Revoke(reason, Now);
        }

        user.RotateSecurityStamp(Now);
        await revocations.PublishSecurityStampAsync(user.Id, user.SecurityStamp, ct);
    }

    private async Task<TokenResponse> CompleteSignInAsync(User user, string authMethod, CancellationToken ct)
    {
        user.RegisterSuccessfulLogin(Now);
        var (response, _) = await sessions.IssueAsync(user, authMethod, null, ct);
        audit.Record(AuditEvents.LoginSucceeded, user.Id, details: $"method={authMethod}");
        await unitOfWork.SaveChangesAsync(ct);
        AuthTelemetry.LoginsSucceeded.Add(1, new KeyValuePair<string, object?>("method", authMethod));
        return response;
    }

    private async Task<bool> RegisterFailureAsync(User user, string eventType, string reason, CancellationToken ct)
    {
        var lockedNow = user.RegisterFailedLogin(Now, _lockout);
        audit.Record(eventType, user.Id, details: reason);
        AuthTelemetry.LoginsFailed.Add(1);
        if (lockedNow)
        {
            audit.Record(AuditEvents.AccountLocked, user.Id, details: $"until={user.LockoutEndUtc:O}");
            AuthTelemetry.Lockouts.Add(1);
            logger.LogWarning("User {UserId} locked out until {LockoutEnd}", user.Id, user.LockoutEndUtc);
        }

        await unitOfWork.SaveChangesAsync(ct);
        return lockedNow;
    }

    private bool VerifyTotp(User user, string code)
    {
        var secret = protector.Unprotect(user.MfaSecretProtected!);
        return totp.VerifyCode(secret, code, out var step) && user.TryUseTotpTimeStep(step, Now);
    }

    private async Task<bool> TryUseRecoveryCodeAsync(User user, string code, CancellationToken ct)
    {
        var hash = RecoveryCodes.Hash(code);
        var match = (await recoveryCodes.GetUnusedAsync(user.Id, ct)).FirstOrDefault(c => SecureToken.FixedTimeEquals(c.CodeHash, hash));
        if (match is null)
        {
            return false;
        }

        match.MarkUsed(Now);
        audit.Record(AuditEvents.RecoveryCodeUsed, user.Id);
        return true;
    }

    private async Task RevokeFamilyAsync(Guid familyId, string reason, CancellationToken ct)
    {
        foreach (var member in await refreshTokens.GetActiveByFamilyAsync(familyId, Now, ct))
        {
            member.Revoke(reason, Now);
        }

        // Access tokens of this session carry sid = familyId; deny them too.
        await revocations.RevokeSessionAsync(familyId, ct);
    }

    private string Reason(User? user) => user switch
    {
        null => "unknown_email",
        { IsDisabled: true } => "disabled",
        { PasswordHash: null } => "no_password",
        _ when user.IsLockedOut(Now) => "locked_out",
        _ => "unknown",
    };
}
