using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Dtos;
using AuthService.Application.Services;
using AuthService.Domain.Auditing;
using AuthService.Infrastructure.Persistence;
using AuthService.UnitTests.Support;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OtpNet;

namespace AuthService.UnitTests.Services;

public class MfaServiceTests : IAsyncLifetime
{
    private TestHost _host = null!;

    public async Task InitializeAsync() => _host = await TestHost.CreateAsync();

    public async Task DisposeAsync() => await _host.DisposeAsync();

    private string Code(string secret) => new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(_host.Time.GetUtcNow().UtcDateTime);

    private Task<T> Mfa<T>(Func<MfaService, Task<T>> action) => _host.InScopeAsync(sp => action(sp.GetRequiredService<MfaService>()));

    private Task<T> Auth<T>(Func<AuthenticationService, Task<T>> action) => _host.InScopeAsync(sp => action(sp.GetRequiredService<AuthenticationService>()));

    private async Task<(Guid UserId, string Secret, IReadOnlyList<string> RecoveryCodes)> EnrolledUserAsync(string email)
    {
        var user = await _host.CreateUserAsync(email, Passwords.Strong);
        var enrollment = (await Mfa(m => m.BeginEnrollmentAsync(user.Id, default))).Value;
        var codes = (await Mfa(m => m.ConfirmEnrollmentAsync(user.Id, Code(enrollment.Secret), default))).Value;
        _host.Time.Advance(TimeSpan.FromSeconds(30));
        return (user.Id, enrollment.Secret, codes.RecoveryCodes);
    }

    [Fact]
    public async Task Enrollment_requires_a_valid_code_and_returns_recovery_codes()
    {
        var user = await _host.CreateUserAsync("enroll@test.com", Passwords.Strong);

        var enrollment = await Mfa(m => m.BeginEnrollmentAsync(user.Id, default));
        enrollment.Value.OtpAuthUri.ShouldStartWith("otpauth://totp/");
        (await Mfa(m => m.ConfirmEnrollmentAsync(user.Id, "000000", default))).Error.ShouldBe(Errors.InvalidMfaCode);

        var confirmed = await Mfa(m => m.ConfirmEnrollmentAsync(user.Id, Code(enrollment.Value.Secret), default));

        confirmed.Value.RecoveryCodes.Count.ShouldBe(10);
        (await Mfa(m => m.BeginEnrollmentAsync(user.Id, default))).Error.ShouldBe(Errors.MfaAlreadyEnabled);
    }

    [Fact]
    public async Task Confirm_without_starting_fails()
    {
        var user = await _host.CreateUserAsync("nostart@test.com", Passwords.Strong);
        (await Mfa(m => m.ConfirmEnrollmentAsync(user.Id, "123456", default))).Error.ShouldBe(Errors.MfaEnrollmentNotStarted);
    }

    [Fact]
    public async Task Secret_is_stored_encrypted()
    {
        var (userId, secret, _) = await EnrolledUserAsync("enc@test.com");
        var user = await _host.InScopeAsync(sp => sp.GetRequiredService<IUserRepository>().FindByIdAsync(userId, default));
        user!.MfaSecretProtected.ShouldNotBeNull();
        user.MfaSecretProtected.ShouldNotContain(secret);
    }

    [Fact]
    public async Task Login_with_mfa_needs_a_second_step()
    {
        var (_, secret, _) = await EnrolledUserAsync("two-step@test.com");

        var first = await Auth(a => a.LoginAsync(new LoginRequest("two-step@test.com", Passwords.Strong), default));
        first.Value.Tokens.ShouldBeNull();
        first.Value.Mfa!.MfaRequired.ShouldBeTrue();

        var second = await Auth(a => a.CompleteMfaLoginAsync(new MfaLoginRequest(first.Value.Mfa.MfaToken, Code(secret), null), default));
        second.IsSuccess.ShouldBeTrue();

        // The challenge is single use.
        _host.Time.Advance(TimeSpan.FromSeconds(30));
        var again = await Auth(a => a.CompleteMfaLoginAsync(new MfaLoginRequest(first.Value.Mfa.MfaToken, Code(secret), null), default));
        again.Error.ShouldBe(Errors.InvalidMfaChallenge);
    }

    [Fact]
    public async Task Same_totp_code_cannot_be_replayed()
    {
        var (_, secret, _) = await EnrolledUserAsync("replay@test.com");
        var code = Code(secret);

        var c1 = (await Auth(a => a.LoginAsync(new LoginRequest("replay@test.com", Passwords.Strong), default))).Value.Mfa!.MfaToken;
        (await Auth(a => a.CompleteMfaLoginAsync(new MfaLoginRequest(c1, code, null), default))).IsSuccess.ShouldBeTrue();

        var c2 = (await Auth(a => a.LoginAsync(new LoginRequest("replay@test.com", Passwords.Strong), default))).Value.Mfa!.MfaToken;
        (await Auth(a => a.CompleteMfaLoginAsync(new MfaLoginRequest(c2, code, null), default))).Error.ShouldBe(Errors.InvalidMfaCode);
    }

    [Fact]
    public async Task Recovery_code_works_exactly_once()
    {
        var (_, _, recovery) = await EnrolledUserAsync("recovery@test.com");

        var c1 = (await Auth(a => a.LoginAsync(new LoginRequest("recovery@test.com", Passwords.Strong), default))).Value.Mfa!.MfaToken;
        (await Auth(a => a.CompleteMfaLoginAsync(new MfaLoginRequest(c1, null, recovery[0].ToUpperInvariant()), default))).IsSuccess.ShouldBeTrue();

        var c2 = (await Auth(a => a.LoginAsync(new LoginRequest("recovery@test.com", Passwords.Strong), default))).Value.Mfa!.MfaToken;
        (await Auth(a => a.CompleteMfaLoginAsync(new MfaLoginRequest(c2, null, recovery[0]), default))).Error.ShouldBe(Errors.InvalidMfaCode);
    }

    [Fact]
    public async Task Expired_challenge_is_rejected()
    {
        var (_, secret, _) = await EnrolledUserAsync("slow@test.com");
        var challenge = (await Auth(a => a.LoginAsync(new LoginRequest("slow@test.com", Passwords.Strong), default))).Value.Mfa!.MfaToken;

        _host.Time.Advance(TimeSpan.FromMinutes(6));

        (await Auth(a => a.CompleteMfaLoginAsync(new MfaLoginRequest(challenge, Code(secret), null), default))).Error.ShouldBe(Errors.InvalidMfaChallenge);
    }

    [Fact]
    public async Task Wrong_mfa_codes_count_towards_lockout()
    {
        await EnrolledUserAsync("brute@test.com");
        var challenge = (await Auth(a => a.LoginAsync(new LoginRequest("brute@test.com", Passwords.Strong), default))).Value.Mfa!.MfaToken;

        for (var i = 0; i < 3; i++)
        {
            await Auth(a => a.CompleteMfaLoginAsync(new MfaLoginRequest(challenge, "000000", null), default));
        }

        (await Auth(a => a.LoginAsync(new LoginRequest("brute@test.com", Passwords.Strong), default))).Error.ShouldBe(Errors.InvalidCredentials);
    }

    [Fact]
    public async Task Disable_and_regenerate_require_a_valid_code()
    {
        var (userId, secret, oldCodes) = await EnrolledUserAsync("disable@test.com");

        (await Mfa(m => m.RegenerateRecoveryCodesAsync(userId, "000000", default))).Error.ShouldBe(Errors.InvalidMfaCode);
        var regenerated = await Mfa(m => m.RegenerateRecoveryCodesAsync(userId, Code(secret), default));
        regenerated.Value.RecoveryCodes.ShouldNotContain(oldCodes[0]);

        _host.Time.Advance(TimeSpan.FromSeconds(30));
        (await Mfa(m => m.DisableAsync(userId, "000000", default))).Error.ShouldBe(Errors.InvalidMfaCode);
        (await Mfa(m => m.DisableAsync(userId, Code(secret), default))).IsSuccess.ShouldBeTrue();
        (await Mfa(m => m.DisableAsync(userId, Code(secret), default))).Error.ShouldBe(Errors.MfaNotEnabled);

        var login = await Auth(a => a.LoginAsync(new LoginRequest("disable@test.com", Passwords.Strong), default));
        login.Value.Tokens.ShouldNotBeNull();
    }

    [Fact]
    public async Task Wrong_step_up_codes_lock_the_account_so_mfa_cannot_be_brute_forced_off()
    {
        var (userId, secret, _) = await EnrolledUserAsync("stepup@test.com");

        // Lockout:MaxFailedAttempts is 3 in the test host.
        (await Mfa(m => m.DisableAsync(userId, "000000", default))).Error.ShouldBe(Errors.InvalidMfaCode);
        (await Mfa(m => m.RegenerateRecoveryCodesAsync(userId, "000000", default))).Error.ShouldBe(Errors.InvalidMfaCode);
        (await Mfa(m => m.DisableAsync(userId, "000000", default))).Error.ShouldBe(Errors.MfaTemporarilyLocked);

        // While locked, even the correct code is refused, and the password login is blocked too.
        (await Mfa(m => m.DisableAsync(userId, Code(secret), default))).Error.ShouldBe(Errors.MfaTemporarilyLocked);
        (await Auth(a => a.LoginAsync(new LoginRequest("stepup@test.com", Passwords.Strong), default))).Error.ShouldBe(Errors.InvalidCredentials);

        var events = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().AuditLogs.AsNoTracking()
            .Where(a => a.UserId == userId).Select(a => a.EventType).ToListAsync());
        events.Count(e => e == AuditEvents.MfaStepUpFailed).ShouldBe(3);
        events.ShouldContain(AuditEvents.AccountLocked);

        // After the cooldown the right code works again and MFA stays on until then.
        _host.Time.Advance(TimeSpan.FromSeconds(61));
        (await Mfa(m => m.DisableAsync(userId, Code(secret), default))).IsSuccess.ShouldBeTrue();
    }
}
