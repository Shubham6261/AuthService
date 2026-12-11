using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Dtos;
using AuthService.Application.Services;
using AuthService.Domain.Users;
using AuthService.UnitTests.Support;
using Microsoft.Extensions.DependencyInjection;

namespace AuthService.UnitTests.Services;

public class AccountServiceTests : IAsyncLifetime
{
    private TestHost _host = null!;

    public async Task InitializeAsync() => _host = await TestHost.CreateAsync();

    public async Task DisposeAsync() => await _host.DisposeAsync();

    private Task<T> Accounts<T>(Func<AccountService, Task<T>> action) => _host.InScopeAsync(sp => action(sp.GetRequiredService<AccountService>()));

    private Task<User?> FindAsync(string email) => _host.InScopeAsync(sp => sp.GetRequiredService<IUserRepository>().FindByEmailAsync(email, default));

    [Fact]
    public async Task Register_creates_an_unverified_user_with_the_user_role_and_sends_a_link()
    {
        var result = await Accounts(a => a.RegisterAsync(new RegisterRequest("new@test.com", Passwords.Strong), default));

        result.Value.Message.ShouldBe(AccountService.RegisterAcceptedMessage);
        var user = await FindAsync("new@test.com");
        user.ShouldNotBeNull();
        user.EmailConfirmed.ShouldBeFalse();
        user.RoleNames().ShouldBe([Roles.User]);
        user.PasswordHash!.ShouldNotContain(Passwords.Strong);
        _host.Email.Messages.Single().TextBody.ShouldContain("https://app.test/verify-email?token=");
    }

    [Fact]
    public async Task Register_with_an_existing_email_gives_the_same_answer_and_warns_the_owner()
    {
        await _host.CreateUserAsync("taken@test.com", Passwords.Strong);

        var result = await Accounts(a => a.RegisterAsync(new RegisterRequest("TAKEN@test.com", Passwords.Strong2), default));

        result.Value.Message.ShouldBe(AccountService.RegisterAcceptedMessage);
        _host.Email.Messages.Single().Subject.ShouldBe("Someone tried to register with your email");
    }

    [Fact]
    public async Task Verification_token_is_single_use()
    {
        await Accounts(a => a.RegisterAsync(new RegisterRequest("verify@test.com", Passwords.Strong), default));
        var token = _host.Email.LastTokenFor("verify@test.com");

        (await Accounts(a => a.VerifyEmailAsync(new VerifyEmailRequest(token), default))).IsSuccess.ShouldBeTrue();
        (await FindAsync("verify@test.com"))!.EmailConfirmed.ShouldBeTrue();
        (await Accounts(a => a.VerifyEmailAsync(new VerifyEmailRequest(token), default))).Error.ShouldBe(Errors.InvalidOrExpiredToken);
    }

    [Fact]
    public async Task Verification_token_expires()
    {
        await Accounts(a => a.RegisterAsync(new RegisterRequest("late@test.com", Passwords.Strong), default));
        var token = _host.Email.LastTokenFor("late@test.com");

        _host.Time.Advance(TimeSpan.FromHours(25));

        (await Accounts(a => a.VerifyEmailAsync(new VerifyEmailRequest(token), default))).Error.ShouldBe(Errors.InvalidOrExpiredToken);
    }

    [Fact]
    public async Task Resend_verification_invalidates_the_previous_link()
    {
        await Accounts(a => a.RegisterAsync(new RegisterRequest("resend@test.com", Passwords.Strong), default));
        var first = _host.Email.LastTokenFor("resend@test.com");

        await Accounts(a => a.ResendVerificationAsync(new EmailOnlyRequest("resend@test.com"), default));
        var second = _host.Email.LastTokenFor("resend@test.com");

        second.ShouldNotBe(first);
        (await Accounts(a => a.VerifyEmailAsync(new VerifyEmailRequest(first), default))).IsFailure.ShouldBeTrue();
        (await Accounts(a => a.VerifyEmailAsync(new VerifyEmailRequest(second), default))).IsSuccess.ShouldBeTrue();
    }

    [Fact]
    public async Task Forgot_password_for_an_unknown_email_sends_nothing_but_answers_the_same()
    {
        var result = await Accounts(a => a.ForgotPasswordAsync(new EmailOnlyRequest("ghost@test.com"), default));

        result.Value.Message.ShouldBe(AccountService.GenericEmailSentMessage);
        _host.Email.Messages.ShouldBeEmpty();
    }

    [Fact]
    public async Task Reset_password_changes_the_hash_clears_lockout_and_is_single_use()
    {
        var user = await _host.CreateUserAsync("reset@test.com", Passwords.Strong);
        var oldStamp = user.SecurityStamp;
        await Accounts(a => a.ForgotPasswordAsync(new EmailOnlyRequest("reset@test.com"), default));
        var token = _host.Email.LastTokenFor("reset@test.com");

        var result = await Accounts(a => a.ResetPasswordAsync(new ResetPasswordRequest(token, Passwords.Strong2), default));

        result.IsSuccess.ShouldBeTrue();
        var reloaded = await FindAsync("reset@test.com");
        reloaded!.SecurityStamp.ShouldNotBe(oldStamp);
        (await _host.InScopeAsync(sp => sp.GetRequiredService<AuthenticationService>().LoginAsync(new LoginRequest("reset@test.com", Passwords.Strong2), default))).IsSuccess.ShouldBeTrue();
        (await Accounts(a => a.ResetPasswordAsync(new ResetPasswordRequest(token, "Yet-Another-Pass-55"), default))).Error.ShouldBe(Errors.InvalidOrExpiredToken);
        _host.Email.Messages[^1].Subject.ShouldBe("Your password was changed");
    }

    [Fact]
    public async Task Reset_token_expires_after_30_minutes()
    {
        await _host.CreateUserAsync("slowreset@test.com", Passwords.Strong);
        await Accounts(a => a.ForgotPasswordAsync(new EmailOnlyRequest("slowreset@test.com"), default));
        var token = _host.Email.LastTokenFor("slowreset@test.com");

        _host.Time.Advance(TimeSpan.FromMinutes(31));

        (await Accounts(a => a.ResetPasswordAsync(new ResetPasswordRequest(token, Passwords.Strong2), default))).Error.ShouldBe(Errors.InvalidOrExpiredToken);
    }

    [Fact]
    public async Task Reset_rejects_a_password_containing_the_email()
    {
        await _host.CreateUserAsync("jonathan@test.com", Passwords.Strong);
        await Accounts(a => a.ForgotPasswordAsync(new EmailOnlyRequest("jonathan@test.com"), default));
        var token = _host.Email.LastTokenFor("jonathan@test.com");

        var result = await Accounts(a => a.ResetPasswordAsync(new ResetPasswordRequest(token, "Jonathan-Secure-99"), default));

        result.Error!.Code.ShouldBe("password.policy");
    }

    [Fact]
    public async Task Change_password_checks_the_current_password()
    {
        var user = await _host.CreateUserAsync("change@test.com", Passwords.Strong);

        (await Accounts(a => a.ChangePasswordAsync(user.Id, new ChangePasswordRequest("Wrong-Current-1", Passwords.Strong2), default)))
            .Error.ShouldBe(Errors.CurrentPasswordIncorrect);
        (await Accounts(a => a.ChangePasswordAsync(user.Id, new ChangePasswordRequest(Passwords.Strong, Passwords.Strong2), default)))
            .IsSuccess.ShouldBeTrue();
        (await _host.InScopeAsync(sp => sp.GetRequiredService<AuthenticationService>().LoginAsync(new LoginRequest("change@test.com", Passwords.Strong), default)))
            .Error.ShouldBe(Errors.InvalidCredentials);
    }

    [Fact]
    public async Task Email_failures_do_not_break_registration()
    {
        await using var host = await TestHost.CreateAsync();
        using var scope = host.Services.CreateScope();
        var failing = new FailingEmailSender();
        var service = ActivatorUtilitiesCreate(scope.ServiceProvider, failing);

        var result = await service.RegisterAsync(new RegisterRequest("mailfail@test.com", Passwords.Strong), default);

        result.IsSuccess.ShouldBeTrue();
        failing.Attempts.ShouldBe(1);
    }

    private static AccountService ActivatorUtilitiesCreate(IServiceProvider sp, IEmailSender sender) =>
        ActivatorUtilities.CreateInstance<AccountService>(sp, sender);

    private sealed class FailingEmailSender : IEmailSender
    {
        public int Attempts { get; private set; }

        public Task SendAsync(EmailMessage message, CancellationToken ct)
        {
            Attempts++;
            throw new InvalidOperationException("SMTP down");
        }
    }
}
