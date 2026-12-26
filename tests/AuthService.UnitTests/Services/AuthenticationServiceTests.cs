using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Dtos;
using AuthService.Application.Security;
using AuthService.Application.Services;
using AuthService.Domain.Auditing;
using AuthService.Domain.Tokens;
using AuthService.Infrastructure.Persistence;
using AuthService.UnitTests.Support;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthService.UnitTests.Services;

public class AuthenticationServiceTests : IAsyncLifetime
{
    private TestHost _host = null!;

    public async Task InitializeAsync() => _host = await TestHost.CreateAsync();

    public async Task DisposeAsync() => await _host.DisposeAsync();

    private Task<T> Auth<T>(Func<AuthenticationService, Task<T>> action) =>
        _host.InScopeAsync(sp => action(sp.GetRequiredService<AuthenticationService>()));

    private async Task<TokenResponse> LoginAsync(string email, string password = Passwords.Strong)
    {
        var result = await Auth(a => a.LoginAsync(new LoginRequest(email, password), default));
        result.IsSuccess.ShouldBeTrue(result.Error?.Message);
        return result.Value.Tokens!;
    }

    [Fact]
    public async Task Login_returns_access_and_refresh_tokens()
    {
        await _host.CreateUserAsync("login@test.com", Passwords.Strong);

        var tokens = await LoginAsync("LOGIN@test.com");

        tokens.TokenType.ShouldBe("Bearer");
        tokens.ExpiresIn.ShouldBe(900);
        tokens.RefreshToken.ShouldNotBeNullOrEmpty();
        var stored = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().RefreshTokens.AsNoTracking().SingleAsync());
        stored.TokenHash.ShouldBe(SecureToken.Hash(tokens.RefreshToken!));
        stored.TokenHash.ShouldNotBe(tokens.RefreshToken);
        stored.ExpiresAtUtc.ShouldBe(_host.Time.GetUtcNow().UtcDateTime.AddDays(7));
    }

    [Fact]
    public async Task Wrong_password_and_unknown_email_return_the_same_error()
    {
        await _host.CreateUserAsync("known@test.com", Passwords.Strong);

        var wrongPassword = await Auth(a => a.LoginAsync(new LoginRequest("known@test.com", "Wrong-Password-1"), default));
        var unknownEmail = await Auth(a => a.LoginAsync(new LoginRequest("nobody@test.com", "Wrong-Password-1"), default));

        wrongPassword.Error.ShouldBe(Errors.InvalidCredentials);
        unknownEmail.Error.ShouldBe(Errors.InvalidCredentials);
    }

    [Fact]
    public async Task Unverified_email_cannot_sign_in()
    {
        await _host.CreateUserAsync("unverified@test.com", Passwords.Strong, confirmed: false);

        var result = await Auth(a => a.LoginAsync(new LoginRequest("unverified@test.com", Passwords.Strong), default));

        result.Error.ShouldBe(Errors.EmailNotVerified);
    }

    [Fact]
    public async Task Account_locks_after_max_failures_even_for_the_right_password_then_unlocks_after_cooldown()
    {
        await _host.CreateUserAsync("lock@test.com", Passwords.Strong);
        for (var i = 0; i < 3; i++)
        {
            (await Auth(a => a.LoginAsync(new LoginRequest("lock@test.com", "Wrong-Password-1"), default))).IsFailure.ShouldBeTrue();
        }

        var whileLocked = await Auth(a => a.LoginAsync(new LoginRequest("lock@test.com", Passwords.Strong), default));
        whileLocked.Error.ShouldBe(Errors.InvalidCredentials);

        _host.Time.Advance(TimeSpan.FromSeconds(61));
        (await Auth(a => a.LoginAsync(new LoginRequest("lock@test.com", Passwords.Strong), default))).IsSuccess.ShouldBeTrue();

        var events = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().AuditLogs.AsNoTracking().Select(a => a.EventType).ToListAsync());
        events.ShouldContain(AuditEvents.AccountLocked);
        events.Count(e => e == AuditEvents.LoginFailed).ShouldBe(4);
        events.ShouldContain(AuditEvents.LoginSucceeded);
    }

    [Fact]
    public async Task Refresh_rotates_the_token()
    {
        await _host.CreateUserAsync("rotate@test.com", Passwords.Strong);
        var first = await LoginAsync("rotate@test.com");

        var second = await Auth(a => a.RefreshAsync(first.RefreshToken!, default));

        second.IsSuccess.ShouldBeTrue();
        second.Value.RefreshToken.ShouldNotBe(first.RefreshToken);
        second.Value.AccessToken.ShouldNotBe(first.AccessToken);
        var tokens = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().RefreshTokens.AsNoTracking().OrderBy(t => t.CreatedAtUtc).ToListAsync());
        tokens.Count.ShouldBe(2);
        tokens.Select(t => t.FamilyId).Distinct().Count().ShouldBe(1);
        var consumed = tokens.Single(t => t.TokenHash == SecureToken.Hash(first.RefreshToken!));
        consumed.ConsumedAtUtc.ShouldNotBeNull();
        consumed.ReplacedByTokenId.ShouldBe(tokens.Single(t => t.ConsumedAtUtc == null).Id);
    }

    [Fact]
    public async Task Reusing_a_rotated_token_revokes_the_whole_family()
    {
        await _host.CreateUserAsync("reuse@test.com", Passwords.Strong);
        var first = await LoginAsync("reuse@test.com");
        var second = (await Auth(a => a.RefreshAsync(first.RefreshToken!, default))).Value;

        // Attacker replays the stolen (already used) token.
        var replay = await Auth(a => a.RefreshAsync(first.RefreshToken!, default));
        replay.Error.ShouldBe(Errors.InvalidGrant);

        // The legitimate user's newest token is now dead too.
        var legit = await Auth(a => a.RefreshAsync(second.RefreshToken!, default));
        legit.Error.ShouldBe(Errors.InvalidGrant);

        var tokens = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().RefreshTokens.AsNoTracking().ToListAsync());
        tokens.Single(t => t.ConsumedAtUtc == null).RevokedReason.ShouldBe(RevocationReasons.ReuseDetected);
        var revocations = _host.Services.GetRequiredService<ITokenRevocationStore>();
        (await revocations.IsSessionRevokedAsync(tokens[0].FamilyId, default)).ShouldBeTrue();
        var events = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().AuditLogs.AsNoTracking().Select(a => a.EventType).ToListAsync());
        events.ShouldContain(AuditEvents.RefreshTokenReuseDetected);
    }

    [Fact]
    public async Task Reuse_detection_does_not_affect_other_sessions()
    {
        await _host.CreateUserAsync("two@test.com", Passwords.Strong);
        var laptop = await LoginAsync("two@test.com");
        var phone = await LoginAsync("two@test.com");
        await Auth(a => a.RefreshAsync(laptop.RefreshToken!, default));
        await Auth(a => a.RefreshAsync(laptop.RefreshToken!, default));

        (await Auth(a => a.RefreshAsync(phone.RefreshToken!, default))).IsSuccess.ShouldBeTrue();
    }

    [Fact]
    public async Task Expired_and_unknown_refresh_tokens_are_rejected()
    {
        await _host.CreateUserAsync("expired@test.com", Passwords.Strong);
        var tokens = await LoginAsync("expired@test.com");

        (await Auth(a => a.RefreshAsync("not-a-real-token", default))).Error.ShouldBe(Errors.InvalidGrant);
        _host.Time.Advance(TimeSpan.FromDays(7));
        (await Auth(a => a.RefreshAsync(tokens.RefreshToken!, default))).Error.ShouldBe(Errors.InvalidGrant);
    }

    [Fact]
    public async Task Session_ends_at_the_absolute_lifetime_even_when_refreshed_regularly()
    {
        await _host.CreateUserAsync("absolute@test.com", Passwords.Strong);
        var current = (await LoginAsync("absolute@test.com")).RefreshToken!;

        // Refresh every 6 days (inside the 7-day sliding window) for 4 rounds = day 24.
        for (var i = 0; i < 4; i++)
        {
            _host.Time.Advance(TimeSpan.FromDays(6));
            var rotated = await Auth(a => a.RefreshAsync(current, default));
            rotated.IsSuccess.ShouldBeTrue($"refresh {i + 1} should work");
            current = rotated.Value.RefreshToken!;
        }

        // The token issued on day 24 is capped at day 30 (not day 31).
        var tokens = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().RefreshTokens.AsNoTracking().ToListAsync());
        tokens.Select(t => t.SessionStartedAtUtc).Distinct().Count().ShouldBe(1);
        var latest = tokens.Single(t => t.TokenHash == SecureToken.Hash(current));
        (latest.ExpiresAtUtc - latest.SessionStartedAtUtc).ShouldBe(TimeSpan.FromDays(30));

        // Day 30: still inside the 7-day window of the last token, but the session is over.
        _host.Time.Advance(TimeSpan.FromDays(6));
        (await Auth(a => a.RefreshAsync(current, default))).Error.ShouldBe(Errors.InvalidGrant);
    }

    [Fact]
    public async Task Concurrent_refresh_of_the_same_token_lets_only_one_win()
    {
        await _host.CreateUserAsync("race@test.com", Passwords.Strong);
        var tokens = await LoginAsync("race@test.com");

        // Two scopes = two requests that both loaded the token before either saved.
        using var scopeA = _host.Services.CreateScope();
        using var scopeB = _host.Services.CreateScope();
        var dbA = scopeA.ServiceProvider.GetRequiredService<AuthDbContext>();
        var dbB = scopeB.ServiceProvider.GetRequiredService<AuthDbContext>();
        var hash = SecureToken.Hash(tokens.RefreshToken!);
        var a = await dbA.RefreshTokens.SingleAsync(t => t.TokenHash == hash);
        var b = await dbB.RefreshTokens.SingleAsync(t => t.TokenHash == hash);
        a.MarkConsumed(Guid.NewGuid(), DateTime.UtcNow);
        b.MarkConsumed(Guid.NewGuid(), DateTime.UtcNow);

        await scopeA.ServiceProvider.GetRequiredService<IUnitOfWork>().SaveChangesAsync(default);
        await Should.ThrowAsync<ConcurrencyConflictException>(() => scopeB.ServiceProvider.GetRequiredService<IUnitOfWork>().SaveChangesAsync(default));
    }

    [Fact]
    public async Task Logout_all_revokes_every_refresh_token_and_publishes_a_new_stamp()
    {
        var user = await _host.CreateUserAsync("all@test.com", Passwords.Strong);
        var one = await LoginAsync("all@test.com");
        var two = await LoginAsync("all@test.com");

        (await Auth(a => a.LogoutAllAsync(user.Id, default))).IsSuccess.ShouldBeTrue();

        (await Auth(a => a.RefreshAsync(one.RefreshToken!, default))).IsFailure.ShouldBeTrue();
        (await Auth(a => a.RefreshAsync(two.RefreshToken!, default))).IsFailure.ShouldBeTrue();
        var stamp = await _host.Services.GetRequiredService<ITokenRevocationStore>().GetSecurityStampAsync(user.Id, default);
        stamp.ShouldNotBeNull();
        stamp.ShouldNotBe(user.SecurityStamp);
    }

    [Fact]
    public async Task Logout_revokes_the_session_and_denylists_the_access_token()
    {
        var user = await _host.CreateUserAsync("out@test.com", Passwords.Strong);
        var tokens = await LoginAsync("out@test.com");
        var sid = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().RefreshTokens.Select(t => t.FamilyId).SingleAsync());

        await Auth(a => a.LogoutAsync(user.Id, "jti-1", _host.Time.GetUtcNow().UtcDateTime.AddMinutes(10), sid, null, default));

        (await Auth(a => a.RefreshAsync(tokens.RefreshToken!, default))).IsFailure.ShouldBeTrue();
        var store = _host.Services.GetRequiredService<ITokenRevocationStore>();
        (await store.IsAccessTokenRevokedAsync("jti-1", default)).ShouldBeTrue();
        (await store.IsSessionRevokedAsync(sid, default)).ShouldBeTrue();
    }

    [Fact]
    public async Task Disabled_user_cannot_refresh()
    {
        var user = await _host.CreateUserAsync("disabled@test.com", Passwords.Strong);
        var tokens = await LoginAsync("disabled@test.com");
        var admin = await _host.CreateUserAsync("boss@test.com", Passwords.Strong, true, "Admin");

        await _host.InScopeAsync(sp => sp.GetRequiredService<AdminService>().LockUserAsync(admin.Id, user.Id, default));

        (await Auth(a => a.RefreshAsync(tokens.RefreshToken!, default))).IsFailure.ShouldBeTrue();
        (await Auth(a => a.LoginAsync(new LoginRequest("disabled@test.com", Passwords.Strong), default))).Error.ShouldBe(Errors.InvalidCredentials);
    }

    [Fact]
    public async Task Revoking_a_session_ends_it_audits_it_and_expired_sessions_are_not_listed()
    {
        var user = await _host.CreateUserAsync("devices@test.com", Passwords.Strong);
        await LoginAsync("devices@test.com");
        await LoginAsync("devices@test.com");

        var sessions = await Auth(a => a.ListSessionsAsync(user.Id, null, default));
        sessions.Count.ShouldBe(2);
        sessions.ShouldAllBe(s => !s.Current);

        (await Auth(a => a.RevokeSessionAsync(user.Id, sessions[0].Id, default))).IsSuccess.ShouldBeTrue();

        (await Auth(a => a.ListSessionsAsync(user.Id, null, default))).ShouldHaveSingleItem().Id.ShouldBe(sessions[1].Id);
        var events = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().AuditLogs.AsNoTracking().Select(a => a.EventType).ToListAsync());
        events.ShouldContain(AuditEvents.SessionRevoked);
        (await _host.InScopeAsync(sp => sp.GetRequiredService<ITokenRevocationStore>().IsSessionRevokedAsync(sessions[0].Id, default))).ShouldBeTrue();

        // After the refresh-token lifetime (7 days) the remaining session has expired and disappears from the list.
        _host.Time.Advance(TimeSpan.FromDays(8));
        (await Auth(a => a.ListSessionsAsync(user.Id, null, default))).ShouldBeEmpty();
    }
}
