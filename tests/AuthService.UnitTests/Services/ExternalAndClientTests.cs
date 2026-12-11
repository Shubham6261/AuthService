using AuthService.Application.Common;
using AuthService.Application.Dtos;
using AuthService.Application.Services;
using AuthService.Infrastructure.Persistence;
using AuthService.UnitTests.Support;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthService.UnitTests.Services;

public class ExternalLoginServiceTests : IAsyncLifetime
{
    private TestHost _host = null!;

    public async Task InitializeAsync() => _host = await TestHost.CreateAsync();

    public async Task DisposeAsync() => await _host.DisposeAsync();

    private Task<T> External<T>(Func<ExternalLoginService, Task<T>> action) => _host.InScopeAsync(sp => action(sp.GetRequiredService<ExternalLoginService>()));

    [Fact]
    public async Task Creates_a_verified_user_and_links_the_provider()
    {
        var result = await External(e => e.ResolveUserAsync(new ExternalLoginInfo("Google", "g-123", "new.google@test.com", true), default));

        result.IsSuccess.ShouldBeTrue();
        result.Value.EmailConfirmed.ShouldBeTrue();
        result.Value.HasPassword.ShouldBeFalse();
        var link = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().ExternalLogins.AsNoTracking().SingleAsync());
        link.Provider.ShouldBe("google");
        link.ProviderKey.ShouldBe("g-123");
    }

    [Fact]
    public async Task Second_login_finds_the_same_user_by_provider_key()
    {
        var first = await External(e => e.ResolveUserAsync(new ExternalLoginInfo("github", "gh-1", "dev@test.com", true), default));
        var second = await External(e => e.ResolveUserAsync(new ExternalLoginInfo("github", "gh-1", "changed-email@test.com", true), default));

        second.Value.Id.ShouldBe(first.Value.Id);
    }

    [Fact]
    public async Task Links_to_an_existing_account_with_a_verified_email()
    {
        var existing = await _host.CreateUserAsync("owner@test.com", Passwords.Strong);

        var result = await External(e => e.ResolveUserAsync(new ExternalLoginInfo("google", "g-9", "owner@test.com", true), default));

        result.Value.Id.ShouldBe(existing.Id);
        result.Value.HasPassword.ShouldBeTrue();
    }

    [Fact]
    public async Task Linking_removes_a_password_set_before_the_email_was_verified()
    {
        var squatter = await _host.CreateUserAsync("victim@test.com", Passwords.Strong, confirmed: false);

        var result = await External(e => e.ResolveUserAsync(new ExternalLoginInfo("google", "g-v", "victim@test.com", true), default));

        result.Value.Id.ShouldBe(squatter.Id);
        result.Value.HasPassword.ShouldBeFalse();
        result.Value.EmailConfirmed.ShouldBeTrue();
    }

    [Fact]
    public async Task Refuses_to_link_an_unverified_provider_email_to_an_existing_account()
    {
        await _host.CreateUserAsync("existing@test.com", Passwords.Strong);

        var result = await External(e => e.ResolveUserAsync(new ExternalLoginInfo("github", "gh-x", "existing@test.com", false), default));

        result.Error.ShouldBe(Errors.ExternalEmailNotVerified);
    }

    [Fact]
    public async Task Requires_an_email()
    {
        var result = await External(e => e.ResolveUserAsync(new ExternalLoginInfo("github", "gh-none", null, false), default));
        result.Error.ShouldBe(Errors.ExternalEmailRequired);
    }

    [Fact]
    public async Task Exchange_code_is_single_use_and_short_lived()
    {
        var user = (await External(e => e.ResolveUserAsync(new ExternalLoginInfo("google", "g-ex", "ex@test.com", true), default))).Value;
        var code = await External(e => e.CreateExchangeCodeAsync(user, "google", default));
        var code2 = await External(e => e.CreateExchangeCodeAsync(user, "google", default));

        var tokens = await External(e => e.ExchangeCodeAsync(code, default));
        tokens.IsSuccess.ShouldBeTrue();
        (await External(e => e.ExchangeCodeAsync(code, default))).Error.ShouldBe(Errors.InvalidOrExpiredToken);

        _host.Time.Advance(TimeSpan.FromSeconds(61));
        (await External(e => e.ExchangeCodeAsync(code2, default))).Error.ShouldBe(Errors.InvalidOrExpiredToken);
    }
}

public class ClientCredentialsAndIntrospectionTests : IAsyncLifetime
{
    private TestHost _host = null!;

    public async Task InitializeAsync() => _host = await TestHost.CreateAsync();

    public async Task DisposeAsync() => await _host.DisposeAsync();

    private Task<T> Clients<T>(Func<ClientCredentialsService, Task<T>> action) => _host.InScopeAsync(sp => action(sp.GetRequiredService<ClientCredentialsService>()));

    private Task<IntrospectionResponse> Introspect(string? token, string? hint = null) =>
        _host.InScopeAsync(sp => sp.GetRequiredService<IntrospectionService>().IntrospectAsync(token, hint, default));

    [Fact]
    public async Task Created_client_secret_is_only_stored_hashed()
    {
        var created = await Clients(c => c.CreateClientAsync(new CreateClientRequest("Orders", ["orders:read"]), default));

        created.ClientId.ShouldStartWith("svc_");
        var stored = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().ServiceClients.AsNoTracking().SingleAsync());
        stored.SecretHash.ShouldNotBe(created.ClientSecret);
        stored.SecretHash.Length.ShouldBe(64);
    }

    [Fact]
    public async Task Issues_a_token_for_valid_credentials_and_allowed_scopes()
    {
        var created = await Clients(c => c.CreateClientAsync(new CreateClientRequest("Orders", ["orders:read", "orders:write"]), default));

        var all = await Clients(c => c.IssueTokenAsync(created.ClientId, created.ClientSecret, null, default));
        var narrowed = await Clients(c => c.IssueTokenAsync(created.ClientId, created.ClientSecret, "orders:read", default));

        all.Value.Scope.ShouldBe("orders:read orders:write");
        all.Value.RefreshToken.ShouldBeNull();
        narrowed.Value.Scope.ShouldBe("orders:read");
    }

    [Fact]
    public async Task Rejects_bad_secrets_and_scopes()
    {
        var created = await Clients(c => c.CreateClientAsync(new CreateClientRequest("Orders", ["orders:read"]), default));

        (await Clients(c => c.IssueTokenAsync(created.ClientId, "wrong", null, default))).Error.ShouldBe(Errors.InvalidClient);
        (await Clients(c => c.IssueTokenAsync("svc_unknown", created.ClientSecret, null, default))).Error.ShouldBe(Errors.InvalidClient);
        (await Clients(c => c.IssueTokenAsync(null, null, null, default))).Error.ShouldBe(Errors.InvalidClient);
        (await Clients(c => c.IssueTokenAsync(created.ClientId, created.ClientSecret, "admin:all", default))).Error.ShouldBe(Errors.InvalidScope);
    }

    [Fact]
    public async Task Introspection_reports_active_access_and_refresh_tokens()
    {
        await _host.CreateUserAsync("intro@test.com", Passwords.Strong);
        var tokens = (await _host.InScopeAsync(sp => sp.GetRequiredService<AuthenticationService>().LoginAsync(new LoginRequest("intro@test.com", Passwords.Strong), default))).Value.Tokens!;

        var access = await Introspect(tokens.AccessToken);
        access.Active.ShouldBeTrue();
        access.TokenType.ShouldBe("access_token");
        access.Username.ShouldBe("intro@test.com");
        access.Roles.ShouldBe(["User"]);

        var refresh = await Introspect(tokens.RefreshToken, "refresh_token");
        refresh.Active.ShouldBeTrue();
        refresh.TokenType.ShouldBe("refresh_token");
        refresh.SessionId.ShouldBe(access.SessionId);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("garbage")]
    [InlineData("a.b.c")]
    public async Task Introspection_of_junk_is_inactive(string? token) => (await Introspect(token)).ShouldBe(IntrospectionResponse.Inactive);

    [Fact]
    public async Task Introspection_of_expired_token_is_inactive()
    {
        await _host.CreateUserAsync("old@test.com", Passwords.Strong);
        var tokens = (await _host.InScopeAsync(sp => sp.GetRequiredService<AuthenticationService>().LoginAsync(new LoginRequest("old@test.com", Passwords.Strong), default))).Value.Tokens!;

        _host.Time.Advance(TimeSpan.FromMinutes(20));

        (await Introspect(tokens.AccessToken)).Active.ShouldBeFalse();
        (await Introspect(tokens.RefreshToken)).Active.ShouldBeTrue();
    }
}
