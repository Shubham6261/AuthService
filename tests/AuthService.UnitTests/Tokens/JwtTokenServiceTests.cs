using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Domain.Clients;
using AuthService.Domain.Keys;
using AuthService.Infrastructure.Persistence;
using AuthService.Infrastructure.Tokens;
using AuthService.UnitTests.Support;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;

namespace AuthService.UnitTests.Tokens;

public class JwtTokenServiceTests : IAsyncLifetime
{
    private TestHost _host = null!;
    private JwtTokenService _tokens = null!;
    private SigningKeyStore _keys = null!;

    public async Task InitializeAsync()
    {
        _host = await TestHost.CreateAsync();
        _tokens = _host.Services.GetRequiredService<JwtTokenService>();
        _keys = _host.Services.GetRequiredService<SigningKeyStore>();
    }

    public async Task DisposeAsync() => await _host.DisposeAsync();

    [Fact]
    public async Task Issues_an_RS256_token_with_kid_and_expected_claims()
    {
        var user = await _host.CreateUserAsync("jwt@test.com", Passwords.Strong, true, "Admin", "User");
        var sid = Guid.NewGuid();

        var issued = await _tokens.IssueForUserAsync(await LoadAsync(user.Id), AuthMethods.Password, sid, default);

        var jwt = new JsonWebToken(issued.Token);
        jwt.Alg.ShouldBe("RS256");
        jwt.Typ.ShouldBe("at+jwt");
        jwt.Kid.ShouldNotBeNullOrEmpty();
        (await _keys.GetPublicJwksAsync(default)).Select(k => k.Kid).ShouldContain(jwt.Kid);
        jwt.Issuer.ShouldBe("https://auth.test");
        jwt.Audiences.ShouldBe(["test-api"]);
        jwt.Subject.ShouldBe(user.Id.ToString());
        jwt.GetClaim(AuthClaims.SessionId).Value.ShouldBe(sid.ToString());
        jwt.GetClaim(AuthClaims.JwtId).Value.ShouldBe(issued.JwtId);
        jwt.Claims.Where(c => c.Type == AuthClaims.Role).Select(c => c.Value).ShouldBe(["Admin", "User"], ignoreOrder: true);
        jwt.Claims.Where(c => c.Type == AuthClaims.Permission).Count().ShouldBe(6);
        (jwt.ValidTo - jwt.IssuedAt).ShouldBe(TimeSpan.FromMinutes(15));
        issued.ExpiresInSeconds.ShouldBe(900);
    }

    [Fact]
    public async Task Valid_token_round_trips()
    {
        var issued = await IssueAsync();

        var principal = await _tokens.ValidateAsync(issued.Token, default);

        principal.ShouldNotBeNull();
        principal.FindFirst(AuthClaims.Email)!.Value.ShouldBe("rt@test.com");
    }

    [Fact]
    public async Task Expired_token_is_rejected()
    {
        var issued = await IssueAsync();

        _host.Time.Advance(TimeSpan.FromMinutes(16));

        (await _tokens.ValidateAsync(issued.Token, default)).ShouldBeNull();
    }

    [Fact]
    public async Task Token_within_clock_skew_is_accepted()
    {
        var issued = await IssueAsync();

        _host.Time.Advance(TimeSpan.FromMinutes(15) + TimeSpan.FromSeconds(20));

        (await _tokens.ValidateAsync(issued.Token, default)).ShouldNotBeNull();
    }

    [Fact]
    public async Task Tampered_token_is_rejected()
    {
        var issued = await IssueAsync();
        var parts = issued.Token.Split('.');
        var payload = System.Text.Encoding.UTF8.GetString(Microsoft.IdentityModel.Tokens.Base64UrlEncoder.DecodeBytes(parts[1]))
            .Replace("rt@test.com", "evil@test.com", StringComparison.Ordinal);
        var forged = $"{parts[0]}.{Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(payload)}.{parts[2]}";

        (await _tokens.ValidateAsync(forged, default)).ShouldBeNull();
    }

    [Fact]
    public async Task Unsigned_alg_none_token_is_rejected()
    {
        var issued = await IssueAsync();
        var parts = issued.Token.Split('.');
        var header = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode("{\"alg\":\"none\",\"typ\":\"JWT\"}");

        (await _tokens.ValidateAsync($"{header}.{parts[1]}.", default)).ShouldBeNull();
    }

    [Fact]
    public async Task Denylisted_jti_is_rejected()
    {
        var issued = await IssueAsync();
        var store = _host.Services.GetRequiredService<ITokenRevocationStore>();

        await store.RevokeAccessTokenAsync(issued.JwtId, issued.ExpiresAtUtc, default);

        (await _tokens.ValidateAsync(issued.Token, default)).ShouldBeNull();
    }

    [Fact]
    public async Task Changed_security_stamp_rejects_older_tokens()
    {
        var user = await _host.CreateUserAsync("stamp@test.com", Passwords.Strong);
        var loaded = await LoadAsync(user.Id);
        var issued = await _tokens.IssueForUserAsync(loaded, AuthMethods.Password, Guid.NewGuid(), default);
        var store = _host.Services.GetRequiredService<ITokenRevocationStore>();

        await store.PublishSecurityStampAsync(user.Id, "a-new-stamp", default);

        (await _tokens.ValidateAsync(issued.Token, default)).ShouldBeNull();
    }

    [Fact]
    public async Task Revoked_session_rejects_its_tokens()
    {
        var user = await _host.CreateUserAsync("sid@test.com", Passwords.Strong);
        var sid = Guid.NewGuid();
        var issued = await _tokens.IssueForUserAsync(await LoadAsync(user.Id), AuthMethods.Password, sid, default);

        await _host.Services.GetRequiredService<ITokenRevocationStore>().RevokeSessionAsync(sid, default);

        (await _tokens.ValidateAsync(issued.Token, default)).ShouldBeNull();
    }

    [Fact]
    public async Task Client_token_has_scope_and_client_id()
    {
        var client = new ServiceClient("svc_test", "Test", "hash", ["orders:read", "orders:write"], DateTime.UtcNow);

        var issued = await _tokens.IssueForClientAsync(client, ["orders:read"], default);

        var principal = await _tokens.ValidateAsync(issued.Token, default);
        principal.ShouldNotBeNull();
        principal.FindFirst(AuthClaims.ClientId)!.Value.ShouldBe("svc_test");
        principal.FindFirst(AuthClaims.Scope)!.Value.ShouldBe("orders:read");
        principal.FindFirst(AuthClaims.TokenUse)!.Value.ShouldBe("client");
    }

    [Fact]
    public async Task Key_rotation_keeps_old_tokens_valid_and_signs_new_ones_with_the_new_kid()
    {
        var before = await IssueAsync();
        var oldKid = new JsonWebToken(before.Token).Kid;

        var newKid = await _keys.RotateAsync(default);
        var after = await IssueAsync("rt2@test.com");

        newKid.ShouldNotBe(oldKid);
        new JsonWebToken(after.Token).Kid.ShouldBe(newKid);
        (await _tokens.ValidateAsync(before.Token, default)).ShouldNotBeNull();
        (await _tokens.ValidateAsync(after.Token, default)).ShouldNotBeNull();
        (await _keys.GetPublicJwksAsync(default)).Select(k => k.Kid).ShouldBe([newKid, oldKid]);
    }

    [Fact]
    public async Task Retired_key_is_unpublished_after_the_grace_period()
    {
        await IssueAsync();
        var oldKid = (await _keys.GetPublicJwksAsync(default)).Single().Kid;
        await _keys.RotateAsync(default);

        _host.Time.Advance(TimeSpan.FromHours(25));
        _keys.Invalidate();

        (await _keys.GetPublicJwksAsync(default)).Select(k => k.Kid).ShouldNotContain(oldKid);
    }

    [Fact]
    public async Task Private_keys_are_encrypted_at_rest()
    {
        await IssueAsync();

        var stored = await _host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().SigningKeys.AsNoTracking().FirstAsync());

        stored.PrivateKeyProtected.ShouldNotStartWith("MII");
        stored.Algorithm.ShouldBe("RS256");
    }

    [Fact]
    public async Task Key_id_is_the_rfc7638_thumbprint()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var kid = SigningKeyStore.ComputeKeyId(rsa);

        kid.Length.ShouldBe(43);
        SigningKeyStore.ComputeKeyId(rsa).ShouldBe(kid);
    }

    [Fact]
    public async Task Automatic_rotation_when_the_active_key_is_too_old()
    {
        await using var host = await TestHost.CreateAsync(new() { ["Jwt:KeyRotationDays"] = "30" });
        var keys = host.Services.GetRequiredService<SigningKeyStore>();
        var first = (await keys.GetSigningCredentialsAsync(default)).Key.KeyId;

        host.Time.Advance(TimeSpan.FromDays(31));
        var second = (await keys.GetSigningCredentialsAsync(default)).Key.KeyId;

        second.ShouldNotBe(first);
        var all = await host.InScopeAsync(sp => sp.GetRequiredService<AuthDbContext>().SigningKeys.AsNoTracking().ToListAsync());
        all.Count.ShouldBe(2);
        all.Count(k => k.RetiredAtUtc == null).ShouldBe(1);
    }

    private async Task<IssuedAccessToken> IssueAsync(string email = "rt@test.com")
    {
        var user = await _host.CreateUserAsync(email, Passwords.Strong);
        return await _tokens.IssueForUserAsync(await LoadAsync(user.Id), AuthMethods.Password, Guid.NewGuid(), default);
    }

    private Task<AuthService.Domain.Users.User> LoadAsync(Guid id) =>
        _host.InScopeAsync(async sp => (await sp.GetRequiredService<IUserRepository>().FindByIdAsync(id, default))!);
}
