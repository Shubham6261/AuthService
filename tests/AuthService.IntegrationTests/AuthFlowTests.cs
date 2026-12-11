using System.Net;
using System.Net.Http.Json;
using AuthService.Application.Dtos;
using AuthService.IntegrationTests.Infrastructure;
using Microsoft.IdentityModel.JsonWebTokens;

namespace AuthService.IntegrationTests;

public class AuthFlowTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    [Fact]
    public async Task Full_flow_register_verify_login_refresh_reuse_logout()
    {
        var email = ApiTestExtensions.UniqueEmail("flow");

        // Register -> 202, verification email sent
        var register = await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = Passwords.Strong });
        register.StatusCode.ShouldBe(HttpStatusCode.Accepted);
        factory.Email.For(email).Single().Subject.ShouldBe("Verify your email address");

        // Login before verification -> 403
        var early = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = Passwords.Strong });
        early.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await early.JsonAsync()).GetProperty("code").GetString().ShouldBe("auth.email_not_verified");

        // Verify
        var verify = await _client.PostAsJsonAsync("/api/v1/auth/verify-email", new { token = factory.Email.LastTokenFor(email) });
        verify.StatusCode.ShouldBe(HttpStatusCode.OK);

        // Login -> tokens
        var tokens = await _client.LoginAsync(email);
        tokens.TokenType.ShouldBe("Bearer");
        new JsonWebToken(tokens.AccessToken).GetClaim("email").Value.ShouldBe(email);

        // Me
        var me = await _client.GetAsync("/api/v1/users/me", tokens.AccessToken);
        me.StatusCode.ShouldBe(HttpStatusCode.OK);
        var profile = (await me.Content.ReadFromJsonAsync<UserProfileResponse>())!;
        profile.Email.ShouldBe(email);
        profile.EmailConfirmed.ShouldBeTrue();
        profile.Roles.ShouldBe(["User"]);

        // Refresh -> rotation
        var refreshed = await _client.RefreshAsync(tokens.RefreshToken!);
        refreshed.StatusCode.ShouldBe(HttpStatusCode.OK);
        var rotated = (await refreshed.Content.ReadFromJsonAsync<TokenResponse>())!;
        rotated.RefreshToken.ShouldNotBe(tokens.RefreshToken);

        // Reuse the OLD refresh token -> 401 and the whole session dies
        (await _client.RefreshAsync(tokens.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.RefreshAsync(rotated.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.GetAsync("/api/v1/users/me", rotated.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        // New login, then logout -> access token and refresh token both dead
        var session = await _client.LoginAsync(email);
        (await _client.PostAsync("/api/v1/auth/logout", session.AccessToken, new { refreshToken = session.RefreshToken })).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await _client.GetAsync("/api/v1/users/me", session.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.RefreshAsync(session.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Logout_without_body_ends_the_current_session()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var session = await _client.LoginAsync(email);

        (await _client.PostAsync("/api/v1/auth/logout", session.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await _client.RefreshAsync(session.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Logout_all_ends_every_session()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var laptop = await _client.LoginAsync(email);
        var phone = await _client.LoginAsync(email);

        (await _client.PostAsync("/api/v1/auth/logout-all", phone.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await _client.GetAsync("/api/v1/users/me", laptop.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.GetAsync("/api/v1/users/me", phone.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.RefreshAsync(laptop.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        // A fresh login works again.
        var again = await _client.LoginAsync(email);
        (await _client.GetAsync("/api/v1/users/me", again.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Duplicate_registration_looks_identical_and_notifies_the_owner()
    {
        var email = await _client.RegisterVerifiedAsync(factory);

        var second = await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = Passwords.Strong2 });
        var fresh = await _client.PostAsJsonAsync("/api/v1/auth/register", new { email = ApiTestExtensions.UniqueEmail(), password = Passwords.Strong2 });

        second.StatusCode.ShouldBe(HttpStatusCode.Accepted);
        (await second.Content.ReadAsStringAsync()).ShouldBe(await fresh.Content.ReadAsStringAsync());
        factory.Email.For(email)[^1].Subject.ShouldBe("Someone tried to register with your email");
    }

    [Fact]
    public async Task Wrong_password_and_unknown_email_get_identical_responses()
    {
        var email = await _client.RegisterVerifiedAsync(factory);

        var wrong = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Wrong-Password-1" });
        var unknown = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email = ApiTestExtensions.UniqueEmail(), password = "Wrong-Password-1" });

        wrong.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        unknown.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var a = await wrong.JsonAsync();
        var b = await unknown.JsonAsync();
        a.GetProperty("detail").GetString().ShouldBe(b.GetProperty("detail").GetString());
        a.GetProperty("code").GetString().ShouldBe("auth.invalid_credentials");
        wrong.Content.Headers.ContentType!.MediaType.ShouldBe("application/problem+json");
    }

    [Fact]
    public async Task Verification_link_can_be_resent_and_old_one_stops_working()
    {
        var email = ApiTestExtensions.UniqueEmail();
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = Passwords.Strong });
        var first = factory.Email.LastTokenFor(email);

        (await _client.PostAsJsonAsync("/api/v1/auth/resend-verification", new { email })).StatusCode.ShouldBe(HttpStatusCode.Accepted);
        var second = factory.Email.LastTokenFor(email);

        (await _client.PostAsJsonAsync("/api/v1/auth/verify-email", new { token = first })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await _client.PostAsJsonAsync("/api/v1/auth/verify-email", new { token = second })).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await _client.PostAsJsonAsync("/api/v1/auth/verify-email", new { token = second })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Change_password_requires_the_current_one_and_signs_out_everywhere()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var session = await _client.LoginAsync(email);

        var wrong = await _client.PostAsync("/api/v1/auth/change-password", session.AccessToken, new { currentPassword = "Wrong-Current-1", newPassword = Passwords.Strong2 });
        wrong.StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        var ok = await _client.PostAsync("/api/v1/auth/change-password", session.AccessToken, new { currentPassword = Passwords.Strong, newPassword = Passwords.Strong2 });
        ok.StatusCode.ShouldBe(HttpStatusCode.OK);

        (await _client.GetAsync("/api/v1/users/me", session.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = Passwords.Strong })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        await _client.LoginAsync(email, Passwords.Strong2);
    }

    [Fact]
    public async Task Protected_endpoints_require_a_token()
    {
        (await _client.GetAsync("/api/v1/users/me")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.PostAsync("/api/v1/auth/logout", null)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.GetAsync("/api/v1/users/me", "not.a.jwt")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Expired_access_token_is_rejected()
    {
        await using var isolated = new AuthApiFactory();
        var client = isolated.CreateClient();
        var email = await client.RegisterVerifiedAsync(isolated);
        var session = await client.LoginAsync(email);

        isolated.Time.Advance(TimeSpan.FromMinutes(16));

        (await client.GetAsync("/api/v1/users/me", session.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.RefreshAsync(session.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }
}
