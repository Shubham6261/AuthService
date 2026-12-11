using System.Net;
using System.Net.Http.Json;
using AuthService.IntegrationTests.Infrastructure;

namespace AuthService.IntegrationTests;

public class PasswordResetTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    [Fact]
    public async Task Forgot_then_reset_revokes_all_sessions_and_token_is_single_use()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var oldSession = await _client.LoginAsync(email);

        (await _client.PostAsJsonAsync("/api/v1/auth/forgot-password", new { email })).StatusCode.ShouldBe(HttpStatusCode.Accepted);
        var token = factory.Email.LastTokenFor(email);
        factory.Email.For(email)[^1].TextBody.ShouldContain("https://app.test/reset-password?token=");

        var reset = await _client.PostAsJsonAsync("/api/v1/auth/reset-password", new { token, newPassword = Passwords.Strong2 });
        reset.StatusCode.ShouldBe(HttpStatusCode.OK);

        // Old sessions are gone.
        (await _client.GetAsync("/api/v1/users/me", oldSession.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.RefreshAsync(oldSession.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        // Old password fails, new password works.
        (await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = Passwords.Strong })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        await _client.LoginAsync(email, Passwords.Strong2);

        // The link works once.
        (await _client.PostAsJsonAsync("/api/v1/auth/reset-password", new { token, newPassword = "Third-Strong-Pass-99" })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        factory.Email.For(email)[^1].Subject.ShouldBe("Your password was changed");
    }

    [Fact]
    public async Task Forgot_password_does_not_reveal_whether_the_email_exists()
    {
        var known = await _client.RegisterVerifiedAsync(factory);
        var unknown = ApiTestExtensions.UniqueEmail();
        var before = factory.Email.Messages.Count;

        var a = await _client.PostAsJsonAsync("/api/v1/auth/forgot-password", new { email = known });
        var b = await _client.PostAsJsonAsync("/api/v1/auth/forgot-password", new { email = unknown });

        a.StatusCode.ShouldBe(HttpStatusCode.Accepted);
        b.StatusCode.ShouldBe(HttpStatusCode.Accepted);
        (await a.Content.ReadAsStringAsync()).ShouldBe(await b.Content.ReadAsStringAsync());
        factory.Email.Messages.Count.ShouldBe(before + 1);
        factory.Email.For(unknown).ShouldBeEmpty();
    }

    [Fact]
    public async Task Only_the_newest_reset_link_works()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        await _client.PostAsJsonAsync("/api/v1/auth/forgot-password", new { email });
        var first = factory.Email.LastTokenFor(email);
        await _client.PostAsJsonAsync("/api/v1/auth/forgot-password", new { email });
        var second = factory.Email.LastTokenFor(email);

        (await _client.PostAsJsonAsync("/api/v1/auth/reset-password", new { token = first, newPassword = Passwords.Strong2 })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await _client.PostAsJsonAsync("/api/v1/auth/reset-password", new { token = second, newPassword = Passwords.Strong2 })).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Reset_link_expires()
    {
        await using var isolated = new AuthApiFactory();
        var client = isolated.CreateClient();
        var email = await client.RegisterVerifiedAsync(isolated);
        await client.PostAsJsonAsync("/api/v1/auth/forgot-password", new { email });
        var token = isolated.Email.LastTokenFor(email);

        isolated.Time.Advance(TimeSpan.FromMinutes(31));

        (await client.PostAsJsonAsync("/api/v1/auth/reset-password", new { token, newPassword = Passwords.Strong2 })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Reset_unlocks_a_locked_account()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        for (var i = 0; i < 3; i++)
        {
            await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Wrong-Password-1" });
        }

        (await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = Passwords.Strong })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        await _client.PostAsJsonAsync("/api/v1/auth/forgot-password", new { email });
        (await _client.PostAsJsonAsync("/api/v1/auth/reset-password", new { token = factory.Email.LastTokenFor(email), newPassword = Passwords.Strong2 })).StatusCode.ShouldBe(HttpStatusCode.OK);

        await _client.LoginAsync(email, Passwords.Strong2);
    }
}
