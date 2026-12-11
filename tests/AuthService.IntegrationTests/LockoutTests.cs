using System.Net;
using System.Net.Http.Json;
using AuthService.IntegrationTests.Infrastructure;

namespace AuthService.IntegrationTests;

public class LockoutTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    [Fact]
    public async Task Account_locks_after_three_failures_with_a_generic_error_then_unlocks_after_cooldown()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        for (var i = 0; i < 3; i++)
        {
            (await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Wrong-Password-1" })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }

        // Right password, but locked: same generic 401 (nothing tells an attacker that the account exists).
        var locked = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = Passwords.Strong });
        locked.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await locked.JsonAsync()).GetProperty("code").GetString().ShouldBe("auth.invalid_credentials");

        factory.Time.Advance(TimeSpan.FromSeconds(61));

        await _client.LoginAsync(email);
    }

    [Fact]
    public async Task Lockout_is_recorded_in_the_audit_log()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        for (var i = 0; i < 3; i++)
        {
            await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Wrong-Password-1" });
        }

        var admin = await _client.LoginAsync(AuthApiFactory.AdminEmail, AuthApiFactory.AdminPassword);
        var logs = await (await _client.GetAsync("/api/v1/admin/audit-logs?eventType=account.locked&pageSize=200", admin.AccessToken)).JsonAsync();

        logs.GetProperty("total").GetInt32().ShouldBeGreaterThanOrEqualTo(1);
    }
}
