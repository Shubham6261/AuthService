using System.Net;
using System.Net.Http.Json;
using AuthService.Application.Dtos;
using AuthService.IntegrationTests.Infrastructure;

namespace AuthService.IntegrationTests;

/// <summary>"Devices" API: list my sessions, sign out one of them.</summary>
public class SessionsTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private HttpClient ClientFor(string userAgent)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.UserAgent.ParseAdd(userAgent);
        return client;
    }

    private static async Task<List<SessionResponse>> SessionsAsync(HttpClient client, string accessToken)
    {
        var response = await client.GetAsync("/api/v1/users/me/sessions", accessToken);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        return (await response.Content.ReadFromJsonAsync<List<SessionResponse>>())!;
    }

    [Fact]
    public async Task Lists_each_signed_in_device_once_and_flags_the_current_one()
    {
        var laptop = ClientFor("Laptop/1.0");
        var phone = ClientFor("Phone/2.0");
        var email = await laptop.RegisterVerifiedAsync(factory);
        var onLaptop = await laptop.LoginAsync(email);
        var onPhone = await phone.LoginAsync(email);

        // Rotating the phone's refresh token keeps it ONE session (same family), with a newer "last active".
        factory.Time.Advance(TimeSpan.FromMinutes(5));
        var rotated = (await (await phone.RefreshAsync(onPhone.RefreshToken!)).Content.ReadFromJsonAsync<TokenResponse>())!;

        var sessions = await SessionsAsync(laptop, onLaptop.AccessToken);

        sessions.Count.ShouldBe(2);
        sessions[0].UserAgent.ShouldBe("Phone/2.0");
        sessions[0].LastActiveAtUtc.ShouldBeGreaterThan(sessions[0].StartedAtUtc);
        sessions[0].Current.ShouldBeFalse();
        sessions[1].UserAgent.ShouldBe("Laptop/1.0");
        sessions[1].Current.ShouldBeTrue();
        sessions.ShouldAllBe(s => s.AuthMethod == "pwd" && s.ExpiresAtUtc > s.LastActiveAtUtc);

        (await SessionsAsync(phone, rotated.AccessToken)).Single(s => s.Current).UserAgent.ShouldBe("Phone/2.0");
    }

    [Fact]
    public async Task Signing_out_another_device_kills_its_refresh_and_access_tokens_only()
    {
        var laptop = ClientFor("Laptop/1.0");
        var phone = ClientFor("Phone/2.0");
        var email = await laptop.RegisterVerifiedAsync(factory);
        var onLaptop = await laptop.LoginAsync(email);
        var onPhone = await phone.LoginAsync(email);
        var phoneSession = (await SessionsAsync(laptop, onLaptop.AccessToken)).Single(s => !s.Current).Id;

        (await laptop.DeleteAsync($"/api/v1/users/me/sessions/{phoneSession}", onLaptop.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await phone.GetAsync("/api/v1/users/me", onPhone.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await phone.RefreshAsync(onPhone.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await laptop.GetAsync("/api/v1/users/me", onLaptop.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await SessionsAsync(laptop, onLaptop.AccessToken)).ShouldHaveSingleItem().Current.ShouldBeTrue();

        // Already gone: 404.
        (await laptop.DeleteAsync($"/api/v1/users/me/sessions/{phoneSession}", onLaptop.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Another_users_session_is_not_found_and_keeps_working()
    {
        var client = factory.CreateClient();
        var alice = await client.LoginAsync(await client.RegisterVerifiedAsync(factory));
        var bob = await client.LoginAsync(await client.RegisterVerifiedAsync(factory));
        var bobSession = (await SessionsAsync(client, bob.AccessToken)).Single().Id;

        (await client.DeleteAsync($"/api/v1/users/me/sessions/{bobSession}", alice.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await client.DeleteAsync($"/api/v1/users/me/sessions/{Guid.NewGuid()}", alice.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        (await client.GetAsync("/api/v1/users/me", bob.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await client.RefreshAsync(bob.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Sessions_require_a_signed_in_user()
    {
        var client = factory.CreateClient();
        (await client.GetAsync("/api/v1/users/me/sessions")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.DeleteAsync($"/api/v1/users/me/sessions/{Guid.NewGuid()}")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
