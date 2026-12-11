using System.Net;
using System.Net.Http.Json;
using System.Web;
using AuthService.Application.Dtos;
using AuthService.IntegrationTests.Infrastructure;
using Microsoft.IdentityModel.JsonWebTokens;

namespace AuthService.IntegrationTests;

public class ExternalLoginTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private readonly HttpClient _client = factory.CreateNoRedirectClient();

    private static HttpRequestMessage Callback(string url, string id, string? email, bool verified = true)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Add(FakeExternalHandler.IdHeader, id);
        if (email is not null)
        {
            request.Headers.Add(FakeExternalHandler.EmailHeader, email);
        }

        request.Headers.Add(FakeExternalHandler.VerifiedHeader, verified ? "true" : "false");
        return request;
    }

    [Fact]
    public async Task Configured_providers_are_listed()
    {
        var providers = await _client.GetFromJsonAsync<List<string>>("/api/v1/auth/external/providers");
        providers.ShouldBe(["google", "github"], ignoreOrder: true);
    }

    [Theory]
    [InlineData("google", "accounts.google.com")]
    [InlineData("github", "github.com")]
    public async Task Challenge_redirects_to_the_provider_with_pkce_and_state(string provider, string host)
    {
        var response = await _client.GetAsync($"/api/v1/auth/external/{provider}");

        response.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        var location = response.Headers.Location!;
        location.Host.ShouldBe(host);
        var query = HttpUtility.ParseQueryString(location.Query);
        query["response_type"].ShouldBe("code");
        query["code_challenge_method"].ShouldBe("S256");
        query["code_challenge"].ShouldNotBeNullOrEmpty();
        query["state"].ShouldNotBeNullOrEmpty();
        query["redirect_uri"].ShouldBe($"http://localhost/signin-{provider}");
        response.Headers.GetValues("Set-Cookie").ShouldContain(c => c.Contains(".AspNetCore.Correlation.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Unknown_provider_is_404_and_foreign_return_url_is_400()
    {
        (await _client.GetAsync("/api/v1/auth/external/facebook")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await _client.GetAsync("/api/v1/auth/external/google?returnUrl=https://evil.example/steal")).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await _client.GetAsync("/api/v1/auth/external/google?returnUrl=https://app.test/auth/callback")).StatusCode.ShouldBe(HttpStatusCode.Redirect);
    }

    [Fact]
    public async Task Callback_without_an_external_identity_is_401()
    {
        (await _client.GetAsync("/api/v1/auth/external/callback?provider=google")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Callback_creates_a_user_and_returns_our_own_tokens()
    {
        var email = ApiTestExtensions.UniqueEmail("google");

        var response = await _client.SendAsync(Callback("/api/v1/auth/external/callback?provider=google", "google-sub-1", email));

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var tokens = (await response.Content.ReadFromJsonAsync<TokenResponse>())!;
        var jwt = new JsonWebToken(tokens.AccessToken);
        jwt.GetClaim("email").Value.ShouldBe(email);
        jwt.GetClaim("amr").Value.ShouldBe("ext:google");
        jwt.Issuer.ShouldBe("http://localhost");

        var me = (await (await _client.GetAsync("/api/v1/users/me", tokens.AccessToken)).Content.ReadFromJsonAsync<UserProfileResponse>())!;
        me.ExternalLogins.ShouldBe(["google"]);
        me.HasPassword.ShouldBeFalse();
        me.EmailConfirmed.ShouldBeTrue();

        // Logging in again with the same Google account gives the same user.
        var again = (await (await _client.SendAsync(Callback("/api/v1/auth/external/callback?provider=google", "google-sub-1", email))).Content.ReadFromJsonAsync<TokenResponse>())!;
        new JsonWebToken(again.AccessToken).Subject.ShouldBe(jwt.Subject);
    }

    [Fact]
    public async Task Callback_with_return_url_redirects_with_a_one_time_code_that_can_be_exchanged_once()
    {
        var email = ApiTestExtensions.UniqueEmail("gh");
        var returnUrl = Uri.EscapeDataString("https://app.test/auth/callback");

        var response = await _client.SendAsync(Callback($"/api/v1/auth/external/callback?provider=github&returnUrl={returnUrl}", "gh-42", email));

        response.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        var location = response.Headers.Location!;
        location.GetLeftPart(UriPartial.Path).ShouldBe("https://app.test/auth/callback");
        location.Query.ShouldNotContain("access_token");
        var code = HttpUtility.ParseQueryString(location.Query)["code"]!;

        var exchange = await _client.PostAsJsonAsync("/api/v1/auth/external/exchange", new { code });
        exchange.StatusCode.ShouldBe(HttpStatusCode.OK);
        new JsonWebToken((await exchange.Content.ReadFromJsonAsync<TokenResponse>())!.AccessToken).GetClaim("amr").Value.ShouldBe("ext:github");

        (await _client.PostAsJsonAsync("/api/v1/auth/external/exchange", new { code })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Links_to_an_existing_password_account_with_the_same_verified_email()
    {
        var client = factory.CreateClient();
        var email = await client.RegisterVerifiedAsync(factory);
        var local = await client.LoginAsync(email);

        var external = (await (await _client.SendAsync(Callback("/api/v1/auth/external/callback?provider=google", "google-link-1", email))).Content.ReadFromJsonAsync<TokenResponse>())!;

        new JsonWebToken(external.AccessToken).Subject.ShouldBe(new JsonWebToken(local.AccessToken).Subject);
        await client.LoginAsync(email);
    }

    [Fact]
    public async Task Unverified_provider_email_is_not_linked_to_an_existing_account()
    {
        var client = factory.CreateClient();
        var email = await client.RegisterVerifiedAsync(factory);

        var response = await _client.SendAsync(Callback("/api/v1/auth/external/callback?provider=google", "google-unverified", email, verified: false));

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task Provider_without_email_is_rejected()
    {
        var response = await _client.SendAsync(Callback("/api/v1/auth/external/callback?provider=google", "google-no-email", null));
        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }
}
