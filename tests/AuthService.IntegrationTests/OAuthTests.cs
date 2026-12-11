using System.Net;
using System.Net.Http.Json;
using AuthService.Application.Dtos;
using AuthService.IntegrationTests.Infrastructure;
using Microsoft.IdentityModel.JsonWebTokens;

namespace AuthService.IntegrationTests;

public class OAuthTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private async Task<CreateClientResponse> CreateClientAsync(params string[] scopes)
    {
        var admin = await _client.LoginAsync(AuthApiFactory.AdminEmail, AuthApiFactory.AdminPassword);
        var response = await _client.PostAsync("/api/v1/admin/clients", admin.AccessToken, new { name = "orders-service", scopes });
        response.StatusCode.ShouldBe(HttpStatusCode.Created);
        return (await response.Content.ReadFromJsonAsync<CreateClientResponse>())!;
    }

    [Fact]
    public async Task Client_credentials_with_basic_auth_returns_a_scoped_token()
    {
        var client = await CreateClientAsync("orders:read", "orders:write");

        var response = await _client.PostFormAsync("/oauth/token", new() { ["grant_type"] = "client_credentials", ["scope"] = "orders:read" }, (client.ClientId, client.ClientSecret));

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Headers.CacheControl!.NoStore.ShouldBeTrue();
        var token = (await response.Content.ReadFromJsonAsync<TokenResponse>())!;
        token.Scope.ShouldBe("orders:read");
        token.RefreshToken.ShouldBeNull();
        var jwt = new JsonWebToken(token.AccessToken);
        jwt.Subject.ShouldBe(client.ClientId);
        jwt.GetClaim("client_id").Value.ShouldBe(client.ClientId);
    }

    [Fact]
    public async Task Client_credentials_with_form_secret_works()
    {
        var client = await CreateClientAsync("orders:read");

        var response = await _client.PostFormAsync("/oauth/token", new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = client.ClientId,
            ["client_secret"] = client.ClientSecret,
        });

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await response.Content.ReadFromJsonAsync<TokenResponse>())!.Scope.ShouldBe("orders:read");
    }

    [Fact]
    public async Task Wrong_secret_is_invalid_client_with_401_and_www_authenticate()
    {
        var client = await CreateClientAsync("orders:read");

        var response = await _client.PostFormAsync("/oauth/token", new() { ["grant_type"] = "client_credentials" }, (client.ClientId, "wrong-secret"));

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        response.Headers.WwwAuthenticate.ToString().ShouldContain("Basic");
        (await response.JsonAsync()).GetProperty("error").GetString().ShouldBe("invalid_client");
    }

    [Fact]
    public async Task Scope_outside_the_allowed_list_is_invalid_scope()
    {
        var client = await CreateClientAsync("orders:read");

        var response = await _client.PostFormAsync("/oauth/token", new() { ["grant_type"] = "client_credentials", ["scope"] = "orders:delete" }, (client.ClientId, client.ClientSecret));

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.JsonAsync()).GetProperty("error").GetString().ShouldBe("invalid_scope");
    }

    [Theory]
    [InlineData("password", "unsupported_grant_type")]
    [InlineData("authorization_code", "unsupported_grant_type")]
    [InlineData("", "invalid_request")]
    public async Task Unsupported_or_missing_grant_type(string grantType, string expectedError)
    {
        var response = await _client.PostFormAsync("/oauth/token", new() { ["grant_type"] = grantType, ["username"] = "a@test.com", ["password"] = "x" });

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.JsonAsync()).GetProperty("error").GetString().ShouldBe(expectedError);
    }

    [Fact]
    public async Task Oauth_endpoints_require_form_encoding()
    {
        foreach (var url in new[] { "/oauth/token", "/oauth/introspect", "/oauth/revoke" })
        {
            var response = await _client.PostAsJsonAsync(url, new { grant_type = "client_credentials" });
            response.StatusCode.ShouldBe(HttpStatusCode.UnsupportedMediaType);
        }
    }

    [Fact]
    public async Task Refresh_token_grant_rotates_and_detects_reuse()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var session = await _client.LoginAsync(email);

        var first = await _client.PostFormAsync("/oauth/token", new() { ["grant_type"] = "refresh_token", ["refresh_token"] = session.RefreshToken! });
        first.StatusCode.ShouldBe(HttpStatusCode.OK);

        var replay = await _client.PostFormAsync("/oauth/token", new() { ["grant_type"] = "refresh_token", ["refresh_token"] = session.RefreshToken! });
        replay.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await replay.JsonAsync()).GetProperty("error").GetString().ShouldBe("invalid_grant");

        var missing = await _client.PostFormAsync("/oauth/token", new() { ["grant_type"] = "refresh_token" });
        (await missing.JsonAsync()).GetProperty("error").GetString().ShouldBe("invalid_request");
    }

    [Fact]
    public async Task Introspection_requires_client_authentication()
    {
        var response = await _client.PostFormAsync("/oauth/introspect", new() { ["token"] = "anything" });

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await response.JsonAsync()).GetProperty("error").GetString().ShouldBe("invalid_client");
    }

    [Fact]
    public async Task Introspection_reports_active_then_inactive_after_logout()
    {
        var resourceServer = await CreateClientAsync("introspect");
        var email = await _client.RegisterVerifiedAsync(factory);
        var session = await _client.LoginAsync(email);
        var credentials = (resourceServer.ClientId, resourceServer.ClientSecret);

        var active = await (await _client.PostFormAsync("/oauth/introspect", new() { ["token"] = session.AccessToken }, credentials)).JsonAsync();
        active.GetProperty("active").GetBoolean().ShouldBeTrue();
        active.GetProperty("username").GetString().ShouldBe(email);
        active.GetProperty("token_type").GetString().ShouldBe("access_token");
        active.GetProperty("iss").GetString().ShouldBe("http://localhost");

        var refresh = await (await _client.PostFormAsync("/oauth/introspect", new() { ["token"] = session.RefreshToken!, ["token_type_hint"] = "refresh_token" }, credentials)).JsonAsync();
        refresh.GetProperty("active").GetBoolean().ShouldBeTrue();
        refresh.GetProperty("token_type").GetString().ShouldBe("refresh_token");

        await _client.PostAsync("/api/v1/auth/logout", session.AccessToken);

        var afterAccess = await (await _client.PostFormAsync("/oauth/introspect", new() { ["token"] = session.AccessToken }, credentials)).JsonAsync();
        afterAccess.GetProperty("active").GetBoolean().ShouldBeFalse();
        afterAccess.EnumerateObject().Count().ShouldBe(1);
        var afterRefresh = await (await _client.PostFormAsync("/oauth/introspect", new() { ["token"] = session.RefreshToken! }, credentials)).JsonAsync();
        afterRefresh.GetProperty("active").GetBoolean().ShouldBeFalse();
    }

    [Fact]
    public async Task Client_token_cannot_call_user_endpoints()
    {
        var client = await CreateClientAsync("orders:read");
        var token = (await (await _client.PostFormAsync("/oauth/token", new() { ["grant_type"] = "client_credentials" }, (client.ClientId, client.ClientSecret))).Content.ReadFromJsonAsync<TokenResponse>())!;

        (await _client.GetAsync("/api/v1/users/me", token.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Revocation_endpoint_revokes_the_refresh_token_family_and_always_returns_200()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var session = await _client.LoginAsync(email);

        (await _client.PostFormAsync("/oauth/revoke", new() { ["token"] = session.RefreshToken! })).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await _client.PostFormAsync("/oauth/revoke", new() { ["token"] = "unknown-token" })).StatusCode.ShouldBe(HttpStatusCode.OK);

        (await _client.RefreshAsync(session.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.GetAsync("/api/v1/users/me", session.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
