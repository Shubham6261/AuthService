using System.Net;
using System.Security.Cryptography;
using AuthService.IntegrationTests.Infrastructure;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthService.IntegrationTests;

public class DiscoveryTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    [Fact]
    public async Task Openid_configuration_lists_the_endpoints()
    {
        var response = await _client.GetAsync("/.well-known/openid-configuration");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Headers.CacheControl!.Public.ShouldBeTrue();
        var doc = await response.JsonAsync();
        doc.GetProperty("issuer").GetString().ShouldBe("http://localhost");
        doc.GetProperty("jwks_uri").GetString().ShouldBe("http://localhost/.well-known/jwks.json");
        doc.GetProperty("token_endpoint").GetString().ShouldBe("http://localhost/oauth/token");
        doc.GetProperty("introspection_endpoint").GetString().ShouldBe("http://localhost/oauth/introspect");
        doc.GetProperty("userinfo_endpoint").GetString().ShouldBe("http://localhost/api/v1/users/me");
        doc.GetProperty("id_token_signing_alg_values_supported").EnumerateArray().Select(e => e.GetString()).ShouldBe(["RS256"]);
        doc.GetProperty("grant_types_supported").EnumerateArray().Select(e => e.GetString()).ShouldNotContain("password");
    }

    [Fact]
    public async Task Jwks_publishes_only_public_rsa_keys()
    {
        var jwks = await (await _client.GetAsync("/.well-known/jwks.json")).JsonAsync();
        var key = jwks.GetProperty("keys")[0];

        key.GetProperty("kty").GetString().ShouldBe("RSA");
        key.GetProperty("use").GetString().ShouldBe("sig");
        key.GetProperty("alg").GetString().ShouldBe("RS256");
        key.TryGetProperty("d", out _).ShouldBeFalse();
        key.TryGetProperty("p", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task A_downstream_service_can_verify_our_token_using_only_the_jwks()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var session = await _client.LoginAsync(email);
        var jwks = new JsonWebKeySet(await _client.GetStringAsync("/.well-known/jwks.json"));

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(session.AccessToken, new TokenValidationParameters
        {
            ValidIssuer = "http://localhost",
            ValidAudience = "test-api",
            IssuerSigningKeys = jwks.GetSigningKeys(),
        });

        result.IsValid.ShouldBeTrue(result.Exception?.Message);
        jwks.Keys.Select(k => k.Kid).ShouldContain(new JsonWebToken(session.AccessToken).Kid);
    }

    [Fact]
    public async Task Token_signed_by_another_key_is_rejected()
    {
        using var rsa = RSA.Create(2048);
        var forged = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "http://localhost",
            Audience = "test-api",
            Expires = DateTime.UtcNow.AddMinutes(5),
            Claims = new Dictionary<string, object> { ["sub"] = Guid.NewGuid().ToString(), ["token_use"] = "user", ["jti"] = "x" },
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(rsa) { KeyId = "attacker" }, SecurityAlgorithms.RsaSha256),
        });

        (await _client.GetAsync("/api/v1/users/me", forged)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
