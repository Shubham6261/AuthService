using AuthService.Application.Options;
using AuthService.Infrastructure.Tokens;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AuthService.Api.Endpoints;

/// <summary>
/// Discovery documents so downstream services can validate our tokens on their own:
/// they read jwks_uri from the discovery document, download the public keys and match the JWT "kid".
/// </summary>
public static class WellKnownEndpoints
{
    private static readonly string[] GrantTypes = ["client_credentials", "refresh_token"];
    private static readonly string[] ClientAuthMethods = ["client_secret_basic", "client_secret_post"];
    private static readonly string[] SigningAlgorithms = [SecurityAlgorithms.RsaSha256];
    private static readonly string[] SubjectTypes = ["public"];
    private static readonly string[] ResponseTypes = ["token"];
    private static readonly string[] Scopes = ["openid", "email"];
    private static readonly string[] Claims = ["sub", "email", "email_verified", "role", "permission", "sid", "amr", "scope", "client_id"];

    public static IEndpointRouteBuilder MapWellKnownEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/.well-known/openid-configuration", (IOptions<JwtOptions> jwt, HttpResponse response) =>
            {
                var issuer = jwt.Value.Issuer.TrimEnd('/');
                response.Headers.CacheControl = "public, max-age=3600";
                return TypedResults.Ok(new Dictionary<string, object>
                {
                    ["issuer"] = jwt.Value.Issuer,
                    ["jwks_uri"] = $"{issuer}/.well-known/jwks.json",
                    ["token_endpoint"] = $"{issuer}/oauth/token",
                    ["introspection_endpoint"] = $"{issuer}/oauth/introspect",
                    ["revocation_endpoint"] = $"{issuer}/oauth/revoke",
                    ["userinfo_endpoint"] = $"{issuer}/api/v1/users/me",
                    ["grant_types_supported"] = GrantTypes,
                    ["token_endpoint_auth_methods_supported"] = ClientAuthMethods,
                    ["introspection_endpoint_auth_methods_supported"] = ClientAuthMethods,
                    ["id_token_signing_alg_values_supported"] = SigningAlgorithms,
                    ["subject_types_supported"] = SubjectTypes,
                    ["response_types_supported"] = ResponseTypes,
                    ["scopes_supported"] = Scopes,
                    ["claims_supported"] = Claims,
                });
            })
            .WithTags("Discovery")
            .WithSummary("OpenID Connect discovery document.");

        app.MapGet("/.well-known/jwks.json", async (SigningKeyStore keys, HttpResponse response, CancellationToken ct) =>
            {
                var jwks = await keys.GetPublicJwksAsync(ct);
                response.Headers.CacheControl = "public, max-age=300";
                return TypedResults.Ok(new
                {
                    keys = jwks.Select(k => new { kty = k.Kty, use = k.Use, alg = k.Alg, kid = k.Kid, n = k.N, e = k.E }),
                });
            })
            .WithTags("Discovery")
            .WithSummary("Public signing keys (JWKS). Contains the active key and recently retired keys.");

        return app;
    }
}
