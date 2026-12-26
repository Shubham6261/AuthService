using System.Security.Cryptography;
using System.Text.Json;
using AuthService.Application.Options;
using AuthService.Infrastructure.Tokens;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AuthService.Api.Endpoints;

/// <summary>
/// Discovery documents so downstream services can validate our tokens on their own:
/// they read jwks_uri from the discovery document, download the public keys and match the JWT "kid".
/// Both documents are read by every downstream service, so they are serialized once (not per request) and sent with
/// an ETag: a client that already has the current version gets a 304 Not Modified with no body.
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

    private const string JsonContentType = "application/json; charset=utf-8";

    public static IEndpointRouteBuilder MapWellKnownEndpoints(this IEndpointRouteBuilder app)
    {
        // Built on first use from the (immutable) Jwt options, then reused for the life of the process.
        var discovery = new Lazy<(byte[] Body, string ETag)>(() => BuildDiscovery(app.ServiceProvider.GetRequiredService<IOptions<JwtOptions>>().Value));

        app.MapGet("/.well-known/openid-configuration", (HttpContext context) =>
                CachedJson(context, discovery.Value.Body, discovery.Value.ETag, "public, max-age=3600"))
            .WithTags("Discovery")
            .WithSummary("OpenID Connect discovery document.")
            .Produces(StatusCodes.Status200OK, contentType: "application/json")
            .Produces(StatusCodes.Status304NotModified);

        app.MapGet("/.well-known/jwks.json", async (SigningKeyStore keys, HttpContext context, CancellationToken ct) =>
            {
                var jwks = await keys.GetPublicJwksDocumentAsync(ct);
                return CachedJson(context, jwks.Utf8Json, jwks.ETag, "public, max-age=300");
            })
            .WithTags("Discovery")
            .WithSummary("Public signing keys (JWKS). Contains the active key and recently retired keys.")
            .Produces(StatusCodes.Status200OK, contentType: "application/json")
            .Produces(StatusCodes.Status304NotModified);

        return app;
    }

    /// <summary>Sends pre-serialized JSON, or 304 when the client's If-None-Match already has this ETag.</summary>
    internal static IResult CachedJson(HttpContext context, byte[] body, string etag, string cacheControl)
    {
        context.Response.Headers.CacheControl = cacheControl;
        context.Response.Headers.ETag = etag;

        foreach (var candidate in context.Request.GetTypedHeaders().IfNoneMatch)
        {
            if (candidate.Equals(Microsoft.Net.Http.Headers.EntityTagHeaderValue.Any) || string.Equals(candidate.Tag.Value, etag, StringComparison.Ordinal))
            {
                return Results.StatusCode(StatusCodes.Status304NotModified);
            }
        }

        return Results.Bytes(body, JsonContentType);
    }

    private static (byte[] Body, string ETag) BuildDiscovery(JwtOptions jwt)
    {
        var issuer = jwt.Issuer.TrimEnd('/');
        var document = new Dictionary<string, object>
        {
            ["issuer"] = jwt.Issuer,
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
        };

        var body = JsonSerializer.SerializeToUtf8Bytes(document);
        var etag = "\"" + Base64UrlEncoder.Encode(SHA256.HashData(body).AsSpan(0, 16).ToArray()) + "\"";
        return (body, etag);
    }
}
