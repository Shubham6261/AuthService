using System.Net.Http.Headers;
using System.Text;
using AuthService.Api.Http;
using AuthService.Api.Security;
using AuthService.Application.Common;
using AuthService.Application.Security;
using AuthService.Application.Services;
using AuthService.Domain.Tokens;
using AuthService.Application.Abstractions;

namespace AuthService.Api.Endpoints;

/// <summary>
/// OAuth 2.0 endpoints (form-encoded, as the RFCs require):
/// - /oauth/token       grant_type = client_credentials | refresh_token   (RFC 6749)
/// - /oauth/introspect  token status for resource servers                 (RFC 7662)
/// - /oauth/revoke      revoke a refresh token                            (RFC 7009)
/// Routing only accepts application/x-www-form-urlencoded here (other content types get 415).
/// </summary>
public static class OAuthEndpoints
{
    public static IEndpointRouteBuilder MapOAuthEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/oauth").WithTags("OAuth 2.0");

        group.MapPost("/token", HandleTokenAsync)
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.Token))
            .Accepts<Dictionary<string, string>>("application/x-www-form-urlencoded")
            .WithSummary("Token endpoint. Supports client_credentials and refresh_token. The password grant is deliberately not supported.");

        group.MapPost("/introspect", HandleIntrospectAsync)
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.Token))
            .Accepts<Dictionary<string, string>>("application/x-www-form-urlencoded")
            .WithSummary("Token introspection (RFC 7662). Requires client authentication (HTTP Basic or form).");

        group.MapPost("/revoke", HandleRevokeAsync)
            .WithMetadata(new AuthRateLimitMetadata(AuthRateLimitRules.Token))
            .Accepts<Dictionary<string, string>>("application/x-www-form-urlencoded")
            .WithSummary("Token revocation (RFC 7009) for refresh tokens. Always 200.");

        return app;
    }

    private static async Task<IResult> HandleTokenAsync(
        HttpRequest request,
        ClientCredentialsService clients,
        AuthenticationService auth,
        CancellationToken ct)
    {
        var form = await request.ReadFormAsync(ct);
        var grantType = form["grant_type"].ToString();
        switch (grantType)
        {
            case "client_credentials":
            {
                var (clientId, clientSecret) = ReadClientCredentials(request, form);
                var result = await clients.IssueTokenAsync(clientId, clientSecret, form["scope"].ToString(), ct);
                return result.IsSuccess ? TypedResults.Ok(result.Value) : WithBasicChallenge(request, result.Error!);
            }

            case "refresh_token":
            {
                var refreshToken = form["refresh_token"].ToString();
                if (string.IsNullOrWhiteSpace(refreshToken) || refreshToken.Length > 512)
                {
                    return Errors.InvalidRequest("refresh_token is required.").ToOAuthError();
                }

                var result = await auth.RefreshAsync(refreshToken, ct);
                return result.IsSuccess ? TypedResults.Ok(result.Value) : result.Error!.ToOAuthError();
            }

            case "":
                return Errors.InvalidRequest("grant_type is required.").ToOAuthError();

            default:
                // Includes "password": see README "Why no password grant".
                return Errors.UnsupportedGrantType.ToOAuthError();
        }
    }

    private static async Task<IResult> HandleIntrospectAsync(
        HttpRequest request,
        ClientCredentialsService clients,
        IntrospectionService introspection,
        CancellationToken ct)
    {
        var form = await request.ReadFormAsync(ct);
        var (clientId, clientSecret) = ReadClientCredentials(request, form);
        if (await clients.AuthenticateAsync(clientId, clientSecret, ct) is null)
        {
            return WithBasicChallenge(request, Errors.InvalidClient);
        }

        return TypedResults.Ok(await introspection.IntrospectAsync(form["token"].ToString(), form["token_type_hint"].ToString(), ct));
    }

    private static async Task<IResult> HandleRevokeAsync(
        HttpRequest request,
        IRefreshTokenRepository refreshTokens,
        ITokenRevocationStore revocations,
        IUnitOfWork unitOfWork,
        TimeProvider time,
        CancellationToken ct)
    {
        var form = await request.ReadFormAsync(ct);
        var token = form["token"].ToString();
        if (!string.IsNullOrWhiteSpace(token) && token.Length <= 512)
        {
            var stored = await refreshTokens.FindByHashAsync(SecureToken.Hash(token), ct);
            if (stored is not null)
            {
                var now = time.GetUtcNow().UtcDateTime;
                foreach (var member in await refreshTokens.GetActiveByFamilyAsync(stored.FamilyId, now, ct))
                {
                    member.Revoke(RevocationReasons.ClientRevocation, now);
                }

                await revocations.RevokeSessionAsync(stored.FamilyId, ct);
                await unitOfWork.SaveChangesAsync(ct);
            }
        }

        // RFC 7009: respond 200 even for unknown tokens, so the endpoint cannot be used to test tokens.
        return TypedResults.Ok();
    }

    /// <summary>client_secret_basic (Authorization: Basic) is preferred; client_secret_post (form fields) is accepted.</summary>
    internal static (string? ClientId, string? ClientSecret) ReadClientCredentials(HttpRequest request, IFormCollection form)
    {
        if (AuthenticationHeaderValue.TryParse(request.Headers.Authorization, out var header)
            && string.Equals(header.Scheme, "Basic", StringComparison.OrdinalIgnoreCase)
            && header.Parameter is not null)
        {
            try
            {
                var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(header.Parameter));
                var separator = decoded.IndexOf(':', StringComparison.Ordinal);
                if (separator > 0)
                {
                    return (Uri.UnescapeDataString(decoded[..separator]), Uri.UnescapeDataString(decoded[(separator + 1)..]));
                }
            }
            catch (FormatException)
            {
                return (null, null);
            }
        }

        return (form["client_id"].ToString(), form["client_secret"].ToString());
    }

    private static IResult WithBasicChallenge(HttpRequest request, Error error)
    {
        if (error.Code == "invalid_client")
        {
            request.HttpContext.Response.Headers.WWWAuthenticate = "Basic realm=\"oauth\"";
        }

        return error.ToOAuthError();
    }
}
