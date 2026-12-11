using System.Security.Claims;
using AuthService.Api.Configuration;
using AuthService.Api.Http;
using AuthService.Application.Dtos;
using AuthService.Application.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace AuthService.Api.Endpoints;

/// <summary>
/// External login with Google / GitHub (OAuth 2.0 authorization code flow + PKCE + state):
/// 1. GET /api/v1/auth/external/{provider}  -> 302 to the provider (state and code_challenge added by the handler)
/// 2. provider -> /signin-{provider}         -> the handler checks state, swaps the code (with code_verifier) for tokens,
///                                              reads the profile and stores it in a short-lived "External" cookie
/// 3. -> /api/v1/auth/external/callback       -> we link/create the local user and issue OUR tokens
/// </summary>
public static class ExternalAuthEndpoints
{
    public const string ExternalCookieScheme = "External";

    public static readonly IReadOnlyDictionary<string, string> Providers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["google"] = "Google",
        ["github"] = "GitHub",
    };

    public static IEndpointRouteBuilder MapExternalAuthEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/auth/external").WithTags("External login");

        group.MapGet("/providers", async (IAuthenticationSchemeProvider schemes) =>
            {
                var all = await schemes.GetAllSchemesAsync();
                return TypedResults.Ok(Providers.Where(p => all.Any(s => s.Name == p.Value)).Select(p => p.Key).ToList());
            })
            .WithSummary("External providers configured on this server.");

        group.MapGet("/{provider}", async (string provider, string? returnUrl, IAuthenticationSchemeProvider schemes, IOptions<ExternalAuthOptions> options) =>
            {
                if (!Providers.TryGetValue(provider, out var scheme) || await schemes.GetSchemeAsync(scheme) is null)
                {
                    return TypedResults.Problem(statusCode: StatusCodes.Status404NotFound, title: "Not Found", detail: $"External provider '{provider}' is not configured.");
                }

                if (returnUrl is not null && !IsAllowedReturnUrl(returnUrl, options.Value))
                {
                    return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Bad Request", detail: "returnUrl is not in ExternalAuth:AllowedReturnUrls.");
                }

                var callback = $"/api/v1/auth/external/callback?provider={Uri.EscapeDataString(provider.ToLowerInvariant())}";
                if (returnUrl is not null)
                {
                    callback += $"&returnUrl={Uri.EscapeDataString(returnUrl)}";
                }

                return Results.Challenge(new AuthenticationProperties { RedirectUri = callback }, [scheme]);
            })
            .WithSummary("Start the external login (redirects to Google or GitHub).");

        group.MapGet("/callback", async (HttpContext http, string provider, string? returnUrl, ExternalLoginService external, IOptions<ExternalAuthOptions> options, CancellationToken ct) =>
            {
                var auth = await http.AuthenticateAsync(ExternalCookieScheme);
                await http.SignOutAsync(ExternalCookieScheme);
                if (!auth.Succeeded || auth.Principal is null)
                {
                    return TypedResults.Problem(statusCode: StatusCodes.Status401Unauthorized, title: "Unauthorized", detail: "External login failed or expired.");
                }

                var principal = auth.Principal;
                var providerKey = principal.FindFirstValue(ClaimTypes.NameIdentifier);
                if (string.IsNullOrEmpty(providerKey))
                {
                    return TypedResults.Problem(statusCode: StatusCodes.Status401Unauthorized, title: "Unauthorized", detail: "The provider did not return a user id.");
                }

                var email = principal.FindFirstValue(ClaimTypes.Email);
                var verified = provider.Equals("github", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(principal.FindFirstValue("email_verified"), "true", StringComparison.OrdinalIgnoreCase);

                var resolved = await external.ResolveUserAsync(new ExternalLoginInfo(provider, providerKey, email, verified), ct);
                if (resolved.IsFailure)
                {
                    return resolved.Error!.ToProblem();
                }

                if (returnUrl is not null && IsAllowedReturnUrl(returnUrl, options.Value))
                {
                    var code = await external.CreateExchangeCodeAsync(resolved.Value, provider, ct);
                    var separator = returnUrl.Contains('?', StringComparison.Ordinal) ? '&' : '?';
                    return TypedResults.Redirect($"{returnUrl}{separator}code={Uri.EscapeDataString(code)}");
                }

                return TypedResults.Ok(await external.IssueTokensAsync(resolved.Value, provider, ct));
            })
            .ExcludeFromDescription();

        group.MapPost("/exchange", async (ExternalExchangeRequest request, ExternalLoginService external, CancellationToken ct) =>
                (await external.ExchangeCodeAsync(request.Code, ct)).ToHttp())
            .Validate<ExternalExchangeRequest>()
            .WithSummary("Swap the one-time code from the external-login redirect for tokens.")
            .Produces<TokenResponse>();

        return app;
    }

    /// <summary>Exact match on scheme + host + port and a path prefix, to prevent open redirects.</summary>
    internal static bool IsAllowedReturnUrl(string returnUrl, ExternalAuthOptions options)
    {
        if (!Uri.TryCreate(returnUrl, UriKind.Absolute, out var target) || target.Scheme is not ("https" or "http"))
        {
            return false;
        }

        foreach (var allowed in options.AllowedReturnUrls)
        {
            if (Uri.TryCreate(allowed, UriKind.Absolute, out var a)
                && a.Scheme == target.Scheme
                && string.Equals(a.Host, target.Host, StringComparison.OrdinalIgnoreCase)
                && a.Port == target.Port
                && target.AbsolutePath.StartsWith(a.AbsolutePath, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
