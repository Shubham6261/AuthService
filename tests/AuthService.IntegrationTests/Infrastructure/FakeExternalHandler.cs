using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthService.IntegrationTests.Infrastructure;

/// <summary>
/// Stands in for the external cookie that the Google/GitHub handler would write after a real OAuth round trip.
/// The identity comes from X-Test-External-* headers; no header means "not signed in externally".
/// </summary>
public sealed class FakeExternalHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder), IAuthenticationSignOutHandler
{
    public const string IdHeader = "X-Test-External-Id";
    public const string EmailHeader = "X-Test-External-Email";
    public const string VerifiedHeader = "X-Test-External-Verified";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var id = Request.Headers[IdHeader].ToString();
        if (string.IsNullOrEmpty(id))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, id) };
        if (Request.Headers[EmailHeader].ToString() is { Length: > 0 } email)
        {
            claims.Add(new Claim(ClaimTypes.Email, email));
        }

        claims.Add(new Claim("email_verified", Request.Headers[VerifiedHeader].ToString() == "false" ? "false" : "true"));
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name));
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name)));
    }

    public Task SignOutAsync(AuthenticationProperties? properties) => Task.CompletedTask;
}
