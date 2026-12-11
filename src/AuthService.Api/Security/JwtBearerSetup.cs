using AuthService.Application.Options;
using AuthService.Infrastructure.Tokens;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace AuthService.Api.Security;

/// <summary>
/// Configures the JwtBearer handler to validate our own tokens:
/// - signing keys come from <see cref="SigningKeyStore"/> through a custom configuration manager (no HTTP call to
///   our own JWKS endpoint), so a key rotation is picked up by every instance within Jwt:KeyCacheSeconds;
/// - after the signature/lifetime checks, the revocation store is consulted (jti / sid denylist, security stamp).
/// </summary>
public sealed class ConfigureJwtBearer(
    IOptions<JwtOptions> jwtOptions,
    SigningKeyStore keys,
    AccessTokenRevocationChecker revocationChecker,
    TimeProvider timeProvider) : IConfigureNamedOptions<JwtBearerOptions>
{
    public void Configure(string? name, JwtBearerOptions options)
    {
        if (name == JwtBearerDefaults.AuthenticationScheme)
        {
            Configure(options);
        }
    }

    public void Configure(JwtBearerOptions options)
    {
        var jwt = jwtOptions.Value;
        options.MapInboundClaims = false;
        options.RequireHttpsMetadata = false;
        options.TokenValidationParameters = JwtValidation.CreateParameters(jwt, timeProvider);
        options.ConfigurationManager = new SigningKeyConfigurationManager(keys, jwt.Issuer);
        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = async context =>
            {
                if (await revocationChecker.IsRevokedAsync(context.Principal!, context.HttpContext.RequestAborted))
                {
                    context.Fail("The token has been revoked.");
                }
            },
        };
    }
}

/// <summary>Feeds the JwtBearer handler with keys from the database-backed key store.</summary>
public sealed class SigningKeyConfigurationManager(SigningKeyStore keys, string issuer) : IConfigurationManager<OpenIdConnectConfiguration>
{
    public async Task<OpenIdConnectConfiguration> GetConfigurationAsync(CancellationToken cancel)
    {
        var configuration = new OpenIdConnectConfiguration { Issuer = issuer };
        foreach (var key in await keys.GetValidationKeysAsync(cancel))
        {
            configuration.SigningKeys.Add(key);
        }

        return configuration;
    }

    /// <summary>Called by JwtBearer when a token has an unknown kid (e.g. right after a rotation on another instance).</summary>
    public void RequestRefresh() => keys.RequestRefresh();
}
