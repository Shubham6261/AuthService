using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Dtos;
using AuthService.Application.Security;
using AuthService.Domain.Auditing;
using AuthService.Domain.Tokens;
using AuthService.Domain.Users;

namespace AuthService.Application.Services;

/// <summary>
/// Turns a successful Google/GitHub login into a local user and then into this service's own tokens.
/// The provider's tokens are never handed to clients; downstream services only ever see our JWTs.
/// </summary>
public sealed class ExternalLoginService(
    IUserRepository users,
    IRoleRepository roles,
    IOneTimeTokenRepository oneTimeTokens,
    IUnitOfWork unitOfWork,
    AuthenticationService authentication,
    AuditTrail audit,
    TimeProvider time)
{
    private static readonly TimeSpan ExchangeCodeLifetime = TimeSpan.FromMinutes(1);

    private DateTime Now => time.GetUtcNow().UtcDateTime;

    /// <summary>Finds the user linked to the external account, links by verified email, or creates a new user.</summary>
    public async Task<Result<User>> ResolveUserAsync(ExternalLoginInfo info, CancellationToken ct)
    {
        var provider = info.Provider.ToLowerInvariant();
        var user = await users.FindByExternalLoginAsync(provider, info.ProviderKey, ct);
        if (user is null)
        {
            if (string.IsNullOrWhiteSpace(info.Email))
            {
                return Errors.ExternalEmailRequired;
            }

            user = await users.FindByEmailAsync(info.Email, ct);
            if (user is not null)
            {
                // Auto-linking by email is only safe when the provider has verified the address.
                if (!info.EmailVerified)
                {
                    return Errors.ExternalEmailNotVerified;
                }

                user.ClearUnverifiedPassword(Now);
                user.ConfirmEmail(Now);
            }
            else
            {
                user = new User(info.Email, Now);
                if (info.EmailVerified)
                {
                    user.ConfirmEmail(Now);
                }

                var defaultRole = await roles.FindByNameAsync(Roles.User, ct);
                if (defaultRole is not null)
                {
                    user.AddRole(defaultRole, Now);
                }

                users.Add(user);
                audit.Record(AuditEvents.UserRegistered, user.Id, details: $"provider={provider}");
            }

            users.AddExternalLogin(new ExternalLogin(user.Id, provider, info.ProviderKey, info.Email, Now));
            audit.Record(AuditEvents.ExternalLoginLinked, user.Id, details: $"provider={provider}");
        }

        if (user.IsDisabled)
        {
            audit.Record(AuditEvents.LoginFailed, user.Id, details: $"provider={provider};disabled");
            await unitOfWork.SaveChangesAsync(ct);
            return Errors.InvalidCredentials;
        }

        await unitOfWork.SaveChangesAsync(ct);
        return user;
    }

    /// <summary>Signs the user in directly and returns tokens (used when the caller wants JSON, e.g. from a test or CLI).</summary>
    public Task<TokenResponse> IssueTokensAsync(User user, string provider, CancellationToken ct) =>
        authentication.SignInExternalAsync(user, provider.ToLowerInvariant(), ct);

    /// <summary>
    /// For browser apps: instead of putting tokens in a redirect URL (they would end up in history and logs),
    /// we redirect with a one-time code valid for 60 seconds, and the app exchanges it with a POST.
    /// </summary>
    public async Task<string> CreateExchangeCodeAsync(User user, string provider, CancellationToken ct)
    {
        var raw = SecureToken.Generate();
        oneTimeTokens.Add(OneTimeToken.Create(user.Id, OneTimeTokenPurpose.ExternalLoginExchange, SecureToken.Hash(raw), Now, ExchangeCodeLifetime, provider.ToLowerInvariant()));
        await unitOfWork.SaveChangesAsync(ct);
        return raw;
    }

    public async Task<Result<TokenResponse>> ExchangeCodeAsync(string code, CancellationToken ct)
    {
        var token = await oneTimeTokens.FindByHashAsync(SecureToken.Hash(code), OneTimeTokenPurpose.ExternalLoginExchange, ct);
        if (token is null || !token.IsUsable(Now))
        {
            return Errors.InvalidOrExpiredToken;
        }

        var user = await users.FindByIdAsync(token.UserId, ct);
        if (user is null || user.IsDisabled)
        {
            return Errors.InvalidOrExpiredToken;
        }

        token.Consume(Now);
        return await authentication.SignInExternalAsync(user, token.Data ?? "external", ct);
    }
}
