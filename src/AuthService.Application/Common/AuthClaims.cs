namespace AuthService.Application.Common;

/// <summary>Claim names used in access tokens. Short JWT-registered names are used where they exist.</summary>
public static class AuthClaims
{
    public const string Subject = "sub";
    public const string Email = "email";
    public const string EmailVerified = "email_verified";
    public const string Role = "role";
    public const string Permission = "permission";
    public const string JwtId = "jti";
    public const string SessionId = "sid";
    public const string SecurityStamp = "sst";
    public const string AuthMethod = "amr";
    public const string Scope = "scope";
    public const string ClientId = "client_id";
    public const string TokenUse = "token_use";
}

public static class AuthMethods
{
    public const string Password = "pwd";
    public const string Mfa = "mfa";
    public const string ExternalPrefix = "ext:";
}
