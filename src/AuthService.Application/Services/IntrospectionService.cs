using System.Text.Json.Serialization;
using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Security;

namespace AuthService.Application.Services;

/// <summary>RFC 7662 introspection response. Inactive tokens return only {"active": false}.</summary>
public sealed record IntrospectionResponse
{
    [JsonPropertyName("active")]
    public bool Active { get; init; }

    [JsonPropertyName("token_type"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TokenType { get; init; }

    [JsonPropertyName("scope"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Scope { get; init; }

    [JsonPropertyName("client_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ClientId { get; init; }

    [JsonPropertyName("sub"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Subject { get; init; }

    [JsonPropertyName("username"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Username { get; init; }

    [JsonPropertyName("exp"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ExpiresAt { get; init; }

    [JsonPropertyName("iat"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? IssuedAt { get; init; }

    [JsonPropertyName("iss"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Issuer { get; init; }

    [JsonPropertyName("aud"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Audience { get; init; }

    [JsonPropertyName("jti"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? JwtId { get; init; }

    [JsonPropertyName("sid"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SessionId { get; init; }

    [JsonPropertyName("roles"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? Roles { get; init; }

    public static IntrospectionResponse Inactive { get; } = new() { Active = false };
}

/// <summary>Lets resource servers ask "is this token still valid right now?" (covers revocation, unlike local JWT checks).</summary>
public sealed class IntrospectionService(
    IAccessTokenValidator accessTokenValidator,
    IRefreshTokenRepository refreshTokens,
    TimeProvider time)
{
    public async Task<IntrospectionResponse> IntrospectAsync(string? token, string? tokenTypeHint, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Length > 8192)
        {
            return IntrospectionResponse.Inactive;
        }

        // The hint only changes the order we try things (RFC 7662 section 2.1).
        if (tokenTypeHint == "refresh_token")
        {
            return await TryRefreshTokenAsync(token, ct) ?? await TryAccessTokenAsync(token, ct) ?? IntrospectionResponse.Inactive;
        }

        return await TryAccessTokenAsync(token, ct) ?? await TryRefreshTokenAsync(token, ct) ?? IntrospectionResponse.Inactive;
    }

    private async Task<IntrospectionResponse?> TryAccessTokenAsync(string token, CancellationToken ct)
    {
        if (token.Count(c => c == '.') != 2)
        {
            return null;
        }

        var principal = await accessTokenValidator.ValidateAsync(token, ct);
        if (principal is null)
        {
            return null;
        }

        string? Claim(string type) => principal.FindFirst(type)?.Value;
        long? Number(string type) => long.TryParse(Claim(type), out var n) ? n : null;
        var roles = principal.FindAll(AuthClaims.Role).Select(c => c.Value).ToList();

        return new IntrospectionResponse
        {
            Active = true,
            TokenType = "access_token",
            Scope = Claim(AuthClaims.Scope),
            ClientId = Claim(AuthClaims.ClientId),
            Subject = Claim(AuthClaims.Subject),
            Username = Claim(AuthClaims.Email),
            ExpiresAt = Number("exp"),
            IssuedAt = Number("iat"),
            Issuer = Claim("iss"),
            Audience = Claim("aud"),
            JwtId = Claim(AuthClaims.JwtId),
            SessionId = Claim(AuthClaims.SessionId),
            Roles = roles.Count > 0 ? roles : null,
        };
    }

    private async Task<IntrospectionResponse?> TryRefreshTokenAsync(string token, CancellationToken ct)
    {
        var stored = await refreshTokens.FindByHashAsync(SecureToken.Hash(token), ct);
        if (stored is null || !stored.IsActive(time.GetUtcNow().UtcDateTime))
        {
            return null;
        }

        return new IntrospectionResponse
        {
            Active = true,
            TokenType = "refresh_token",
            Subject = stored.UserId.ToString(),
            ExpiresAt = new DateTimeOffset(DateTime.SpecifyKind(stored.ExpiresAtUtc, DateTimeKind.Utc)).ToUnixTimeSeconds(),
            IssuedAt = new DateTimeOffset(DateTime.SpecifyKind(stored.CreatedAtUtc, DateTimeKind.Utc)).ToUnixTimeSeconds(),
            SessionId = stored.FamilyId.ToString(),
        };
    }
}
