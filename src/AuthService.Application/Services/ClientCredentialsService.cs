using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Dtos;
using AuthService.Application.Security;
using AuthService.Domain.Auditing;
using AuthService.Domain.Clients;

namespace AuthService.Application.Services;

/// <summary>OAuth 2.0 client-credentials grant for service-to-service calls (RFC 6749 section 4.4).</summary>
public sealed class ClientCredentialsService(
    IServiceClientRepository clients,
    IUnitOfWork unitOfWork,
    IAccessTokenIssuer accessTokens,
    AuditTrail audit,
    TimeProvider time)
{
    public async Task<CreateClientResponse> CreateClientAsync(CreateClientRequest request, CancellationToken ct)
    {
        var clientId = "svc_" + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8));
        var secret = SecureToken.Generate();
        var client = new ServiceClient(clientId, request.Name, SecureToken.Hash(secret), request.Scopes, time.GetUtcNow().UtcDateTime);
        clients.Add(client);
        audit.Record(AuditEvents.ClientCreated, null, clientId, $"name={request.Name}");
        await unitOfWork.SaveChangesAsync(ct);

        // The secret is returned exactly once; only its hash is stored.
        return new CreateClientResponse(clientId, secret, client.Name, client.ScopeList());
    }

    /// <summary>Checks client_id/client_secret. The comparison is constant-time.</summary>
    public async Task<ServiceClient?> AuthenticateAsync(string? clientId, string? clientSecret, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrEmpty(clientSecret) || clientId.Length > 100 || clientSecret.Length > 200)
        {
            return null;
        }

        var client = await clients.FindByClientIdAsync(clientId, ct);
        if (client is null || !client.IsActive || !SecureToken.FixedTimeEquals(client.SecretHash, SecureToken.Hash(clientSecret)))
        {
            audit.Record(AuditEvents.ClientAuthFailed, null, clientId);
            await unitOfWork.SaveChangesAsync(ct);
            return null;
        }

        return client;
    }

    public async Task<Result<TokenResponse>> IssueTokenAsync(string? clientId, string? clientSecret, string? scope, CancellationToken ct)
    {
        var client = await AuthenticateAsync(clientId, clientSecret, ct);
        if (client is null)
        {
            return Errors.InvalidClient;
        }

        var allowed = client.ScopeList();
        var requested = string.IsNullOrWhiteSpace(scope)
            ? allowed
            : scope.Split(' ', StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.Ordinal).ToList();

        if (requested.Any(s => !allowed.Contains(s, StringComparer.Ordinal)))
        {
            return Errors.InvalidScope;
        }

        var token = await accessTokens.IssueForClientAsync(client, requested, ct);
        audit.Record(AuditEvents.ClientTokenIssued, null, client.ClientId, $"scope={string.Join(' ', requested)}");
        await unitOfWork.SaveChangesAsync(ct);
        AuthTelemetry.TokensIssued.Add(1, new KeyValuePair<string, object?>("grant", "client_credentials"));

        // No refresh token for client credentials: the client can always ask again with its secret (RFC 6749 4.4.3).
        return new TokenResponse(token.Token, "Bearer", token.ExpiresInSeconds, null, string.Join(' ', requested));
    }
}
