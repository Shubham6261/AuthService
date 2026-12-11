using AuthService.Application.Abstractions;
using AuthService.Application.Options;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Options;

namespace AuthService.Infrastructure.Tokens;

/// <summary>
/// Revocation lists in IDistributedCache (Redis in production, in-memory in tests and single-node dev).
/// Every entry expires on its own once the tokens it protects against have expired, so the store stays small:
/// - jti denylist: until the access token's own expiry;
/// - sid (session) denylist and the user's latest security stamp: for one access-token lifetime.
/// </summary>
public sealed class DistributedCacheRevocationStore(IDistributedCache cache, TimeProvider time, IOptions<JwtOptions> options) : ITokenRevocationStore
{
    private const string Prefix = "authsvc:";
    private static readonly byte[] Marker = [1];
    private readonly JwtOptions _options = options.Value;

    private TimeSpan WindowTtl => _options.AccessTokenLifetime + TimeSpan.FromSeconds(_options.ClockSkewSeconds) + TimeSpan.FromMinutes(1);

    public Task RevokeAccessTokenAsync(string jwtId, DateTime expiresAtUtc, CancellationToken ct)
    {
        var ttl = expiresAtUtc - time.GetUtcNow().UtcDateTime + TimeSpan.FromSeconds(_options.ClockSkewSeconds);
        if (ttl <= TimeSpan.Zero)
        {
            return Task.CompletedTask;
        }

        return cache.SetAsync(Prefix + "jti:" + jwtId, Marker, new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = ttl }, ct);
    }

    public async Task<bool> IsAccessTokenRevokedAsync(string jwtId, CancellationToken ct) =>
        await cache.GetAsync(Prefix + "jti:" + jwtId, ct) is not null;

    public Task RevokeSessionAsync(Guid sessionId, CancellationToken ct) =>
        cache.SetAsync(Prefix + "sid:" + sessionId.ToString("N"), Marker, new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = WindowTtl }, ct);

    public async Task<bool> IsSessionRevokedAsync(Guid sessionId, CancellationToken ct) =>
        await cache.GetAsync(Prefix + "sid:" + sessionId.ToString("N"), ct) is not null;

    public Task PublishSecurityStampAsync(Guid userId, string securityStamp, CancellationToken ct) =>
        cache.SetStringAsync(Prefix + "sst:" + userId.ToString("N"), securityStamp, new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = WindowTtl }, ct);

    public Task<string?> GetSecurityStampAsync(Guid userId, CancellationToken ct) =>
        cache.GetStringAsync(Prefix + "sst:" + userId.ToString("N"), ct);
}
