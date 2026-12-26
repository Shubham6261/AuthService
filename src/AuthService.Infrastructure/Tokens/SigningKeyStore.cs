using System.Security.Cryptography;
using AuthService.Application.Abstractions;
using AuthService.Application.Options;
using AuthService.Domain.Keys;
using AuthService.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AuthService.Infrastructure.Tokens;

/// <summary>
/// Manages the RSA keys that sign access tokens.
/// - Keys live in the database (private key encrypted), so every instance signs and validates with the same set.
/// - Each instance caches the keys in memory for a short time (Jwt:KeyCacheSeconds) to avoid a DB hit per request.
/// - Rotation creates a new active key and retires the old one; retired keys stay in JWKS for a grace period so
///   tokens signed just before the rotation keep validating.
/// - The key id (kid) is the RFC 7638 JWK thumbprint.
/// </summary>
public sealed class SigningKeyStore(
    IServiceScopeFactory scopeFactory,
    ISecretProtector protector,
    TimeProvider time,
    IOptions<JwtOptions> options,
    ILogger<SigningKeyStore> logger) : ISigningKeyManager, IDisposable
{
    public const string Algorithm = SecurityAlgorithms.RsaSha256;

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly JwtOptions _options = options.Value;
    private volatile KeySnapshot? _snapshot;

    public async Task<SigningCredentials> GetSigningCredentialsAsync(CancellationToken ct) =>
        (await GetSnapshotAsync(ct)).Signing;

    public async Task<IReadOnlyList<SecurityKey>> GetValidationKeysAsync(CancellationToken ct) =>
        (await GetSnapshotAsync(ct)).ValidationKeys;

    /// <summary>Public keys only, in JWK format, for /.well-known/jwks.json.</summary>
    public async Task<IReadOnlyList<JsonWebKey>> GetPublicJwksAsync(CancellationToken ct) =>
        (await GetSnapshotAsync(ct)).PublicJwks;

    /// <summary>
    /// The JWKS response, serialized once per key snapshot (not once per request), with a strong ETag so clients can
    /// revalidate with If-None-Match and get a 304 without a body.
    /// </summary>
    public async Task<JwksDocument> GetPublicJwksDocumentAsync(CancellationToken ct) =>
        (await GetSnapshotAsync(ct)).PublicJwksDocument;

    /// <summary>Drops the in-memory cache.</summary>
    public void Invalidate() => _snapshot = null;

    /// <summary>
    /// Reload request after a token with an unknown kid. Throttled to once per 10 seconds, so tokens with random
    /// kids cannot be used to hammer the database.
    /// </summary>
    public void RequestRefresh()
    {
        var current = _snapshot;
        if (current is not null && current.LoadedAtUtc.AddSeconds(10) < time.GetUtcNow().UtcDateTime)
        {
            _snapshot = null;
        }
    }

    public async Task<string> RotateAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            using var scope = scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
            var kid = await RotateInternalAsync(db, ct);
            _snapshot = null;
            return kid;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose() => _gate.Dispose();

    private async Task<KeySnapshot> GetSnapshotAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var current = _snapshot;
        if (current is not null && current.LoadedAtUtc.AddSeconds(_options.KeyCacheSeconds) > now)
        {
            return current;
        }

        await _gate.WaitAsync(ct);
        try
        {
            current = _snapshot;
            if (current is not null && current.LoadedAtUtc.AddSeconds(_options.KeyCacheSeconds) > now)
            {
                return current;
            }

            using var scope = scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
            var keys = await db.SigningKeys.AsNoTracking().ToListAsync(ct);
            var active = keys.Where(k => k.IsActive).OrderByDescending(k => k.CreatedAtUtc).FirstOrDefault();

            var tooOld = active is not null && _options.KeyRotationDays > 0 && active.CreatedAtUtc.AddDays(_options.KeyRotationDays) <= now;
            if (active is null || tooOld)
            {
                if (active is null)
                {
                    logger.LogInformation("No signing key found; creating one.");
                }
                else
                {
                    logger.LogInformation("Signing key {Kid} is older than {Days} days; rotating.", active.KeyId, _options.KeyRotationDays);
                }
                await RotateInternalAsync(db, ct);
                keys = await db.SigningKeys.AsNoTracking().ToListAsync(ct);
                active = keys.Where(k => k.IsActive).OrderByDescending(k => k.CreatedAtUtc).First();
            }

            _snapshot = BuildSnapshot(keys, active!, now);
            return _snapshot;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<string> RotateInternalAsync(AuthDbContext db, CancellationToken ct)
    {
        var now = time.GetUtcNow().UtcDateTime;
        using var rsa = RSA.Create(2048);
        var publicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        var privateKey = Convert.ToBase64String(rsa.ExportPkcs8PrivateKey());
        var kid = ComputeKeyId(rsa);

        var retireFor = TimeSpan.FromHours(_options.RetiredKeyPublishHours);
        foreach (var old in await db.SigningKeys.Where(k => k.RetiredAtUtc == null).ToListAsync(ct))
        {
            old.Retire(now, retireFor);
        }

        db.SigningKeys.Add(new SigningKey(kid, Algorithm, protector.Protect(privateKey), publicKey, now));
        await db.SaveChangesAsync(ct);
        logger.LogInformation("Created signing key {Kid}", kid);
        return kid;
    }

    private KeySnapshot BuildSnapshot(IReadOnlyList<SigningKey> keys, SigningKey active, DateTime now)
    {
        var activeRsa = RSA.Create();
        activeRsa.ImportPkcs8PrivateKey(Convert.FromBase64String(protector.Unprotect(active.PrivateKeyProtected)), out _);
        var signing = new SigningCredentials(new RsaSecurityKey(activeRsa) { KeyId = active.KeyId }, Algorithm);

        var validation = new List<SecurityKey>();
        var jwks = new List<JsonWebKey>();
        // Active key first, then retired keys newest first.
        foreach (var key in keys.Where(k => k.IsPublished(now)).OrderBy(k => k.IsActive ? 0 : 1).ThenByDescending(k => k.CreatedAtUtc))
        {
            var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(key.PublicKey), out _);
            var securityKey = new RsaSecurityKey(rsa) { KeyId = key.KeyId };
            validation.Add(securityKey);

            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(securityKey);
            jwk.Use = "sig";
            jwk.Alg = Algorithm;
            jwks.Add(jwk);
        }

        return new KeySnapshot(now, signing, validation, jwks, JwksDocument.Create(jwks));
    }

    internal static string ComputeKeyId(RSA rsa)
    {
        var parameters = rsa.ExportParameters(false);
        var jwk = new JsonWebKey
        {
            Kty = JsonWebAlgorithmsKeyTypes.RSA,
            E = Base64UrlEncoder.Encode(parameters.Exponent),
            N = Base64UrlEncoder.Encode(parameters.Modulus),
        };
        return Base64UrlEncoder.Encode(jwk.ComputeJwkThumbprint());
    }

    private sealed record KeySnapshot(
        DateTime LoadedAtUtc,
        SigningCredentials Signing,
        IReadOnlyList<SecurityKey> ValidationKeys,
        IReadOnlyList<JsonWebKey> PublicJwks,
        JwksDocument PublicJwksDocument);
}

/// <summary>A ready-to-send JWKS body (UTF-8 JSON) and its ETag.</summary>
public sealed class JwksDocument
{
    private JwksDocument(byte[] utf8Json, string etag)
    {
        Utf8Json = utf8Json;
        ETag = etag;
    }

    public byte[] Utf8Json { get; }

    /// <summary>Strong ETag: a hash of the exact bytes, so it changes whenever a key is added or removed.</summary>
    public string ETag { get; }

    public static JwksDocument Create(IReadOnlyList<JsonWebKey> keys)
    {
        using var buffer = new MemoryStream();
        using (var json = new System.Text.Json.Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteStartArray("keys");
            foreach (var key in keys)
            {
                json.WriteStartObject();
                json.WriteString("kty", key.Kty);
                json.WriteString("use", key.Use);
                json.WriteString("alg", key.Alg);
                json.WriteString("kid", key.Kid);
                json.WriteString("n", key.N);
                json.WriteString("e", key.E);
                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteEndObject();
        }

        var bytes = buffer.ToArray();
        var etag = "\"" + Base64UrlEncoder.Encode(SHA256.HashData(bytes).AsSpan(0, 16).ToArray()) + "\"";
        return new JwksDocument(bytes, etag);
    }
}
