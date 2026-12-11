namespace AuthService.Domain.Keys;

/// <summary>
/// RSA key used to sign access tokens. Stored in the database so every API instance signs with the same key.
/// The private key is encrypted at rest. After rotation, a retired key stops signing but stays published in
/// JWKS until <see cref="ExpiresAtUtc"/>, so tokens it already signed can still be verified.
/// </summary>
public sealed class SigningKey
{
    private SigningKey()
    {
        KeyId = string.Empty;
        Algorithm = string.Empty;
        PrivateKeyProtected = string.Empty;
        PublicKey = string.Empty;
    }

    public SigningKey(string keyId, string algorithm, string privateKeyProtected, string publicKey, DateTime nowUtc)
    {
        KeyId = keyId;
        Algorithm = algorithm;
        PrivateKeyProtected = privateKeyProtected;
        PublicKey = publicKey;
        CreatedAtUtc = nowUtc;
    }

    public string KeyId { get; private set; }
    public string Algorithm { get; private set; }
    public string PrivateKeyProtected { get; private set; }

    /// <summary>Base64 SubjectPublicKeyInfo.</summary>
    public string PublicKey { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }
    public DateTime? RetiredAtUtc { get; private set; }
    public DateTime? ExpiresAtUtc { get; private set; }

    public bool IsActive => RetiredAtUtc is null;

    /// <summary>A key is published in JWKS while active and until its retirement grace period ends.</summary>
    public bool IsPublished(DateTime nowUtc) => ExpiresAtUtc is null || ExpiresAtUtc > nowUtc;

    public void Retire(DateTime nowUtc, TimeSpan publishFor)
    {
        if (!IsActive)
        {
            return;
        }

        RetiredAtUtc = nowUtc;
        ExpiresAtUtc = nowUtc + publishFor;
    }
}
