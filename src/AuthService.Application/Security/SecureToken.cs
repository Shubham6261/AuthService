using System.Security.Cryptography;
using System.Text;

namespace AuthService.Application.Security;

/// <summary>
/// Random opaque tokens (refresh tokens, email links, client secrets) and their hashes.
/// Tokens have 256 bits of entropy, so a fast SHA-256 is enough to store them safely:
/// unlike passwords they cannot be guessed, so a slow hash (PBKDF2/Argon2) would add cost and no security.
/// </summary>
public static class SecureToken
{
    public static string Generate(int byteLength = 32)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(byteLength, 16);
        return Base64UrlEncode(RandomNumberGenerator.GetBytes(byteLength));
    }

    /// <summary>SHA-256 as lowercase hex. Deterministic, so it can be used for an indexed lookup.</summary>
    public static string Hash(string rawToken)
    {
        ArgumentNullException.ThrowIfNull(rawToken);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(rawToken)));
    }

    /// <summary>Constant-time comparison of two hashes so the check does not leak timing information.</summary>
    public static bool FixedTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    public static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
