using System.Security.Cryptography;

namespace AuthService.Application.Security;

/// <summary>MFA recovery codes like "k7m2p-x9q4r" (50 bits of randomness each).</summary>
public static class RecoveryCodes
{
    private const string Alphabet = "abcdefghjkmnpqrstuvwxyz23456789";

    public static IReadOnlyList<string> Generate(int count)
    {
        var codes = new List<string>(count);
        for (var i = 0; i < count; i++)
        {
            var chars = new char[10];
            for (var j = 0; j < chars.Length; j++)
            {
                chars[j] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
            }

            codes.Add($"{new string(chars, 0, 5)}-{new string(chars, 5, 5)}");
        }

        return codes;
    }

    /// <summary>Users may type codes with or without the dash and in any case.</summary>
    public static string Normalize(string code) =>
        code.Replace("-", string.Empty, StringComparison.Ordinal).Replace(" ", string.Empty, StringComparison.Ordinal).Trim().ToLowerInvariant();

    public static string Hash(string code) => SecureToken.Hash(Normalize(code));
}
