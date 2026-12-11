using AuthService.Application.Abstractions;
using AuthService.Application.Options;
using Microsoft.Extensions.Options;
using OtpNet;

namespace AuthService.Infrastructure.Security;

/// <summary>RFC 6238 TOTP: 6 digits, 30 second steps, HMAC-SHA1 (what Google Authenticator and others support).</summary>
public sealed class TotpService(TimeProvider time, IOptions<AccountOptions> options) : ITotpService
{
    private static readonly VerificationWindow Window = new(previous: 1, future: 1);

    public string GenerateSecret() => Base32Encoding.ToString(KeyGeneration.GenerateRandomKey(20));

    public string BuildProvisioningUri(string secret, string accountName)
    {
        var issuer = Uri.EscapeDataString(options.Value.MfaIssuer);
        var account = Uri.EscapeDataString(accountName);
        return $"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30";
    }

    public bool VerifyCode(string secret, string code, out long timeStep)
    {
        timeStep = 0;
        if (string.IsNullOrWhiteSpace(code) || code.Length != 6 || !code.All(char.IsAsciiDigit))
        {
            return false;
        }

        var totp = new Totp(Base32Encoding.ToBytes(secret));
        return totp.VerifyTotp(time.GetUtcNow().UtcDateTime, code, out timeStep, Window);
    }
}
