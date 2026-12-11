using AuthService.Application.Abstractions;
using Microsoft.AspNetCore.DataProtection;

namespace AuthService.Infrastructure.Security;

/// <summary>
/// Encrypts secrets at rest (TOTP secrets, RSA private keys) with ASP.NET Core Data Protection
/// (AES-256-CBC + HMACSHA256, keys rotated every 90 days). The key ring is stored in the database so all
/// instances share it.
/// </summary>
public sealed class DataProtectionSecretProtector(IDataProtectionProvider provider) : ISecretProtector
{
    private readonly IDataProtector _protector = provider.CreateProtector("AuthService.Secrets.v1");

    public string Protect(string plaintext) => _protector.Protect(plaintext);

    public string Unprotect(string protectedText) => _protector.Unprotect(protectedText);
}
