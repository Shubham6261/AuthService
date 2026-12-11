using AuthService.Application.Abstractions;
using AuthService.Domain.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using IdentityHasher = Microsoft.AspNetCore.Identity.PasswordHasher<AuthService.Domain.Users.User>;

namespace AuthService.Infrastructure.Security;

/// <summary>
/// Wraps ASP.NET Core Identity's PasswordHasher: PBKDF2 with HMAC-SHA512, a random 128-bit salt per password and
/// a configurable iteration count (default 210,000 as recommended by OWASP for PBKDF2-HMAC-SHA512).
/// The hash format stores its own parameters, so the iteration count can be raised later and old hashes are
/// upgraded on the next successful login ("SuccessRehashNeeded").
/// </summary>
public sealed class IdentityPasswordHasher : IPasswordHasher
{
    private readonly IdentityHasher _inner;
    private readonly Lazy<string> _dummyHash;
    private readonly User _dummyUser = new("dummy@example.invalid", DateTime.UnixEpoch);

    public IdentityPasswordHasher(IOptions<PasswordHasherOptions> options)
    {
        _inner = new IdentityHasher(options);
        _dummyHash = new Lazy<string>(() => _inner.HashPassword(_dummyUser, Guid.NewGuid().ToString()));
    }

    public string Hash(User user, string password) => _inner.HashPassword(user, password);

    public PasswordCheck Verify(User user, string hash, string password) =>
        _inner.VerifyHashedPassword(user, hash, password) switch
        {
            PasswordVerificationResult.Success => PasswordCheck.Success,
            PasswordVerificationResult.SuccessRehashNeeded => PasswordCheck.SuccessRehashNeeded,
            _ => PasswordCheck.Failed,
        };

    public void SimulateVerification(string password) =>
        _inner.VerifyHashedPassword(_dummyUser, _dummyHash.Value, password ?? string.Empty);
}
