using AuthService.Application.Abstractions;
using AuthService.Domain.Users;
using AuthService.Infrastructure.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace AuthService.UnitTests.Security;

public class PasswordHasherTests
{
    private static readonly User User = new("a@test.com", DateTime.UtcNow);

    private static IdentityPasswordHasher Hasher(int iterations) =>
        new(Options.Create(new PasswordHasherOptions { IterationCount = iterations }));

    [Fact]
    public void Hash_and_verify_round_trip()
    {
        var hasher = Hasher(1000);
        var hash = hasher.Hash(User, "Correct-Horse-42");

        hash.ShouldNotContain("Correct-Horse-42");
        hasher.Verify(User, hash, "Correct-Horse-42").ShouldBe(PasswordCheck.Success);
        hasher.Verify(User, hash, "wrong").ShouldBe(PasswordCheck.Failed);
    }

    [Fact]
    public void Same_password_gets_a_different_salt_each_time()
    {
        var hasher = Hasher(1000);
        hasher.Hash(User, "Correct-Horse-42").ShouldNotBe(hasher.Hash(User, "Correct-Horse-42"));
    }

    [Fact]
    public void Old_iteration_count_requests_a_rehash()
    {
        var oldHash = Hasher(1000).Hash(User, "Correct-Horse-42");

        Hasher(2000).Verify(User, oldHash, "Correct-Horse-42").ShouldBe(PasswordCheck.SuccessRehashNeeded);
    }

    [Fact]
    public void Simulated_verification_does_not_throw() => Should.NotThrow(() => Hasher(1000).SimulateVerification("anything"));
}
