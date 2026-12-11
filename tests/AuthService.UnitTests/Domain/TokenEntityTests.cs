using AuthService.Domain.Keys;
using AuthService.Domain.Tokens;

namespace AuthService.UnitTests.Domain;

public class TokenEntityTests
{
    private static readonly DateTime Now = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Refresh_token_states()
    {
        var token = RefreshToken.Create(Guid.NewGuid(), "hash", Guid.NewGuid(), "pwd", Now, TimeSpan.FromDays(7), "1.2.3.4", "ua");

        token.IsActive(Now).ShouldBeTrue();
        token.IsActive(Now.AddDays(7)).ShouldBeFalse();

        var stamp = token.ConcurrencyStamp;
        token.MarkConsumed(Guid.NewGuid(), Now);
        token.IsConsumed.ShouldBeTrue();
        token.IsActive(Now).ShouldBeFalse();
        token.ConcurrencyStamp.ShouldNotBe(stamp);
        Should.Throw<InvalidOperationException>(() => token.MarkConsumed(Guid.NewGuid(), Now));
    }

    [Fact]
    public void Refresh_token_revoke_is_idempotent()
    {
        var token = RefreshToken.Create(Guid.NewGuid(), "hash", Guid.NewGuid(), "pwd", Now, TimeSpan.FromDays(7), null, null);

        token.Revoke(RevocationReasons.Logout, Now);
        token.Revoke(RevocationReasons.ReuseDetected, Now.AddMinutes(1));

        token.RevokedReason.ShouldBe(RevocationReasons.Logout);
        token.RevokedAtUtc.ShouldBe(Now);
    }

    [Fact]
    public void Refresh_token_truncates_long_metadata()
    {
        var token = RefreshToken.Create(Guid.NewGuid(), "hash", Guid.NewGuid(), "pwd", Now, TimeSpan.FromDays(7), new string('1', 100), new string('u', 500));

        token.CreatedByIp!.Length.ShouldBe(64);
        token.UserAgent!.Length.ShouldBe(256);
    }

    [Fact]
    public void One_time_token_is_single_use_and_expires()
    {
        var token = OneTimeToken.Create(Guid.NewGuid(), OneTimeTokenPurpose.PasswordReset, "hash", Now, TimeSpan.FromMinutes(30));

        token.IsUsable(Now.AddMinutes(29)).ShouldBeTrue();
        token.IsUsable(Now.AddMinutes(30)).ShouldBeFalse();

        token.Consume(Now);
        token.IsUsable(Now).ShouldBeFalse();
        Should.Throw<InvalidOperationException>(() => token.Consume(Now));
    }

    [Fact]
    public void Retired_signing_key_stays_published_for_the_grace_period()
    {
        var key = new SigningKey("kid", "RS256", "private", "public", Now);
        key.IsActive.ShouldBeTrue();
        key.IsPublished(Now.AddYears(1)).ShouldBeTrue();

        key.Retire(Now, TimeSpan.FromHours(24));

        key.IsActive.ShouldBeFalse();
        key.IsPublished(Now.AddHours(23)).ShouldBeTrue();
        key.IsPublished(Now.AddHours(24)).ShouldBeFalse();
    }

    [Fact]
    public void Recovery_code_is_used_once()
    {
        var code = new RecoveryCode(Guid.NewGuid(), "hash", Now);
        code.MarkUsed(Now);
        code.MarkUsed(Now.AddDays(1));

        code.IsUsed.ShouldBeTrue();
        code.UsedAtUtc.ShouldBe(Now);
    }
}
