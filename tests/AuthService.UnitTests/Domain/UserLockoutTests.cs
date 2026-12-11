using AuthService.Domain.Users;

namespace AuthService.UnitTests.Domain;

public class UserLockoutTests
{
    private static readonly DateTime Now = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly LockoutPolicy Policy = new(3, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(10));

    [Fact]
    public void Locks_after_max_failed_attempts()
    {
        var user = new User("a@test.com", Now);

        user.RegisterFailedLogin(Now, Policy).ShouldBeFalse();
        user.RegisterFailedLogin(Now, Policy).ShouldBeFalse();
        user.RegisterFailedLogin(Now, Policy).ShouldBeTrue();

        user.IsLockedOut(Now).ShouldBeTrue();
        user.LockoutEndUtc.ShouldBe(Now.AddMinutes(1));
        user.AccessFailedCount.ShouldBe(0);
    }

    [Fact]
    public void Lockout_expires_after_cooldown()
    {
        var user = LockedUser();

        user.IsLockedOut(Now.AddSeconds(59)).ShouldBeTrue();
        user.IsLockedOut(Now.AddSeconds(60)).ShouldBeFalse();
    }

    [Fact]
    public void Failures_while_locked_do_not_extend_the_lockout()
    {
        var user = LockedUser();

        user.RegisterFailedLogin(Now.AddSeconds(10), Policy).ShouldBeFalse();

        user.LockoutEndUtc.ShouldBe(Now.AddMinutes(1));
        user.AccessFailedCount.ShouldBe(0);
    }

    [Fact]
    public void Each_lockout_in_a_row_doubles_the_cooldown_up_to_the_cap()
    {
        var user = new User("a@test.com", Now);
        var t = Now;
        var observed = new List<TimeSpan>();
        for (var lockout = 0; lockout < 6; lockout++)
        {
            for (var i = 0; i < Policy.MaxFailedAttempts; i++)
            {
                user.RegisterFailedLogin(t, Policy);
            }

            observed.Add(user.LockoutEndUtc!.Value - t);
            t = user.LockoutEndUtc!.Value;
        }

        observed.ShouldBe([
            TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(4),
            TimeSpan.FromMinutes(8), TimeSpan.FromMinutes(10), TimeSpan.FromMinutes(10),
        ]);
    }

    [Fact]
    public void Successful_login_resets_counters()
    {
        var user = new User("a@test.com", Now);
        user.RegisterFailedLogin(Now, Policy);
        user.RegisterFailedLogin(Now, Policy);

        user.RegisterSuccessfulLogin(Now);

        user.AccessFailedCount.ShouldBe(0);
        user.LockoutCount.ShouldBe(0);
        user.LastLoginAtUtc.ShouldBe(Now);
    }

    [Theory]
    [InlineData(0, 60)]
    [InlineData(1, 120)]
    [InlineData(3, 480)]
    [InlineData(50, 600)]
    public void Policy_computes_exponential_duration(int previousLockouts, int expectedSeconds) =>
        Policy.ComputeLockoutDuration(previousLockouts).ShouldBe(TimeSpan.FromSeconds(expectedSeconds));

    [Fact]
    public void Admin_disable_and_enable()
    {
        var user = LockedUser();
        var stamp = user.SecurityStamp;

        user.Disable(Now);
        user.IsDisabled.ShouldBeTrue();
        user.SecurityStamp.ShouldNotBe(stamp);

        user.Enable(Now);
        user.IsDisabled.ShouldBeFalse();
        user.IsLockedOut(Now).ShouldBeFalse();
    }

    private static User LockedUser()
    {
        var user = new User("a@test.com", Now);
        for (var i = 0; i < Policy.MaxFailedAttempts; i++)
        {
            user.RegisterFailedLogin(Now, Policy);
        }

        return user;
    }
}
