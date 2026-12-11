namespace AuthService.Domain.Users;

/// <summary>
/// Lockout rules: after <see cref="MaxFailedAttempts"/> failures the account is locked.
/// The cooldown doubles on every lockout in a row (base, 2x, 4x...) up to <see cref="MaxLockoutDuration"/>.
/// </summary>
public sealed record LockoutPolicy(int MaxFailedAttempts, TimeSpan BaseLockoutDuration, TimeSpan MaxLockoutDuration)
{
    public static LockoutPolicy Default { get; } = new(5, TimeSpan.FromMinutes(1), TimeSpan.FromHours(1));

    public TimeSpan ComputeLockoutDuration(int previousLockouts)
    {
        var exponent = Math.Clamp(previousLockouts, 0, 20);
        var ticks = BaseLockoutDuration.Ticks * Math.Pow(2, exponent);
        return ticks >= MaxLockoutDuration.Ticks ? MaxLockoutDuration : TimeSpan.FromTicks((long)ticks);
    }
}
