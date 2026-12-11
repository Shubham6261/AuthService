namespace AuthService.Domain.Users;

/// <summary>
/// A person who can sign in. Holds the security state (password hash, lockout, MFA, security stamp)
/// and the rules that change it, so those rules live in one place and are easy to unit test.
/// </summary>
public sealed class User
{
    private readonly List<UserRole> _roles = [];

    private User()
    {
        // Required by EF Core.
        Email = string.Empty;
        NormalizedEmail = string.Empty;
        SecurityStamp = string.Empty;
    }

    public User(string email, DateTime nowUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(email);
        Id = Guid.CreateVersion7();
        Email = email.Trim();
        NormalizedEmail = NormalizeEmail(email);
        SecurityStamp = NewStamp();
        CreatedAtUtc = nowUtc;
        UpdatedAtUtc = nowUtc;
    }

    public Guid Id { get; private set; }
    public string Email { get; private set; }
    public string NormalizedEmail { get; private set; }

    /// <summary>Null for users who only ever signed in with an external provider.</summary>
    public string? PasswordHash { get; private set; }
    public bool EmailConfirmed { get; private set; }

    public int AccessFailedCount { get; private set; }

    /// <summary>How many times in a row the account was locked; drives the exponential cooldown.</summary>
    public int LockoutCount { get; private set; }
    public DateTime? LockoutEndUtc { get; private set; }

    /// <summary>Set by an administrator. A disabled user cannot sign in or refresh tokens.</summary>
    public bool IsDisabled { get; private set; }

    public bool MfaEnabled { get; private set; }
    public string? MfaSecretProtected { get; private set; }
    public string? PendingMfaSecretProtected { get; private set; }

    /// <summary>The last TOTP time step accepted, used to block replay of the same code.</summary>
    public long? MfaLastUsedTimeStep { get; private set; }

    /// <summary>Random value that changes whenever credentials change; access tokens carry it so old ones can be rejected.</summary>
    public string SecurityStamp { get; private set; }

    public DateTime CreatedAtUtc { get; private set; }
    public DateTime UpdatedAtUtc { get; private set; }
    public DateTime? LastLoginAtUtc { get; private set; }

    public IReadOnlyCollection<UserRole> Roles => _roles;

    public bool HasPassword => PasswordHash is not null;

    public static string NormalizeEmail(string email) => email.Trim().ToUpperInvariant();

    public void SetPasswordHash(string passwordHash, DateTime nowUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(passwordHash);
        PasswordHash = passwordHash;
        RotateSecurityStamp(nowUtc);
    }

    /// <summary>Used when the hasher says the stored hash uses old parameters. Does not end sessions.</summary>
    public void UpgradePasswordHash(string passwordHash, DateTime nowUtc)
    {
        PasswordHash = passwordHash;
        UpdatedAtUtc = nowUtc;
    }

    public void ConfirmEmail(DateTime nowUtc)
    {
        EmailConfirmed = true;
        UpdatedAtUtc = nowUtc;
    }

    public void RotateSecurityStamp(DateTime nowUtc)
    {
        SecurityStamp = NewStamp();
        UpdatedAtUtc = nowUtc;
    }

    public bool IsLockedOut(DateTime nowUtc) => LockoutEndUtc is { } end && end > nowUtc;

    /// <summary>
    /// Records a failed sign-in. Returns true when this failure caused a new lockout.
    /// Each lockout in a row doubles the cooldown, capped by the policy.
    /// </summary>
    public bool RegisterFailedLogin(DateTime nowUtc, LockoutPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (IsLockedOut(nowUtc))
        {
            return false;
        }

        AccessFailedCount++;
        UpdatedAtUtc = nowUtc;
        if (AccessFailedCount < policy.MaxFailedAttempts)
        {
            return false;
        }

        LockoutEndUtc = nowUtc + policy.ComputeLockoutDuration(LockoutCount);
        LockoutCount++;
        AccessFailedCount = 0;
        return true;
    }

    public void RegisterSuccessfulLogin(DateTime nowUtc)
    {
        AccessFailedCount = 0;
        LockoutCount = 0;
        LockoutEndUtc = null;
        LastLoginAtUtc = nowUtc;
        UpdatedAtUtc = nowUtc;
    }

    /// <summary>Clears failed attempts and any temporary lockout (e.g. after a successful password reset).</summary>
    public void ResetLockout(DateTime nowUtc)
    {
        AccessFailedCount = 0;
        LockoutCount = 0;
        LockoutEndUtc = null;
        UpdatedAtUtc = nowUtc;
    }

    /// <summary>
    /// Removes a password that was set before the email was verified. Used when an external provider proves
    /// ownership of the email: otherwise an attacker could pre-register the victim's email with a password they know
    /// ("pre-account takeover") and keep access after the victim links Google/GitHub.
    /// </summary>
    public void ClearUnverifiedPassword(DateTime nowUtc)
    {
        if (EmailConfirmed)
        {
            return;
        }

        PasswordHash = null;
        RotateSecurityStamp(nowUtc);
    }

    public void Disable(DateTime nowUtc)
    {
        IsDisabled = true;
        RotateSecurityStamp(nowUtc);
    }

    public void Enable(DateTime nowUtc)
    {
        IsDisabled = false;
        AccessFailedCount = 0;
        LockoutCount = 0;
        LockoutEndUtc = null;
        UpdatedAtUtc = nowUtc;
    }

    public void BeginMfaEnrollment(string protectedSecret, DateTime nowUtc)
    {
        if (MfaEnabled)
        {
            throw new InvalidOperationException("MFA is already enabled.");
        }

        PendingMfaSecretProtected = protectedSecret;
        UpdatedAtUtc = nowUtc;
    }

    public void CompleteMfaEnrollment(long timeStep, DateTime nowUtc)
    {
        if (PendingMfaSecretProtected is null)
        {
            throw new InvalidOperationException("No MFA enrollment is in progress.");
        }

        MfaSecretProtected = PendingMfaSecretProtected;
        PendingMfaSecretProtected = null;
        MfaEnabled = true;
        MfaLastUsedTimeStep = timeStep;
        UpdatedAtUtc = nowUtc;
    }

    public void DisableMfa(DateTime nowUtc)
    {
        MfaEnabled = false;
        MfaSecretProtected = null;
        PendingMfaSecretProtected = null;
        MfaLastUsedTimeStep = null;
        UpdatedAtUtc = nowUtc;
    }

    /// <summary>Accepts a TOTP time step only if it is newer than the last one used (replay protection).</summary>
    public bool TryUseTotpTimeStep(long timeStep, DateTime nowUtc)
    {
        if (MfaLastUsedTimeStep is { } last && timeStep <= last)
        {
            return false;
        }

        MfaLastUsedTimeStep = timeStep;
        UpdatedAtUtc = nowUtc;
        return true;
    }

    public bool HasRole(string roleName) =>
        _roles.Any(r => r.Role is not null && string.Equals(r.Role.Name, roleName, StringComparison.OrdinalIgnoreCase));

    public void AddRole(Role role, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(role);
        if (_roles.Any(r => r.RoleId == role.Id))
        {
            return;
        }

        _roles.Add(new UserRole(this, role));
        UpdatedAtUtc = nowUtc;
    }

    public bool RemoveRole(Guid roleId, DateTime nowUtc)
    {
        var existing = _roles.FirstOrDefault(r => r.RoleId == roleId);
        if (existing is null)
        {
            return false;
        }

        _roles.Remove(existing);
        RotateSecurityStamp(nowUtc);
        return true;
    }

    public IReadOnlyList<string> RoleNames() =>
        _roles.Where(r => r.Role is not null).Select(r => r.Role!.Name).OrderBy(n => n, StringComparer.Ordinal).ToList();

    public IReadOnlyList<string> PermissionNames() =>
        _roles.Where(r => r.Role is not null)
            .SelectMany(r => r.Role!.Permissions.Select(p => p.Permission))
            .Distinct(StringComparer.Ordinal)
            .OrderBy(p => p, StringComparer.Ordinal)
            .ToList();

    private static string NewStamp() => Guid.NewGuid().ToString("N");
}
