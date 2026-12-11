using AuthService.Domain.Users;

namespace AuthService.UnitTests.Domain;

public class UserTests
{
    private static readonly DateTime Now = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Email_is_trimmed_and_normalized()
    {
        var user = new User("  Mixed.Case@Example.COM ", Now);

        user.Email.ShouldBe("Mixed.Case@Example.COM");
        user.NormalizedEmail.ShouldBe("MIXED.CASE@EXAMPLE.COM");
        user.EmailConfirmed.ShouldBeFalse();
        user.HasPassword.ShouldBeFalse();
    }

    [Fact]
    public void Setting_a_password_rotates_the_security_stamp()
    {
        var user = new User("a@test.com", Now);
        var before = user.SecurityStamp;

        user.SetPasswordHash("hash", Now);

        user.SecurityStamp.ShouldNotBe(before);
        user.HasPassword.ShouldBeTrue();
    }

    [Fact]
    public void Totp_time_steps_cannot_be_replayed()
    {
        var user = new User("a@test.com", Now);

        user.TryUseTotpTimeStep(100, Now).ShouldBeTrue();
        user.TryUseTotpTimeStep(100, Now).ShouldBeFalse();
        user.TryUseTotpTimeStep(99, Now).ShouldBeFalse();
        user.TryUseTotpTimeStep(101, Now).ShouldBeTrue();
    }

    [Fact]
    public void Mfa_enrollment_lifecycle()
    {
        var user = new User("a@test.com", Now);
        Should.Throw<InvalidOperationException>(() => user.CompleteMfaEnrollment(1, Now));

        user.BeginMfaEnrollment("protected", Now);
        user.MfaEnabled.ShouldBeFalse();
        user.CompleteMfaEnrollment(5, Now);

        user.MfaEnabled.ShouldBeTrue();
        user.MfaSecretProtected.ShouldBe("protected");
        user.PendingMfaSecretProtected.ShouldBeNull();
        Should.Throw<InvalidOperationException>(() => user.BeginMfaEnrollment("again", Now));

        user.DisableMfa(Now);
        user.MfaEnabled.ShouldBeFalse();
        user.MfaSecretProtected.ShouldBeNull();
    }

    [Fact]
    public void Roles_and_permissions_are_flattened()
    {
        var admin = new Role(Roles.Admin);
        admin.GrantPermission(Permissions.UsersRead);
        admin.GrantPermission(Permissions.UsersRead);
        admin.GrantPermission(Permissions.KeysManage);
        var userRole = new Role(Roles.User);
        var user = new User("a@test.com", Now);

        user.AddRole(admin, Now);
        user.AddRole(admin, Now);
        user.AddRole(userRole, Now);

        user.RoleNames().ShouldBe([Roles.Admin, Roles.User]);
        user.PermissionNames().ShouldBe([Permissions.KeysManage, Permissions.UsersRead]);
        user.HasRole("admin").ShouldBeTrue();

        var stamp = user.SecurityStamp;
        user.RemoveRole(admin.Id, Now).ShouldBeTrue();
        user.RemoveRole(admin.Id, Now).ShouldBeFalse();
        user.SecurityStamp.ShouldNotBe(stamp);
        user.PermissionNames().ShouldBeEmpty();
    }

    [Fact]
    public void Unverified_password_is_cleared_when_an_external_provider_proves_the_email()
    {
        var user = new User("victim@test.com", Now);
        user.SetPasswordHash("attacker-chosen", Now);

        user.ClearUnverifiedPassword(Now);

        user.PasswordHash.ShouldBeNull();
    }

    [Fact]
    public void Verified_password_is_kept()
    {
        var user = new User("owner@test.com", Now);
        user.SetPasswordHash("hash", Now);
        user.ConfirmEmail(Now);

        user.ClearUnverifiedPassword(Now);

        user.PasswordHash.ShouldBe("hash");
    }
}
