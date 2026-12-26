using AuthService.Domain.Auditing;
using AuthService.Domain.Clients;
using AuthService.Domain.Keys;
using AuthService.Domain.Tokens;
using AuthService.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace AuthService.Infrastructure.Persistence;

internal sealed class UserConfiguration : IEntityTypeConfiguration<User>
{
    public void Configure(EntityTypeBuilder<User> b)
    {
        b.ToTable("users");
        b.HasKey(u => u.Id);
        b.Property(u => u.Email).HasMaxLength(254).IsRequired();
        b.Property(u => u.NormalizedEmail).HasMaxLength(254).IsRequired();
        b.HasIndex(u => u.NormalizedEmail).IsUnique();
        b.Property(u => u.PasswordHash).HasMaxLength(512);
        b.Property(u => u.SecurityStamp).HasMaxLength(64).IsRequired();
        b.Property(u => u.MfaSecretProtected).HasMaxLength(1024);
        b.Property(u => u.PendingMfaSecretProtected).HasMaxLength(1024);
        b.Ignore(u => u.HasPassword);
        b.HasMany(u => u.Roles).WithOne().HasForeignKey(ur => ur.UserId).OnDelete(DeleteBehavior.Cascade);
        b.Navigation(u => u.Roles).UsePropertyAccessMode(PropertyAccessMode.Field);
    }
}

internal sealed class RoleConfiguration : IEntityTypeConfiguration<Role>
{
    public void Configure(EntityTypeBuilder<Role> b)
    {
        b.ToTable("roles");
        b.HasKey(r => r.Id);
        b.Property(r => r.Name).HasMaxLength(64).IsRequired();
        b.Property(r => r.NormalizedName).HasMaxLength(64).IsRequired();
        b.HasIndex(r => r.NormalizedName).IsUnique();
        b.HasMany(r => r.Permissions).WithOne().HasForeignKey(p => p.RoleId).OnDelete(DeleteBehavior.Cascade);
        b.Navigation(r => r.Permissions).UsePropertyAccessMode(PropertyAccessMode.Field);
    }
}

internal sealed class RolePermissionConfiguration : IEntityTypeConfiguration<RolePermission>
{
    public void Configure(EntityTypeBuilder<RolePermission> b)
    {
        b.ToTable("role_permissions");
        b.HasKey(p => new { p.RoleId, p.Permission });
        b.Property(p => p.Permission).HasMaxLength(64);
    }
}

internal sealed class UserRoleConfiguration : IEntityTypeConfiguration<UserRole>
{
    public void Configure(EntityTypeBuilder<UserRole> b)
    {
        b.ToTable("user_roles");
        b.HasKey(ur => new { ur.UserId, ur.RoleId });
        b.HasOne(ur => ur.Role).WithMany().HasForeignKey(ur => ur.RoleId).OnDelete(DeleteBehavior.Cascade);
    }
}

internal sealed class ExternalLoginConfiguration : IEntityTypeConfiguration<ExternalLogin>
{
    public void Configure(EntityTypeBuilder<ExternalLogin> b)
    {
        b.ToTable("external_logins");
        b.HasKey(e => e.Id);
        b.Property(e => e.Provider).HasMaxLength(32).IsRequired();
        b.Property(e => e.ProviderKey).HasMaxLength(256).IsRequired();
        b.Property(e => e.Email).HasMaxLength(254);
        b.HasIndex(e => new { e.Provider, e.ProviderKey }).IsUnique();
        b.HasIndex(e => e.UserId);
        b.HasOne<User>().WithMany().HasForeignKey(e => e.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}

internal sealed class RefreshTokenConfiguration : IEntityTypeConfiguration<RefreshToken>
{
    public void Configure(EntityTypeBuilder<RefreshToken> b)
    {
        b.ToTable("refresh_tokens");
        b.HasKey(t => t.Id);
        b.Property(t => t.TokenHash).HasMaxLength(64).IsRequired();
        b.HasIndex(t => t.TokenHash).IsUnique();
        b.HasIndex(t => t.FamilyId);
        b.HasIndex(t => new { t.UserId, t.ExpiresAtUtc });
        b.Property(t => t.AuthMethod).HasMaxLength(32).IsRequired();
        b.Property(t => t.RevokedReason).HasMaxLength(32);
        b.Property(t => t.CreatedByIp).HasMaxLength(64);
        b.Property(t => t.UserAgent).HasMaxLength(256);
        b.Property(t => t.ConcurrencyStamp).IsConcurrencyToken();
        b.HasOne<User>().WithMany().HasForeignKey(t => t.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}

internal sealed class OneTimeTokenConfiguration : IEntityTypeConfiguration<OneTimeToken>
{
    public void Configure(EntityTypeBuilder<OneTimeToken> b)
    {
        b.ToTable("one_time_tokens");
        b.HasKey(t => t.Id);
        b.Property(t => t.TokenHash).HasMaxLength(64).IsRequired();
        b.HasIndex(t => t.TokenHash).IsUnique();
        b.HasIndex(t => new { t.UserId, t.Purpose });
        b.Property(t => t.Purpose).HasConversion<int>();
        b.Property(t => t.Data).HasMaxLength(64);
        b.HasOne<User>().WithMany().HasForeignKey(t => t.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}

internal sealed class RecoveryCodeConfiguration : IEntityTypeConfiguration<RecoveryCode>
{
    public void Configure(EntityTypeBuilder<RecoveryCode> b)
    {
        b.ToTable("recovery_codes");
        b.HasKey(c => c.Id);
        b.Property(c => c.CodeHash).HasMaxLength(64).IsRequired();
        b.HasIndex(c => c.UserId);
        b.Ignore(c => c.IsUsed);
        b.HasOne<User>().WithMany().HasForeignKey(c => c.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}

internal sealed class ServiceClientConfiguration : IEntityTypeConfiguration<ServiceClient>
{
    public void Configure(EntityTypeBuilder<ServiceClient> b)
    {
        b.ToTable("service_clients");
        b.HasKey(c => c.Id);
        b.Property(c => c.ClientId).HasMaxLength(100).IsRequired();
        b.HasIndex(c => c.ClientId).IsUnique();
        b.Property(c => c.Name).HasMaxLength(100).IsRequired();
        b.Property(c => c.SecretHash).HasMaxLength(64).IsRequired();
        b.Property(c => c.Scopes).HasMaxLength(1024).IsRequired();
    }
}

internal sealed class AuditLogConfiguration : IEntityTypeConfiguration<AuditLog>
{
    public void Configure(EntityTypeBuilder<AuditLog> b)
    {
        b.ToTable("audit_logs");
        b.HasKey(a => a.Id);
        b.Property(a => a.EventType).HasMaxLength(64).IsRequired();
        b.Property(a => a.Subject).HasMaxLength(256);
        b.Property(a => a.IpAddress).HasMaxLength(64);
        b.Property(a => a.UserAgent).HasMaxLength(256);
        b.Property(a => a.Details).HasMaxLength(2000);
        b.HasIndex(a => a.OccurredAtUtc);
        b.HasIndex(a => new { a.UserId, a.OccurredAtUtc });
        b.HasIndex(a => a.EventType);

        // No FK to users on purpose: audit rows must survive user deletion.
    }
}

internal sealed class SigningKeyConfiguration : IEntityTypeConfiguration<SigningKey>
{
    public void Configure(EntityTypeBuilder<SigningKey> b)
    {
        b.ToTable("signing_keys");
        b.HasKey(k => k.KeyId);
        b.Property(k => k.KeyId).HasMaxLength(64);
        b.Property(k => k.Algorithm).HasMaxLength(16).IsRequired();
        b.Property(k => k.PrivateKeyProtected).IsRequired();
        b.Property(k => k.PublicKey).IsRequired();
        b.Ignore(k => k.IsActive);
    }
}

internal sealed class OutboxMessageConfiguration : IEntityTypeConfiguration<AuthService.Domain.Outbox.OutboxMessage>
{
    public void Configure(EntityTypeBuilder<AuthService.Domain.Outbox.OutboxMessage> b)
    {
        b.ToTable("outbox_messages");
        b.HasKey(m => m.Id);
        b.Property(m => m.Type).HasMaxLength(64).IsRequired();
        b.Property(m => m.Payload).IsRequired();
        b.Property(m => m.Status).HasConversion<int>();
        b.Property(m => m.LastError).HasMaxLength(2000);

        // The worker's query: "Pending messages that are due, oldest first".
        b.HasIndex(m => new { m.Status, m.NextAttemptAtUtc });
        b.HasIndex(m => m.LockId);
    }
}
