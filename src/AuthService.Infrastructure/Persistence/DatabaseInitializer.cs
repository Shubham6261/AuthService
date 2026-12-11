using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Security;
using AuthService.Domain.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthService.Infrastructure.Persistence;

/// <summary>
/// Startup work: apply migrations (only when Database:MigrateOnStartup is true), then seed the built-in roles and
/// the first administrator (from Seed:AdminEmail / Seed:AdminPassword, normally environment variables).
/// Everything is idempotent, so it is safe when several instances start at once.
/// </summary>
public static class DatabaseInitializer
{
    public static async Task InitializeDatabaseAsync(this IServiceProvider services, CancellationToken ct = default)
    {
        using var scope = services.CreateScope();
        var sp = scope.ServiceProvider;
        var logger = sp.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(DatabaseInitializer));
        var dbOptions = sp.GetRequiredService<IOptions<DatabaseOptions>>().Value;
        var db = sp.GetRequiredService<AuthDbContext>();

        if (dbOptions.MigrateOnStartup)
        {
            if (dbOptions.Provider == DatabaseProvider.SqlServer)
            {
                // Creates the database if it does not exist, then applies pending migrations.
                // EF Core takes a database lock during Migrate, so parallel instances do not race.
                logger.LogInformation("Applying SQL Server migrations");
                await db.Database.MigrateAsync(ct);
            }
            else
            {
                await db.Database.EnsureCreatedAsync(ct);
            }
        }

        await SeedRolesAsync(db, logger, ct);
        await SeedAdminAsync(sp, db, logger, ct);

        var mongo = sp.GetRequiredService<IOptions<Auditing.MongoOptions>>().Value;
        if (mongo.IsConfigured)
        {
            var collection = sp.GetRequiredService<MongoDB.Driver.IMongoCollection<Auditing.AuditEventDocument>>();
            try
            {
                await Auditing.MongoAuditIndexes.EnsureAsync(collection, mongo, ct);
                logger.LogInformation("MongoDB audit indexes ensured on {Collection}", mongo.AuditCollection);
            }
            catch (Exception ex) when (ex is MongoDB.Driver.MongoException or TimeoutException)
            {
                // Do not block sign-in because the audit store is down; /health/ready reports it.
                logger.LogError(ex, "Could not create MongoDB audit indexes");
            }
        }
    }

    private static async Task SeedRolesAsync(AuthDbContext db, ILogger logger, CancellationToken ct)
    {
        var admin = await db.Roles.Include(r => r.Permissions).FirstOrDefaultAsync(r => r.NormalizedName == Role.Normalize(Roles.Admin), ct);
        if (admin is null)
        {
            admin = new Role(Roles.Admin);
            db.Roles.Add(admin);
        }

        foreach (var permission in Permissions.All)
        {
            admin.GrantPermission(permission);
        }

        if (!await db.Roles.AnyAsync(r => r.NormalizedName == Role.Normalize(Roles.User), ct))
        {
            db.Roles.Add(new Role(Roles.User));
        }

        await SaveIgnoringRacesAsync(db, logger, ct);
    }

    private static async Task SeedAdminAsync(IServiceProvider sp, AuthDbContext db, ILogger logger, CancellationToken ct)
    {
        var seed = sp.GetRequiredService<IOptions<SeedOptions>>().Value;
        if (string.IsNullOrWhiteSpace(seed.AdminEmail) || string.IsNullOrWhiteSpace(seed.AdminPassword))
        {
            return;
        }

        var normalized = User.NormalizeEmail(seed.AdminEmail);
        if (await db.Users.AnyAsync(u => u.NormalizedEmail == normalized, ct))
        {
            return;
        }

        var problems = sp.GetRequiredService<IPasswordPolicy>().Validate(seed.AdminPassword, seed.AdminEmail);
        if (problems.Count > 0)
        {
            logger.LogError("Admin seed skipped: Seed:AdminPassword does not meet the password policy ({Problems})", string.Join(" ", problems));
            return;
        }

        var time = sp.GetRequiredService<TimeProvider>().GetUtcNow().UtcDateTime;
        var hasher = sp.GetRequiredService<IPasswordHasher>();
        var user = new User(seed.AdminEmail, time);
        user.SetPasswordHash(hasher.Hash(user, seed.AdminPassword), time);
        user.ConfirmEmail(time);
        foreach (var roleName in new[] { Roles.Admin, Roles.User })
        {
            var role = await db.Roles.Include(r => r.Permissions).FirstAsync(r => r.NormalizedName == Role.Normalize(roleName), ct);
            user.AddRole(role, time);
        }

        db.Users.Add(user);
        await SaveIgnoringRacesAsync(db, logger, ct);
        logger.LogInformation("Seeded administrator account {Email}", seed.AdminEmail);
    }

    private static async Task SaveIgnoringRacesAsync(AuthDbContext db, ILogger logger, CancellationToken ct)
    {
        try
        {
            await new UnitOfWork(db).SaveChangesAsync(ct);
        }
        catch (UniqueConstraintException)
        {
            logger.LogInformation("Seed data was created by another instance");
            db.ChangeTracker.Clear();
        }
    }
}
