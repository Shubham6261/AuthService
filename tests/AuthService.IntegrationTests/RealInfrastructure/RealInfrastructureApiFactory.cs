using AuthService.Infrastructure.Persistence;
using AuthService.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MongoDB.Driver;

namespace AuthService.IntegrationTests.RealInfrastructure;

/// <summary>
/// The real API on the real stores: SQL Server (migrations applied on startup) for users/tokens/roles, MongoDB for
/// audit events and Redis for the token denylist and the shared rate-limit counters. Every fixture uses its own
/// throw-away databases (dropped afterwards) and its own Redis key prefix (the counters expire on their own).
/// </summary>
public sealed class RealInfrastructureApiFactory : AuthApiFactory
{
    private readonly string _suffix = Guid.NewGuid().ToString("N")[..12];

    public string SqlDatabaseName => $"AuthService_IT_{_suffix}";
    public string MongoDatabaseName => $"authservice_it_{_suffix}";

    protected override IDictionary<string, string?> Settings
    {
        get
        {
            var settings = base.Settings;
            settings["Database:Provider"] = "SqlServer";
            settings["ConnectionStrings:Database"] = $"{RealInfrastructure.SqlServerBase};Database={SqlDatabaseName}";
            settings["Database:Password"] = RealInfrastructure.SqlPassword;
            settings["Database:MigrateOnStartup"] = "true";
            settings["Mongo:ConnectionString"] = RealInfrastructure.MongoConnectionString;
            settings["Mongo:Database"] = MongoDatabaseName;
            settings["Mongo:AuditRetentionDays"] = "90";
            settings["ConnectionStrings:Redis"] = RealInfrastructure.RedisConnectionString;
            settings["RateLimiting:Store"] = "Redis";
            settings["RateLimiting:RedisKeyPrefix"] = $"authservice-it:{_suffix}:";
            return settings;
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && RealInfrastructure.SkipReason is null)
        {
            try
            {
                using var scope = Services.CreateScope();
                scope.ServiceProvider.GetRequiredService<AuthDbContext>().Database.EnsureDeleted();
                Services.GetRequiredService<IMongoClient>().DropDatabase(MongoDatabaseName);
            }
            catch (ObjectDisposedException)
            {
                // Host was never started; nothing was created.
            }
        }

        base.Dispose(disposing);
    }
}
