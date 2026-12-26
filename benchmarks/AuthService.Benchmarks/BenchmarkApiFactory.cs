using AuthService.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AuthService.Benchmarks;

/// <summary>Which stores the API runs on during a benchmark.</summary>
public enum Stack
{
    /// <summary>SQLite in-memory + in-memory cache: measures the service's own CPU cost (no network).</summary>
    InMemory,

    /// <summary>Local SQL Server 2025 + MongoDB + Redis containers: production-like round trips.</summary>
    SqlServerRedisMongo,
}

/// <summary>
/// The real API in memory (TestServer), like the integration tests, but with production-like settings:
/// real PBKDF2 iteration count, rate limiting off (we want to measure the endpoints, not the limiter).
/// </summary>
public sealed class BenchmarkApiFactory(Stack stack) : WebApplicationFactory<Program>
{
    public const string AdminEmail = "bench-admin@bench.test";
    public const string AdminPassword = "Bench-Secure-Seed-Pass-42!";

    private readonly string _suffix = Guid.NewGuid().ToString("N")[..12];
    private SqliteConnection? _keepAlive;

    private static readonly IConfiguration Secrets = new ConfigurationBuilder()
        .AddUserSecrets("auth-service-shubham")
        .AddEnvironmentVariables()
        .Build();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Benchmark");
        var settings = new Dictionary<string, string?>
        {
            ["Jwt:Issuer"] = "http://localhost",
            ["Jwt:Audience"] = "bench-api",
            ["Jwt:KeyRotationDays"] = "0",
            ["PasswordHashing:IterationCount"] = "210000",
            ["Seed:AdminEmail"] = AdminEmail,
            ["Seed:AdminPassword"] = AdminPassword,
            ["Database:MigrateOnStartup"] = "true",
            ["Security:UseHttpsRedirection"] = "false",
            ["RateLimiting:Enabled"] = "false",
            ["Serilog:MinimumLevel:Default"] = "Error",
            ["Email:Provider"] = "Console",
        };

        if (stack == Stack.InMemory)
        {
            var cs = $"Data Source=file:bench-{_suffix}?mode=memory&cache=shared";
            _keepAlive = new SqliteConnection(cs);
            _keepAlive.Open();
            settings["Database:Provider"] = "Sqlite";
            settings["ConnectionStrings:Database"] = cs;
            settings["ConnectionStrings:Redis"] = string.Empty;
        }
        else
        {
            var sqlBase = Secrets["AUTHSERVICE_IT_SQL"] ?? "Server=localhost,1433;User Id=sa;TrustServerCertificate=True;Encrypt=True";
            settings["Database:Provider"] = "SqlServer";
            settings["ConnectionStrings:Database"] = $"{sqlBase};Database=AuthService_Bench_{_suffix}";
            settings["Database:Password"] = Secrets["AUTHSERVICE_IT_SQL_PASSWORD"] ?? Secrets["Database:Password"];
            settings["ConnectionStrings:Redis"] = Secrets["AUTHSERVICE_IT_REDIS"] ?? "localhost:6379";
            settings["Mongo:ConnectionString"] = Secrets["AUTHSERVICE_IT_MONGO"] ?? "mongodb://localhost:27017";
            settings["Mongo:Database"] = $"authservice_bench_{_suffix}";
        }

        foreach (var (key, value) in settings)
        {
            builder.UseSetting(key, value);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && stack == Stack.SqlServerRedisMongo)
        {
            try
            {
                using var scope = Services.CreateScope();
                scope.ServiceProvider.GetRequiredService<AuthDbContext>().Database.EnsureDeleted();
                Services.GetRequiredService<MongoDB.Driver.IMongoClient>().DropDatabase($"authservice_bench_{_suffix}");
            }
            catch (ObjectDisposedException)
            {
            }
        }

        base.Dispose(disposing);
        if (disposing)
        {
            _keepAlive?.Dispose();
        }
    }
}
