using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace AuthService.Infrastructure.Persistence;

/// <summary>
/// Used only by the "dotnet ef" tool to create migrations. No database connection is opened for "migrations add".
/// The connection string is a local placeholder; set AUTHSERVICE_DESIGN_CONNECTION to override it.
/// </summary>
public sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<AuthDbContext>
{
    public AuthDbContext CreateDbContext(string[] args)
    {
        var connection = Environment.GetEnvironmentVariable("AUTHSERVICE_DESIGN_CONNECTION")
            ?? "Host=localhost;Port=5432;Database=authservice;Username=authservice;Password=placeholder";
        var options = new DbContextOptionsBuilder<AuthDbContext>()
            .UseNpgsql(connection, npgsql => npgsql.MigrationsAssembly(typeof(AuthDbContext).Assembly.FullName))
            .Options;
        return new AuthDbContext(options);
    }
}
