using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace AuthService.Infrastructure.Persistence;

/// <summary>
/// Used only by the "dotnet ef" tool to create SQL Server migrations. "migrations add" does not open a connection,
/// so the placeholder below needs no password. Set AUTHSERVICE_DESIGN_CONNECTION to point "database update" elsewhere.
/// </summary>
public sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<AuthDbContext>
{
    public AuthDbContext CreateDbContext(string[] args)
    {
        var connection = Environment.GetEnvironmentVariable("AUTHSERVICE_DESIGN_CONNECTION")
            ?? "Server=localhost,1433;Database=AuthService;Integrated Security=false;TrustServerCertificate=True";
        var options = new DbContextOptionsBuilder<AuthDbContext>()
            .UseSqlServer(connection, sql => sql.MigrationsAssembly(typeof(AuthDbContext).Assembly.FullName))
            .Options;
        return new AuthDbContext(options);
    }
}
