using System.ComponentModel.DataAnnotations;

namespace AuthService.Infrastructure.Persistence;

public enum DatabaseProvider
{
    /// <summary>Microsoft SQL Server: the main relational database (local dev and production).</summary>
    SqlServer,

    /// <summary>SQLite: fast in-memory tests and quick runs without any database server.</summary>
    Sqlite,
}

/// <summary>Section: "Database". The connection string itself comes from ConnectionStrings:Database.</summary>
public sealed class DatabaseOptions
{
    public const string SectionName = "Database";

    public DatabaseProvider Provider { get; set; } = DatabaseProvider.SqlServer;

    /// <summary>Apply EF Core migrations (SQL Server, creates the database if missing) or create the schema (SQLite) on start.</summary>
    public bool MigrateOnStartup { get; set; }

    [Required]
    public string ConnectionString { get; set; } = string.Empty;

    /// <summary>
    /// Optional SQL Server password, kept apart from the connection string so the string can live in appsettings
    /// while the secret comes from user-secrets or an environment variable (Database__Password).
    /// </summary>
    public string? Password { get; set; }

    /// <summary>The connection string with <see cref="Password"/> merged in (SQL Server only).</summary>
    public string EffectiveConnectionString()
    {
        if (Provider != DatabaseProvider.SqlServer || string.IsNullOrEmpty(Password))
        {
            return ConnectionString;
        }

        return new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(ConnectionString) { Password = Password }.ConnectionString;
    }
}

/// <summary>Section: "Seed". Creates the first administrator from environment variables.</summary>
public sealed class SeedOptions
{
    public const string SectionName = "Seed";

    public string? AdminEmail { get; set; }
    public string? AdminPassword { get; set; }
}
