using System.ComponentModel.DataAnnotations;

namespace AuthService.Infrastructure.Persistence;

public enum DatabaseProvider
{
    Postgres,
    Sqlite,
}

/// <summary>Section: "Database". The connection string itself comes from ConnectionStrings:Database.</summary>
public sealed class DatabaseOptions
{
    public const string SectionName = "Database";

    public DatabaseProvider Provider { get; set; } = DatabaseProvider.Postgres;

    /// <summary>Apply EF Core migrations (Postgres) or create the schema (SQLite) when the app starts.</summary>
    public bool MigrateOnStartup { get; set; }

    [Required]
    public string ConnectionString { get; set; } = string.Empty;
}

/// <summary>Section: "Seed". Creates the first administrator from environment variables.</summary>
public sealed class SeedOptions
{
    public const string SectionName = "Seed";

    public string? AdminEmail { get; set; }
    public string? AdminPassword { get; set; }
}
