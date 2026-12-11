using System.Net.Sockets;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;

namespace AuthService.IntegrationTests.RealInfrastructure;

/// <summary>
/// Locates the real local SQL Server and MongoDB used by the "RealInfrastructure" tests.
/// Settings (first one wins): environment variables AUTHSERVICE_IT_SQL / AUTHSERVICE_IT_SQL_PASSWORD / AUTHSERVICE_IT_MONGO,
/// then the API's user-secrets (Database:Password). Defaults: localhost,1433 (sa) and mongodb://localhost:27017.
/// If a server is not reachable or no password is available, the tests are skipped instead of failing,
/// so the default "dotnet test" stays green on a machine (or CI runner) without them.
/// </summary>
public static class RealInfrastructure
{
    public const string Category = "RealInfrastructure";
    private const string ApiUserSecretsId = "auth-service-shubham";

    private static readonly Lazy<string?> SkipReasonLazy = new(ComputeSkipReason);

    private static readonly IConfiguration Config = new ConfigurationBuilder()
        .AddUserSecrets(ApiUserSecretsId)
        .AddEnvironmentVariables()
        .Build();

    public static string SqlServerBase =>
        Config["AUTHSERVICE_IT_SQL"] ?? "Server=localhost,1433;User Id=sa;TrustServerCertificate=True;Encrypt=True";

    public static string? SqlPassword => Config["AUTHSERVICE_IT_SQL_PASSWORD"] ?? Config["Database:Password"];

    public static string MongoConnectionString => Config["AUTHSERVICE_IT_MONGO"] ?? "mongodb://localhost:27017";

    public static string? SkipReason => SkipReasonLazy.Value;

    private static string? ComputeSkipReason()
    {
        if (string.IsNullOrEmpty(SqlPassword))
        {
            return "No SQL Server password (set AUTHSERVICE_IT_SQL_PASSWORD or the API user-secret Database:Password).";
        }

        var sql = new SqlConnectionStringBuilder(SqlServerBase);
        var (sqlHost, sqlPort) = SplitSqlDataSource(sql.DataSource);
        if (!CanConnect(sqlHost, sqlPort))
        {
            return $"SQL Server is not reachable at {sqlHost}:{sqlPort}.";
        }

        var mongo = new MongoDB.Driver.MongoUrl(MongoConnectionString);
        var server = mongo.Server;
        return CanConnect(server.Host, server.Port) ? null : $"MongoDB is not reachable at {server.Host}:{server.Port}.";
    }

    private static (string Host, int Port) SplitSqlDataSource(string dataSource)
    {
        var parts = dataSource.Replace("tcp:", string.Empty, StringComparison.OrdinalIgnoreCase).Split(',');
        return (parts[0], parts.Length > 1 && int.TryParse(parts[1], out var port) ? port : 1433);
    }

    private static bool CanConnect(string host, int port)
    {
        try
        {
            using var client = new TcpClient();
            return client.ConnectAsync(host, port).Wait(TimeSpan.FromSeconds(1)) && client.Connected;
        }
        catch (AggregateException)
        {
            return false;
        }
        catch (SocketException)
        {
            return false;
        }
    }
}

/// <summary>A [Fact] that skips itself when the real SQL Server / MongoDB are not available.</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class RealInfrastructureFactAttribute : FactAttribute
{
    public RealInfrastructureFactAttribute()
    {
        if (RealInfrastructure.SkipReason is { } reason)
        {
            Skip = reason;
        }
    }
}
