using System.Net.Sockets;
using System.Security.Cryptography;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using Testcontainers.MongoDb;
using Testcontainers.MsSql;
using Testcontainers.Redis;

namespace AuthService.IntegrationTests.RealInfrastructure;

/// <summary>
/// Locates the real SQL Server, MongoDB and Redis used by the "RealInfrastructure" tests. Two modes:
/// <list type="bullet">
/// <item><b>Testcontainers</b> (CI): with AUTHSERVICE_IT_CONTAINERS=true, throw-away SQL Server 2025, MongoDB 8 and Redis 7
/// containers are started once per test run (in parallel, on first use) and removed at the end. Needs only Docker.</item>
/// <item><b>Local servers</b> (fast path, default): the servers already running on this machine. Settings (first one
/// wins): environment variables AUTHSERVICE_IT_SQL / AUTHSERVICE_IT_SQL_PASSWORD / AUTHSERVICE_IT_MONGO /
/// AUTHSERVICE_IT_REDIS, then the API's user-secrets (Database:Password). Defaults: localhost,1433 (sa),
/// mongodb://localhost:27017 and localhost:6379. If a server is not reachable or no password is available, the tests
/// are skipped instead of failing, so a plain "dotnet test" stays green and fast on a machine without them.</item>
/// </list>
/// </summary>
public static class RealInfrastructure
{
    public const string Category = "RealInfrastructure";
    private const string ApiUserSecretsId = "auth-service-shubham";

    private static readonly IConfiguration Config = new ConfigurationBuilder()
        .AddUserSecrets(ApiUserSecretsId)
        .AddEnvironmentVariables()
        .Build();

    private static readonly Lazy<string?> SkipReasonLazy = new(() => ComputeSkipReason(includeSqlAndMongo: true));
    private static readonly Lazy<string?> RedisSkipReasonLazy = new(() => ComputeSkipReason(includeSqlAndMongo: false));
    private static readonly Lazy<Containers> ContainersLazy = new(Containers.Start);

    /// <summary>True when the tests start their own containers (AUTHSERVICE_IT_CONTAINERS=true|1).</summary>
    public static bool UseContainers => Config["AUTHSERVICE_IT_CONTAINERS"] is { } value
        && (value.Equals("true", StringComparison.OrdinalIgnoreCase) || value == "1");

    /// <summary>SQL Server connection string without database and password.</summary>
    public static string SqlServerBase => UseContainers
        ? ContainersLazy.Value.SqlServerBase
        : Config["AUTHSERVICE_IT_SQL"] ?? "Server=localhost,1433;User Id=sa;TrustServerCertificate=True;Encrypt=True";

    public static string? SqlPassword => UseContainers
        ? ContainersLazy.Value.SqlPassword
        : Config["AUTHSERVICE_IT_SQL_PASSWORD"] ?? Config["Database:Password"];

    public static string MongoConnectionString => UseContainers
        ? ContainersLazy.Value.Mongo.GetConnectionString()
        : Config["AUTHSERVICE_IT_MONGO"] ?? "mongodb://localhost:27017";

    public static string RedisConnectionString => UseContainers
        ? ContainersLazy.Value.Redis.GetConnectionString()
        : Config["AUTHSERVICE_IT_REDIS"] ?? "localhost:6379";

    /// <summary>Why the SQL Server + MongoDB + Redis tests are skipped (null = they run).</summary>
    public static string? SkipReason => SkipReasonLazy.Value;

    /// <summary>Why the Redis-only tests are skipped (null = they run).</summary>
    public static string? RedisSkipReason => RedisSkipReasonLazy.Value;

    private static string? ComputeSkipReason(bool includeSqlAndMongo)
    {
        if (UseContainers)
        {
            return null; // Containers start on first use; a Docker problem fails the tests instead of hiding them.
        }

        var redis = StackExchange.Redis.ConfigurationOptions.Parse(RedisConnectionString);
        var (redisHost, redisPort) = redis.EndPoints.Count == 0 ? ("localhost", 6379) : redis.EndPoints[0] switch
        {
            System.Net.DnsEndPoint dns => (dns.Host, dns.Port == 0 ? 6379 : dns.Port),
            System.Net.IPEndPoint ip => (ip.Address.ToString(), ip.Port == 0 ? 6379 : ip.Port),
            _ => ("localhost", 6379),
        };
        if (!CanConnect(redisHost, redisPort))
        {
            return $"Redis is not reachable at {redisHost}:{redisPort}.";
        }

        if (!includeSqlAndMongo)
        {
            return null;
        }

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

    /// <summary>The three containers, started together once per test process and removed when it exits.</summary>
    private sealed class Containers
    {
        private Containers(MsSqlContainer sql, MongoDbContainer mongo, RedisContainer redis, string sqlPassword)
        {
            Sql = sql;
            Mongo = mongo;
            Redis = redis;
            SqlPassword = sqlPassword;
            var builder = new SqlConnectionStringBuilder(sql.GetConnectionString()) { Password = string.Empty, InitialCatalog = string.Empty };
            builder.Remove("Password");
            builder.Remove("Initial Catalog");
            SqlServerBase = builder.ConnectionString;
        }

        public MsSqlContainer Sql { get; }
        public MongoDbContainer Mongo { get; }
        public RedisContainer Redis { get; }
        public string SqlPassword { get; }
        public string SqlServerBase { get; }

        public static Containers Start()
        {
            // Random password per run: nothing to keep secret, nothing in the repo.
            var password = "It1!" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
            var sql = new MsSqlBuilder("mcr.microsoft.com/mssql/server:2025-latest").WithPassword(password).Build();
            var mongo = new MongoDbBuilder("mongo:8").Build();
            var redis = new RedisBuilder("redis:7-alpine").Build();

            Task.WhenAll(sql.StartAsync(), mongo.StartAsync(), redis.StartAsync()).GetAwaiter().GetResult();

            var containers = new Containers(sql, mongo, redis, password);
            AppDomain.CurrentDomain.ProcessExit += (_, _) =>
                Task.WhenAll(sql.DisposeAsync().AsTask(), mongo.DisposeAsync().AsTask(), redis.DisposeAsync().AsTask()).GetAwaiter().GetResult();
            return containers;
        }
    }
}

/// <summary>A [Fact] that skips itself when the real SQL Server / MongoDB / Redis are not available.</summary>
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

/// <summary>A [Fact] that needs only a real Redis.</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class RealRedisFactAttribute : FactAttribute
{
    public RealRedisFactAttribute()
    {
        if (RealInfrastructure.RedisSkipReason is { } reason)
        {
            Skip = reason;
        }
    }
}
