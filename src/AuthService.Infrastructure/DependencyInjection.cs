using AuthService.Application.Abstractions;
using AuthService.Application.Options;
using AuthService.Infrastructure.Email;
using AuthService.Infrastructure.Persistence;
using AuthService.Infrastructure.Security;
using AuthService.Infrastructure.Tokens;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using LockoutOptions = AuthService.Application.Options.LockoutOptions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.StackExchangeRedis;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace AuthService.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        services.TryAddSingleton(TimeProvider.System);

        services.AddOptions<DatabaseOptions>()
            .Bind(configuration.GetSection(DatabaseOptions.SectionName))
            .Configure(o => o.ConnectionString = configuration.GetConnectionString("Database") ?? o.ConnectionString)
            .ValidateDataAnnotations()
            .ValidateOnStart();
        services.AddOptions<SeedOptions>().Bind(configuration.GetSection(SeedOptions.SectionName));
        services.AddOptions<EmailOptions>().Bind(configuration.GetSection(EmailOptions.SectionName)).ValidateDataAnnotations().ValidateOnStart();
        services.AddOptions<PasswordHasherOptions>()
            .Configure(o =>
            {
                o.CompatibilityMode = PasswordHasherCompatibilityMode.IdentityV3;
                o.IterationCount = configuration.GetValue("PasswordHashing:IterationCount", 210_000);
            });

        // Relational database: SQL Server (dev + production) or SQLite (tests / zero-dependency runs).
        services.AddDbContext<AuthDbContext>((sp, options) =>
        {
            var db = sp.GetRequiredService<IOptions<DatabaseOptions>>().Value;
            if (db.Provider == DatabaseProvider.Sqlite)
            {
                options.UseSqlite(db.ConnectionString);
            }
            else
            {
                // Retries transient SQL Server / Azure SQL errors (failover, throttling) automatically.
                options.UseSqlServer(db.EffectiveConnectionString(), sql => sql.EnableRetryOnFailure(5));
            }
        });

        services.AddScoped<IUnitOfWork, UnitOfWork>();
        services.AddScoped<IUserRepository, UserRepository>();
        services.AddScoped<IRoleRepository, RoleRepository>();
        services.AddScoped<IRefreshTokenRepository, RefreshTokenRepository>();
        services.AddScoped<IOneTimeTokenRepository, OneTimeTokenRepository>();
        services.AddScoped<IRecoveryCodeRepository, RecoveryCodeRepository>();
        services.AddScoped<IServiceClientRepository, ServiceClientRepository>();

        // Audit/security events: MongoDB when configured (polyglot persistence), otherwise the relational table.
        var mongo = configuration.GetSection(Auditing.MongoOptions.SectionName).Get<Auditing.MongoOptions>() ?? new Auditing.MongoOptions();
        services.AddOptions<Auditing.MongoOptions>().Bind(configuration.GetSection(Auditing.MongoOptions.SectionName)).ValidateDataAnnotations().ValidateOnStart();
        if (mongo.IsConfigured)
        {
            services.AddSingleton<MongoDB.Driver.IMongoClient>(_ =>
            {
                var settings = MongoDB.Driver.MongoClientSettings.FromConnectionString(mongo.ConnectionString);
                settings.ServerSelectionTimeout = TimeSpan.FromSeconds(5);
                settings.ConnectTimeout = TimeSpan.FromSeconds(5);
                settings.ApplicationName = "auth-service";
                return new MongoDB.Driver.MongoClient(settings);
            });
            services.AddSingleton(sp => sp.GetRequiredService<MongoDB.Driver.IMongoClient>().GetDatabase(mongo.Database));
            services.AddSingleton(sp => sp.GetRequiredService<MongoDB.Driver.IMongoDatabase>().GetCollection<Auditing.AuditEventDocument>(mongo.AuditCollection));
            services.AddScoped<IAuditLogRepository, Auditing.MongoAuditLogRepository>();
            services.AddScoped<Outbox.IOutboxHandler, Outbox.MongoAuditOutboxHandler>();
        }
        else
        {
            services.AddScoped<IAuditLogRepository, AuditLogRepository>();
        }

        // Data Protection key ring shared through the database, so any instance can decrypt what another encrypted.
        services.AddDataProtection()
            .SetApplicationName("AuthService")
            .PersistKeysToDbContext<AuthDbContext>();

        // Distributed cache: Redis when configured, otherwise in-memory (single instance / tests).
        var redis = configuration.GetConnectionString("Redis");
        if (!string.IsNullOrWhiteSpace(redis))
        {
            services.AddSingleton<IConnectionMultiplexer>(_ => ConnectionMultiplexer.Connect(redis));
            services.AddStackExchangeRedisCache(_ => { });

            // Reuse one multiplexer for the cache and the health check (it is designed to be shared).
            services.AddOptions<RedisCacheOptions>()
                .Configure<IConnectionMultiplexer>((o, mux) => o.ConnectionMultiplexerFactory = () => Task.FromResult(mux));
        }
        else
        {
            services.AddDistributedMemoryCache();
        }

        services.AddSingleton<IPasswordHasher, IdentityPasswordHasher>();
        services.AddSingleton<ISecretProtector, DataProtectionSecretProtector>();
        services.AddSingleton<ITotpService, TotpService>();
        services.AddSingleton<ITokenRevocationStore, DistributedCacheRevocationStore>();
        services.AddSingleton<AccessTokenRevocationChecker>();
        services.AddSingleton<SigningKeyStore>();
        services.AddSingleton<ISigningKeyManager>(sp => sp.GetRequiredService<SigningKeyStore>());
        services.AddSingleton<JwtTokenService>();
        services.AddSingleton<IAccessTokenIssuer>(sp => sp.GetRequiredService<JwtTokenService>());
        services.AddSingleton<IAccessTokenValidator>(sp => sp.GetRequiredService<JwtTokenService>());

        // Transactional outbox: emails (and MongoDB audit events) are saved with the business change and delivered by
        // a background worker with retries, instead of inline in the request.
        services.AddOptions<Outbox.OutboxOptions>().Bind(configuration.GetSection(Outbox.OutboxOptions.SectionName)).ValidateDataAnnotations().ValidateOnStart();
        services.AddScoped<Outbox.OutboxWriter>();
        services.AddScoped<IOutbox>(sp => sp.GetRequiredService<Outbox.OutboxWriter>());
        services.AddScoped<Outbox.IOutboxHandler, Outbox.EmailOutboxHandler>();
        services.AddSingleton<Outbox.OutboxSignal>();
        services.AddSingleton<Outbox.OutboxProcessor>();
        if (configuration.GetValue($"{Outbox.OutboxOptions.SectionName}:EnableWorker", true))
        {
            services.AddHostedService<Outbox.OutboxWorker>();
        }

        services.AddSingleton<ConsoleEmailSender>();
        services.AddSingleton<SmtpEmailSender>();
        services.AddSingleton<IEmailSender>(sp => sp.GetRequiredService<IOptions<EmailOptions>>().Value.Provider == EmailProvider.Smtp
            ? sp.GetRequiredService<SmtpEmailSender>()
            : sp.GetRequiredService<ConsoleEmailSender>());

        services.AddOptions<JwtOptions>().Bind(configuration.GetSection(JwtOptions.SectionName))
            .ValidateDataAnnotations()
            .Validate(o => TimeSpan.FromHours(o.RetiredKeyPublishHours) > o.AccessTokenLifetime, "Jwt:RetiredKeyPublishHours must be longer than the access token lifetime.")
            .ValidateOnStart();
        services.AddOptions<PasswordPolicyOptions>().Bind(configuration.GetSection(PasswordPolicyOptions.SectionName))
            .ValidateDataAnnotations()
            .Validate(o => o.MaxLength >= o.MinLength, "PasswordPolicy:MaxLength must be >= MinLength.")
            .ValidateOnStart();
        services.AddOptions<LockoutOptions>().Bind(configuration.GetSection(LockoutOptions.SectionName)).ValidateDataAnnotations().ValidateOnStart();
        services.AddOptions<AccountOptions>().Bind(configuration.GetSection(AccountOptions.SectionName)).ValidateDataAnnotations().ValidateOnStart();

        return services;
    }
}
