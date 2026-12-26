using AuthService.Application;
using AuthService.Application.Abstractions;
using AuthService.Application.Security;
using AuthService.Domain.Users;
using AuthService.Infrastructure;
using AuthService.Infrastructure.Outbox;
using AuthService.Infrastructure.Persistence;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;

namespace AuthService.UnitTests.Support;

/// <summary>
/// Real application + infrastructure services wired against an in-memory SQLite database,
/// an in-memory distributed cache and a controllable clock. Fast, isolated per test.
/// </summary>
public sealed class TestHost : IAsyncDisposable
{
    private readonly SqliteConnection _keepAlive;

    private TestHost(ServiceProvider provider, SqliteConnection keepAlive, FakeTimeProvider time, CapturingEmailSender email)
    {
        Services = provider;
        _keepAlive = keepAlive;
        Time = time;
        Email = email;
    }

    public ServiceProvider Services { get; }
    public FakeTimeProvider Time { get; }
    public CapturingEmailSender Email { get; }

    public static async Task<TestHost> CreateAsync(Dictionary<string, string?>? overrides = null, Action<IServiceCollection>? configureServices = null)
    {
        var dbName = $"file:unit-{Guid.NewGuid():N}?mode=memory&cache=shared";
        var connectionString = $"Data Source={dbName}";
        var keepAlive = new SqliteConnection(connectionString);
        await keepAlive.OpenAsync();

        var settings = new Dictionary<string, string?>
        {
            ["ConnectionStrings:Database"] = connectionString,
            ["Database:Provider"] = "Sqlite",
            ["Database:MigrateOnStartup"] = "true",
            ["Jwt:Issuer"] = "https://auth.test",
            ["Jwt:Audience"] = "test-api",
            ["Jwt:KeyRotationDays"] = "0",
            ["PasswordHashing:IterationCount"] = "1000",
            ["Account:FrontendBaseUrl"] = "https://app.test",
            ["Lockout:MaxFailedAttempts"] = "3",
            ["Lockout:BaseLockoutSeconds"] = "60",
            ["Lockout:MaxLockoutMinutes"] = "10",
            ["Outbox:InProcessRetryDelayMilliseconds"] = "1",
        };
        foreach (var (key, value) in overrides ?? [])
        {
            settings[key] = value;
        }

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));
        var email = new CapturingEmailSender();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(time);
        services.AddApplication();
        services.AddInfrastructure(configuration);
        services.RemoveAll<IEmailSender>();
        services.AddSingleton<IEmailSender>(email);
        services.AddSingleton<IRequestContext>(new StaticRequestContext());
        configureServices?.Invoke(services);

        var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
        await provider.InitializeDatabaseAsync();
        return new TestHost(provider, keepAlive, time, email);
    }

    /// <summary>Creates a user directly in the database (bypassing the HTTP layer).</summary>
    public async Task<User> CreateUserAsync(string email, string password, bool confirmed = true, params string[] roles)
    {
        using var scope = Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        var now = Time.GetUtcNow().UtcDateTime;
        var user = new User(email, now);
        user.SetPasswordHash(hasher.Hash(user, password), now);
        if (confirmed)
        {
            user.ConfirmEmail(now);
        }

        foreach (var roleName in roles.Length == 0 ? [Roles.User] : roles)
        {
            var normalized = Role.Normalize(roleName);
            var role = db.Roles.Single(r => r.NormalizedName == normalized);
            user.AddRole(role, now);
        }

        db.Users.Add(user);
        await db.SaveChangesAsync();
        return user;
    }

    /// <summary>
    /// Runs the action in its own DI scope (like one request), then delivers whatever it put in the outbox, the way
    /// the background worker would right after the commit. Keeps email assertions deterministic.
    /// </summary>
    public async Task<T> InScopeAsync<T>(Func<IServiceProvider, Task<T>> action)
    {
        T result;
        using (var scope = Services.CreateScope())
        {
            result = await action(scope.ServiceProvider);
        }

        await DeliverOutboxAsync();
        return result;
    }

    /// <summary>Delivers every due outbox message (what <c>OutboxWorker</c> does in the running service).</summary>
    public Task<int> DeliverOutboxAsync() => Services.GetRequiredService<OutboxProcessor>().ProcessUntilEmptyAsync(CancellationToken.None);

    public async ValueTask DisposeAsync()
    {
        await Services.DisposeAsync();
        await _keepAlive.DisposeAsync();
    }
}

public sealed class CapturingEmailSender : IEmailSender
{
    private readonly List<EmailMessage> _messages = [];

    public IReadOnlyList<EmailMessage> Messages
    {
        get
        {
            lock (_messages)
            {
                return _messages.ToList();
            }
        }
    }

    public Task SendAsync(EmailMessage message, CancellationToken ct)
    {
        lock (_messages)
        {
            _messages.Add(message);
        }

        return Task.CompletedTask;
    }

    /// <summary>Pulls the token out of the last link sent to the address (…?token=XYZ).</summary>
    public string LastTokenFor(string to)
    {
        var body = Messages.Last(m => m.To == to && m.TextBody.Contains("token=", StringComparison.Ordinal)).TextBody;
        var start = body.IndexOf("token=", StringComparison.Ordinal) + "token=".Length;
        var end = body.IndexOfAny([' ', '\n', '\r', '&'], start);
        return Uri.UnescapeDataString(end < 0 ? body[start..] : body[start..end]);
    }
}

public sealed class StaticRequestContext : IRequestContext
{
    public string? IpAddress => "127.0.0.1";
    public string? UserAgent => "unit-tests";
}

public static class Passwords
{
    public const string Strong = "Correct-Horse-42-Battery";
    public const string Strong2 = "Another-Strong-Pass-77";
}

public static class TestPolicies
{
    public static IPasswordPolicy Default() =>
        new PasswordPolicy(Microsoft.Extensions.Options.Options.Create(new AuthService.Application.Options.PasswordPolicyOptions()));
}
