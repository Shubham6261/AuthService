using AuthService.Application.Abstractions;
using AuthService.Api.Endpoints;
using AuthService.Infrastructure.Outbox;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;

namespace AuthService.IntegrationTests.Infrastructure;

/// <summary>
/// Boots the real API in memory (TestServer) with:
/// - SQLite in-memory (shared-cache) instead of SQL Server, in-memory distributed cache instead of Redis;
/// - a controllable clock, a captured email outbox and a fake external-login handler.
/// No Docker needed. Each test class gets its own factory, so its own database.
/// </summary>
public class AuthApiFactory : WebApplicationFactory<Program>
{
    public const string AdminEmail = "admin@test.com";
    public const string AdminPassword = "Sup3r-Secure-Seed-Pass!";

    private readonly SqliteConnection _keepAlive;
    private readonly string _connectionString;

    public AuthApiFactory()
    {
        _connectionString = $"Data Source=file:it-{Guid.NewGuid():N}?mode=memory&cache=shared";
        _keepAlive = new SqliteConnection(_connectionString);
        _keepAlive.Open();
    }

    public FakeTimeProvider Time { get; } = new(DateTimeOffset.UtcNow);
    public CapturingEmailSender Email { get; } = new();

    protected virtual IDictionary<string, string?> Settings => new Dictionary<string, string?>
    {
        ["ConnectionStrings:Database"] = _connectionString,
        ["ConnectionStrings:Redis"] = string.Empty,
        ["Database:Provider"] = "Sqlite",
        ["Database:MigrateOnStartup"] = "true",
        ["Jwt:Issuer"] = "http://localhost",
        ["Jwt:Audience"] = "test-api",
        ["Jwt:KeyRotationDays"] = "0",
        ["PasswordHashing:IterationCount"] = "1000",
        ["Seed:AdminEmail"] = AdminEmail,
        ["Seed:AdminPassword"] = AdminPassword,
        ["Account:FrontendBaseUrl"] = "https://app.test",
        ["Lockout:MaxFailedAttempts"] = "3",
        ["Lockout:BaseLockoutSeconds"] = "60",
        ["Security:UseHttpsRedirection"] = "false",
        ["Security:EnableApiDocs"] = "true",
        ["Serilog:MinimumLevel:Default"] = "Warning",
        ["RateLimiting:GlobalPerIpPerMinute"] = "100000",
        ["RateLimiting:Login:PerIpPermitLimit"] = "10000",
        ["RateLimiting:Login:PerEmailPermitLimit"] = "10000",
        ["RateLimiting:Register:PerIpPermitLimit"] = "10000",
        ["RateLimiting:Register:PerEmailPermitLimit"] = "10000",
        ["RateLimiting:ForgotPassword:PerIpPermitLimit"] = "10000",
        ["RateLimiting:ForgotPassword:PerEmailPermitLimit"] = "10000",
        ["RateLimiting:Token:PerIpPermitLimit"] = "10000",
        ["ExternalAuth:Google:ClientId"] = "test-google-client-id",
        ["ExternalAuth:Google:ClientSecret"] = "test-google-secret",
        ["ExternalAuth:GitHub:ClientId"] = "test-github-client-id",
        ["ExternalAuth:GitHub:ClientSecret"] = "test-github-secret",
        ["ExternalAuth:AllowedReturnUrls:0"] = "https://app.test/auth/callback",
        ["Cors:AllowedOrigins:0"] = "https://app.test",
        // The hosted outbox worker is off here; DrainOutboxStartupFilter delivers after each request instead, so tests
        // can assert on emails and MongoDB audit events right after the call. OutboxWorkerTests covers the real worker.
        ["Outbox:EnableWorker"] = "false",
        ["Outbox:InProcessRetryDelayMilliseconds"] = "1",
    };

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        foreach (var (key, value) in Settings)
        {
            builder.UseSetting(key, value);
        }

        builder.ConfigureTestServices(services =>
        {
            services.AddTransient<IStartupFilter, DrainOutboxStartupFilter>();
            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(Time);
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(Email);

            // Replace the "External" cookie (filled by Google/GitHub after the redirect dance) with a fake
            // that reads the external identity from test headers.
            services.Configure<AuthenticationOptions>(o =>
                o.SchemeMap[ExternalAuthEndpoints.ExternalCookieScheme].HandlerType = typeof(FakeExternalHandler));
        });
    }

    /// <summary>Delivers every due outbox message now (what the background worker does in the running service).</summary>
    public Task<int> DeliverOutboxAsync() => Services.GetRequiredService<OutboxProcessor>().ProcessUntilEmptyAsync(CancellationToken.None);

    public HttpClient CreateNoRedirectClient() => CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing)
        {
            _keepAlive.Dispose();
        }
    }
}

/// <summary>Very low limits, to prove that 429 is returned.</summary>
public sealed class RateLimitedApiFactory : AuthApiFactory
{
    protected override IDictionary<string, string?> Settings
    {
        get
        {
            var settings = base.Settings;
            settings["RateLimiting:Login:PerIpPermitLimit"] = "1000";
            settings["RateLimiting:Login:PerEmailPermitLimit"] = "3";
            settings["RateLimiting:Register:PerIpPermitLimit"] = "2";
            settings["RateLimiting:Register:PerEmailPermitLimit"] = "1000";
            settings["RateLimiting:ForgotPassword:PerIpPermitLimit"] = "1000";
            settings["RateLimiting:ForgotPassword:PerEmailPermitLimit"] = "2";
            return settings;
        }
    }

    /// <summary>Header that makes the test server drop Content-Length, like Kestrel does for a chunked upload.</summary>
    public const string UnknownLengthHeader = "X-Test-Unknown-Length";

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);

        // TestServer always knows the body length, so it fills in Content-Length even for chunked HttpContent.
        // Kestrel does not: a "Transfer-Encoding: chunked" request has ContentLength == null. This filter recreates
        // that, so the test really covers requests without a Content-Length.
        builder.ConfigureServices(services => services.AddTransient<Microsoft.AspNetCore.Hosting.IStartupFilter, UnknownContentLengthStartupFilter>());
    }

    private sealed class UnknownContentLengthStartupFilter : Microsoft.AspNetCore.Hosting.IStartupFilter
    {
        public Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> Configure(Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> next) => app =>
        {
            app.Use(async (context, nextMiddleware) =>
            {
                if (context.Request.Headers.ContainsKey(UnknownLengthHeader))
                {
                    context.Request.ContentLength = null;
                }

                await nextMiddleware(context);
            });
            next(app);
        };
    }
}

/// <summary>
/// After each request, delivers what the request put in the outbox, like the worker does a few milliseconds after
/// the commit in the running service. The client gets the response only after this ran, so assertions see the
/// emails and MongoDB audit events without polling.
/// </summary>
internal sealed class DrainOutboxStartupFilter : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use(async (context, nextMiddleware) =>
        {
            await nextMiddleware(context);
            await context.RequestServices.GetRequiredService<OutboxProcessor>().ProcessUntilEmptyAsync(CancellationToken.None);
        });
        next(app);
    };
}
