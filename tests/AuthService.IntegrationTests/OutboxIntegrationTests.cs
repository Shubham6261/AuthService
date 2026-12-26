using System.Net;
using System.Net.Http.Json;
using AuthService.Domain.Outbox;
using AuthService.Infrastructure.Outbox;
using AuthService.Infrastructure.Persistence;
using AuthService.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthService.IntegrationTests;

/// <summary>The real hosted BackgroundService delivers outbox messages (no test-side draining).</summary>
public sealed class OutboxWorkerFactory : AuthApiFactory
{
    protected override IDictionary<string, string?> Settings
    {
        get
        {
            var settings = base.Settings;
            settings["Outbox:EnableWorker"] = "true";
            return settings;
        }
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);

        // Undo the per-request draining of the base factory: delivery must come from OutboxWorker alone.
        builder.ConfigureTestServices(services =>
        {
            var drain = services.Where(d => d.ImplementationType == typeof(DrainOutboxStartupFilter)).ToList();
            foreach (var descriptor in drain)
            {
                services.Remove(descriptor);
            }
        });
    }
}

public class OutboxWorkerTests(OutboxWorkerFactory factory) : IClassFixture<OutboxWorkerFactory>
{
    [Fact]
    public async Task The_background_worker_delivers_the_verification_email_after_the_commit()
    {
        var client = factory.CreateClient();
        var email = ApiTestExtensions.UniqueEmail("worker");

        (await client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = Passwords.Strong })).StatusCode.ShouldBe(HttpStatusCode.Accepted);

        // The commit wakes the worker, so this normally takes milliseconds; allow plenty of time on slow CI machines.
        var deadline = DateTime.UtcNow.AddSeconds(15);
        while (factory.Email.For(email).Count == 0 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20);
        }

        factory.Email.For(email).Single().Subject.ShouldBe("Verify your email address");
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
        var stored = await db.OutboxMessages.AsNoTracking().ToListAsync();
        stored.ShouldContain(m => m.Type == OutboxMessageTypes.Email && m.Status == OutboxStatus.Processed);
    }
}

/// <summary>MongoDB configured but unreachable: sign-in keeps working and audit events wait safely in the outbox.</summary>
public sealed class MongoDownFactory : AuthApiFactory
{
    protected override IDictionary<string, string?> Settings
    {
        get
        {
            var settings = base.Settings;
            settings["Mongo:ConnectionString"] = "mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=500&connectTimeoutMS=500";
            settings["Outbox:InProcessRetries"] = "0";
            settings["Outbox:DeliveryTimeoutSeconds"] = "1";
            return settings;
        }
    }
}

public class MongoDownTests(MongoDownFactory factory) : IClassFixture<MongoDownFactory>
{
    [Fact]
    public async Task Login_succeeds_while_MongoDB_is_down_and_the_audit_event_stays_queued_for_retry()
    {
        var client = factory.CreateClient();

        var login = await client.LoginAsync(AuthApiFactory.AdminEmail, AuthApiFactory.AdminPassword);
        login.AccessToken.ShouldNotBeNullOrEmpty();

        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
        var audit = await db.OutboxMessages.AsNoTracking().Where(m => m.Type == OutboxMessageTypes.MongoAudit).ToListAsync();
        audit.ShouldNotBeEmpty();
        audit.ShouldAllBe(m => m.Status == OutboxStatus.Pending && m.Attempts >= 1 && m.LastError != null && m.NextAttemptAtUtc > m.CreatedAtUtc);
        (await db.AuditLogs.CountAsync()).ShouldBe(0);
    }
}
