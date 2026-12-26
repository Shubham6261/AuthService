using AuthService.Application.Abstractions;
using AuthService.Application.Dtos;
using AuthService.Application.Services;
using AuthService.Domain.Outbox;
using AuthService.Infrastructure.Outbox;
using AuthService.Infrastructure.Persistence;
using AuthService.UnitTests.Support;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace AuthService.UnitTests.Outbox;

/// <summary>Transactional outbox: atomic with the business change, retried with backoff, leased, purged.</summary>
public class OutboxTests
{
    private static Task<TestHost> HostWith(IEmailSender sender, Dictionary<string, string?>? settings = null) =>
        TestHost.CreateAsync(settings, services =>
        {
            services.RemoveAll<IEmailSender>();
            services.AddSingleton(sender);
        });

    private static async Task<List<OutboxMessage>> MessagesAsync(TestHost host)
    {
        using var scope = host.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<AuthDbContext>().OutboxMessages.AsNoTracking().OrderBy(m => m.CreatedAtUtc).ToListAsync();
    }

    private static async Task RegisterWithoutDeliveryAsync(TestHost host, string email)
    {
        using var scope = host.Services.CreateScope();
        (await scope.ServiceProvider.GetRequiredService<AccountService>().RegisterAsync(new RegisterRequest(email, Passwords.Strong), default)).IsSuccess.ShouldBeTrue();
    }

    [Fact]
    public async Task The_email_is_saved_with_the_registration_and_its_payload_is_encrypted()
    {
        await using var host = await HostWith(new FlakyEmailSender(failures: 0));

        await RegisterWithoutDeliveryAsync(host, "atomic@test.com");

        var message = (await MessagesAsync(host)).Single();
        message.Type.ShouldBe(OutboxMessageTypes.Email);
        message.Status.ShouldBe(OutboxStatus.Pending);
        message.Payload.ShouldNotContain("atomic@test.com");
        message.Payload.ShouldNotContain("verify-email");
    }

    [Fact]
    public async Task Nothing_is_queued_when_the_unit_of_work_is_not_committed()
    {
        await using var host = await HostWith(new FlakyEmailSender(failures: 0));
        using (var scope = host.Services.CreateScope())
        {
            scope.ServiceProvider.GetRequiredService<IOutbox>().EnqueueEmail(new EmailMessage("rollback@test.com", "s", "b"));
            // No SaveChanges: the request failed before the commit.
        }

        (await MessagesAsync(host)).ShouldBeEmpty();
        (await host.DeliverOutboxAsync()).ShouldBe(0);
    }

    [Fact]
    public async Task Delivery_marks_the_message_processed_and_clears_the_payload()
    {
        var sender = new FlakyEmailSender(failures: 0);
        await using var host = await HostWith(sender);
        await RegisterWithoutDeliveryAsync(host, "deliver@test.com");

        (await host.DeliverOutboxAsync()).ShouldBe(1);

        sender.Sent.Single().To.ShouldBe("deliver@test.com");
        var message = (await MessagesAsync(host)).Single();
        message.Status.ShouldBe(OutboxStatus.Processed);
        message.Attempts.ShouldBe(1);
        message.Payload.ShouldBeEmpty();
        message.LockId.ShouldBeNull();
    }

    [Fact]
    public async Task Email_failures_do_not_break_registration_and_are_retried_after_the_backoff()
    {
        // 3 failures = one whole attempt (1 try + 2 quick Polly retries); the next attempt succeeds.
        var sender = new FlakyEmailSender(failures: 3);
        await using var host = await HostWith(sender);
        await RegisterWithoutDeliveryAsync(host, "retry@test.com");

        await host.DeliverOutboxAsync();

        sender.Calls.ShouldBe(3);
        sender.Sent.ShouldBeEmpty();
        var failed = (await MessagesAsync(host)).Single();
        failed.Status.ShouldBe(OutboxStatus.Pending);
        failed.Attempts.ShouldBe(1);
        failed.LastError!.ShouldContain("SMTP down");
        failed.NextAttemptAtUtc.ShouldBe(host.Time.GetUtcNow().UtcDateTime.AddSeconds(30));

        // Not due yet: nothing happens.
        (await host.DeliverOutboxAsync()).ShouldBe(0);

        host.Time.Advance(TimeSpan.FromSeconds(31));
        (await host.DeliverOutboxAsync()).ShouldBe(1);
        sender.Sent.Single().To.ShouldBe("retry@test.com");
        (await MessagesAsync(host)).Single().Status.ShouldBe(OutboxStatus.Processed);
    }

    [Fact]
    public async Task After_max_attempts_the_message_is_parked_as_failed_and_kept()
    {
        var sender = new FlakyEmailSender(failures: int.MaxValue);
        await using var host = await HostWith(sender, new() { ["Outbox:MaxAttempts"] = "2", ["Outbox:InProcessRetries"] = "0" });
        await RegisterWithoutDeliveryAsync(host, "dead@test.com");

        await host.DeliverOutboxAsync();
        host.Time.Advance(TimeSpan.FromMinutes(5));
        await host.DeliverOutboxAsync();
        host.Time.Advance(TimeSpan.FromDays(30));
        await host.DeliverOutboxAsync();

        sender.Calls.ShouldBe(2);
        var message = (await MessagesAsync(host)).Single();
        message.Status.ShouldBe(OutboxStatus.Failed);
        message.Attempts.ShouldBe(2);
        (await host.Services.GetRequiredService<OutboxProcessor>().PurgeProcessedAsync(default)).ShouldBe(0);
    }

    [Fact]
    public async Task A_message_leased_by_another_worker_is_skipped_until_the_lease_runs_out()
    {
        var sender = new FlakyEmailSender(failures: 0);
        await using var host = await HostWith(sender);
        await RegisterWithoutDeliveryAsync(host, "lease@test.com");

        // Simulate another instance that claimed the message and then crashed.
        var until = host.Time.GetUtcNow().UtcDateTime.AddSeconds(60);
        using (var scope = host.Services.CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<AuthDbContext>().OutboxMessages
                .ExecuteUpdateAsync(s => s.SetProperty(m => m.LockedUntilUtc, until).SetProperty(m => m.LockId, Guid.NewGuid()));
        }

        (await host.DeliverOutboxAsync()).ShouldBe(0);
        sender.Sent.ShouldBeEmpty();

        host.Time.Advance(TimeSpan.FromSeconds(61));
        (await host.DeliverOutboxAsync()).ShouldBe(1);
        sender.Sent.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Unknown_message_types_are_parked_instead_of_retried_forever()
    {
        await using var host = await HostWith(new FlakyEmailSender(failures: 0));
        using (var scope = host.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
            db.OutboxMessages.Add(OutboxMessage.Create("something.v9", "{}", host.Time.GetUtcNow().UtcDateTime));
            await db.SaveChangesAsync();
        }

        await host.DeliverOutboxAsync();

        var message = (await MessagesAsync(host)).Single();
        message.Status.ShouldBe(OutboxStatus.Failed);
        message.LastError!.ShouldContain("No handler");
    }

    [Fact]
    public async Task Purge_deletes_only_delivered_messages_older_than_the_retention()
    {
        await using var host = await HostWith(new FlakyEmailSender(failures: 0), new() { ["Outbox:RetentionHours"] = "24" });
        await RegisterWithoutDeliveryAsync(host, "purge@test.com");
        await host.DeliverOutboxAsync();
        var processor = host.Services.GetRequiredService<OutboxProcessor>();

        (await processor.PurgeProcessedAsync(default)).ShouldBe(0);
        host.Time.Advance(TimeSpan.FromHours(25));
        (await processor.PurgeProcessedAsync(default)).ShouldBe(1);
        (await MessagesAsync(host)).ShouldBeEmpty();
    }

    [Fact]
    public async Task Registering_an_existing_email_burns_the_same_hashing_time_and_notifies_the_owner()
    {
        var hasher = new CountingHasher();
        var sender = new FlakyEmailSender(failures: 0);
        await using var host = await TestHost.CreateAsync(configureServices: services =>
        {
            services.RemoveAll<IEmailSender>();
            services.AddSingleton<IEmailSender>(sender);
            services.AddSingleton<CountingHasher>(hasher);
            services.Decorate();
        });
        await host.CreateUserAsync("taken@test.com", Passwords.Strong);
        hasher.Reset();

        await host.InScopeAsync(sp => sp.GetRequiredService<AccountService>().RegisterAsync(new RegisterRequest("taken@test.com", Passwords.Strong2), default));

        hasher.Simulated.ShouldBe(1);
        sender.Sent.Single().Subject.ShouldBe("Someone tried to register with your email");
    }

    [Theory]
    [InlineData(1, 30)]
    [InlineData(2, 60)]
    [InlineData(3, 120)]
    [InlineData(8, 3600)]
    [InlineData(50, 3600)]
    public void Backoff_doubles_from_the_base_delay_and_is_capped(int attempts, int expectedSeconds) =>
        OutboxMessage.Backoff(attempts, TimeSpan.FromSeconds(30), TimeSpan.FromHours(1)).ShouldBe(TimeSpan.FromSeconds(expectedSeconds));

    private sealed class FlakyEmailSender(int failures) : IEmailSender
    {
        private int _remainingFailures = failures;

        public int Calls { get; private set; }
        public List<EmailMessage> Sent { get; } = [];

        public Task SendAsync(EmailMessage message, CancellationToken ct)
        {
            Calls++;
            if (_remainingFailures > 0)
            {
                _remainingFailures--;
                throw new InvalidOperationException("SMTP down");
            }

            Sent.Add(message);
            return Task.CompletedTask;
        }
    }
}

/// <summary>Wraps the real hasher and counts the "fake" verifications used to equalize response times.</summary>
internal sealed class CountingHasher
{
    public int Simulated { get; private set; }

    public void Reset() => Simulated = 0;

    public void OnSimulate() => Simulated++;
}

internal static class CountingHasherRegistration
{
    /// <summary>Replaces IPasswordHasher with a decorator around the real one that reports SimulateVerification calls.</summary>
    public static void Decorate(this IServiceCollection services)
    {
        var original = services.Single(d => d.ServiceType == typeof(IPasswordHasher));
        services.Remove(original);
        services.AddSingleton<IPasswordHasher>(sp =>
        {
            var inner = (IPasswordHasher)ActivatorUtilities.CreateInstance(sp, original.ImplementationType!);
            return new CountingPasswordHasher(inner, sp.GetRequiredService<CountingHasher>());
        });
    }

    private sealed class CountingPasswordHasher(IPasswordHasher inner, CountingHasher counter) : IPasswordHasher
    {
        public string Hash(AuthService.Domain.Users.User user, string password) => inner.Hash(user, password);

        public PasswordCheck Verify(AuthService.Domain.Users.User user, string hash, string password) => inner.Verify(user, hash, password);

        public void SimulateVerification(string password)
        {
            counter.OnSimulate();
            inner.SimulateVerification(password);
        }
    }
}
