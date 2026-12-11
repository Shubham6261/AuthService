using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Domain.Users;
using AuthService.Infrastructure.Email;
using AuthService.Infrastructure.Persistence;
using AuthService.UnitTests.Support;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AuthService.UnitTests.Services;

public class InfrastructureEdgeTests
{
    [Fact]
    public async Task Duplicate_email_insert_is_translated_to_UniqueConstraintException()
    {
        await using var host = await TestHost.CreateAsync();
        await host.CreateUserAsync("dup@test.com", Passwords.Strong);

        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<AuthDbContext>().Users.Add(new User("DUP@test.com", DateTime.UtcNow));

        await Should.ThrowAsync<UniqueConstraintException>(() => scope.ServiceProvider.GetRequiredService<IUnitOfWork>().SaveChangesAsync(default));
    }

    [Fact]
    public async Task Seeding_is_idempotent_and_skips_a_weak_admin_password()
    {
        await using var host = await TestHost.CreateAsync(new()
        {
            ["Seed:AdminEmail"] = "root@test.com",
            ["Seed:AdminPassword"] = "password",
        });

        await host.Services.InitializeDatabaseAsync();

        var admin = await host.InScopeAsync(sp => sp.GetRequiredService<IUserRepository>().FindByEmailAsync("root@test.com", default));
        admin.ShouldBeNull();
    }

    [Fact]
    public async Task Seeding_creates_a_confirmed_admin_once()
    {
        await using var host = await TestHost.CreateAsync(new()
        {
            ["Seed:AdminEmail"] = "root@test.com",
            ["Seed:AdminPassword"] = Passwords.Strong,
        });

        await host.Services.InitializeDatabaseAsync();

        var admin = await host.InScopeAsync(sp => sp.GetRequiredService<IUserRepository>().FindByEmailAsync("root@test.com", default));
        admin!.EmailConfirmed.ShouldBeTrue();
        admin.RoleNames().ShouldBe([Roles.Admin, Roles.User]);
        admin.PermissionNames().Count.ShouldBe(Permissions.All.Count);
    }

    [Theory]
    [InlineData("Development", true)]
    [InlineData("Production", false)]
    public async Task Console_sender_logs_bodies_only_in_development(string environment, bool bodyLogged)
    {
        var logger = new CapturingLogger();
        var sender = new ConsoleEmailSender(logger, new FakeEnvironment(environment));

        await sender.SendAsync(new EmailMessage("a@test.com", "Subject", "secret-token-in-body"), default);

        logger.Messages.Single().Contains("secret-token-in-body", StringComparison.Ordinal).ShouldBe(bodyLogged);
    }

    private sealed class CapturingLogger : ILogger<ConsoleEmailSender>
    {
        public List<string> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Messages.Add(formatter(state, exception));
    }

    private sealed class FakeEnvironment(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "tests";
        public string ContentRootPath { get; set; } = "/";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
