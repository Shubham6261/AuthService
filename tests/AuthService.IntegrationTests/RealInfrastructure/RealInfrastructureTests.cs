using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Application.Dtos;
using AuthService.Domain.Auditing;
using AuthService.Domain.Users;
using AuthService.Infrastructure.Auditing;
using AuthService.Infrastructure.Persistence;
using AuthService.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MongoDB.Bson;
using MongoDB.Driver;

namespace AuthService.IntegrationTests.RealInfrastructure;

/// <summary>
/// End-to-end tests against a real SQL Server and a real MongoDB (skipped automatically when they are not running).
/// Run only these: dotnet test --filter Category=RealInfrastructure
/// </summary>
[Trait("Category", RealInfrastructure.Category)]
public sealed class RealInfrastructureTests(RealInfrastructureApiFactory factory) : IClassFixture<RealInfrastructureApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private Task<TokenResponse> AdminAsync() => _client.LoginAsync(AuthApiFactory.AdminEmail, AuthApiFactory.AdminPassword);

    [RealInfrastructureFact]
    public async Task Startup_creates_the_SQL_Server_database_with_migrations_and_seeds_the_admin()
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();

        db.Database.ProviderName.ShouldBe("Microsoft.EntityFrameworkCore.SqlServer");
        db.Database.GetDbConnection().Database.ShouldBe(factory.SqlDatabaseName);
        (await db.Database.GetPendingMigrationsAsync()).ShouldBeEmpty();
        (await db.Database.GetAppliedMigrationsAsync()).ShouldContain(m => m.EndsWith("_InitialCreate", StringComparison.Ordinal));
        var admin = User.NormalizeEmail(AuthApiFactory.AdminEmail);
        (await db.Users.CountAsync(u => u.NormalizedEmail == admin)).ShouldBe(1);
    }

    [RealInfrastructureFact]
    public async Task Full_flow_register_verify_login_refresh_me_logout_works_on_SQL_Server()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var tokens = await _client.LoginAsync(email);

        var me = await _client.GetAsync("/api/v1/users/me", tokens.AccessToken);
        me.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await me.Content.ReadFromJsonAsync<UserProfileResponse>())!.Email.ShouldBe(email);

        var refreshed = await _client.RefreshAsync(tokens.RefreshToken!);
        refreshed.StatusCode.ShouldBe(HttpStatusCode.OK);
        var rotated = (await refreshed.Content.ReadFromJsonAsync<TokenResponse>())!;

        // Re-using the old refresh token is detected (reuse detection) and kills the family.
        (await _client.RefreshAsync(tokens.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.RefreshAsync(rotated.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        var again = await _client.LoginAsync(email);
        (await _client.PostAsync("/api/v1/auth/logout", again.AccessToken, new { refreshToken = again.RefreshToken })).IsSuccessStatusCode.ShouldBeTrue();
        (await _client.GetAsync("/api/v1/users/me", again.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [RealInfrastructureFact]
    public async Task Audit_events_go_to_MongoDB_not_SQL_and_the_admin_endpoint_reads_them_back()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var user = await _client.LoginAsync(email);
        var userId = (await (await _client.GetAsync("/api/v1/users/me", user.AccessToken)).Content.ReadFromJsonAsync<UserProfileResponse>())!.Id;

        var collection = factory.Services.GetRequiredService<IMongoCollection<AuditEventDocument>>();
        var stored = await collection.Find(d => d.UserId == userId).ToListAsync();
        stored.Select(d => d.EventType).ShouldBe([AuditEvents.UserRegistered, AuditEvents.EmailVerified, AuditEvents.LoginSucceeded], ignoreOrder: true);

        // Guids are stored as standard BSON UUIDs (subtype 4), readable from any driver / mongosh.
        var raw = await collection.Database.GetCollection<BsonDocument>(collection.CollectionNamespace.CollectionName)
            .Find(new BsonDocument("_id", new BsonBinaryData(stored[0].Id, GuidRepresentation.Standard))).FirstOrDefaultAsync();
        raw.ShouldNotBeNull();
        raw["occurredAt"].BsonType.ShouldBe(BsonType.DateTime);

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
            (await db.AuditLogs.CountAsync()).ShouldBe(0);
        }

        var admin = await AdminAsync();
        var response = await _client.GetAsync($"/api/v1/admin/audit-logs?userId={userId}", admin.AccessToken);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var page = (await response.Content.ReadFromJsonAsync<PagedResponse<AuditLogResponse>>())!;
        page.Total.ShouldBe(3);
        page.Items.Select(i => i.EventType).ShouldBe([AuditEvents.UserRegistered, AuditEvents.EmailVerified, AuditEvents.LoginSucceeded], ignoreOrder: true);
        page.Items.Select(i => i.OccurredAtUtc).ShouldBeInOrder(Shouldly.SortDirection.Descending);

        var byType = (await (await _client.GetAsync($"/api/v1/admin/audit-logs?userId={userId}&eventType={AuditEvents.LoginSucceeded}", admin.AccessToken))
            .Content.ReadFromJsonAsync<PagedResponse<AuditLogResponse>>())!;
        byType.Items.ShouldHaveSingleItem().EventType.ShouldBe(AuditEvents.LoginSucceeded);
    }

    [RealInfrastructureFact]
    public async Task MongoDB_audit_indexes_exist_including_the_TTL_retention_index()
    {
        var collection = factory.Services.GetRequiredService<IMongoCollection<AuditEventDocument>>();
        var indexes = await (await collection.Indexes.ListAsync()).ToListAsync();
        var byName = indexes.ToDictionary(i => i["name"].AsString);

        byName.Keys.ShouldBe(["_id_", "userId_occurredAt", "eventType_occurredAt", "occurredAt_ttl"], ignoreOrder: true);
        byName["userId_occurredAt"]["key"].AsBsonDocument.ShouldBe(new BsonDocument { { "userId", 1 }, { "occurredAt", -1 } });
        byName["eventType_occurredAt"]["key"].AsBsonDocument.ShouldBe(new BsonDocument { { "eventType", 1 }, { "occurredAt", -1 } });
        byName["occurredAt_ttl"]["expireAfterSeconds"].ToInt64().ShouldBe((long)TimeSpan.FromDays(90).TotalSeconds);

        // Creating them again at the next startup is a no-op, not an error.
        await MongoAuditIndexes.EnsureAsync(collection, new MongoOptions { AuditRetentionDays = 90 }, CancellationToken.None);
    }

    [RealInfrastructureFact]
    public async Task Readiness_reports_SQL_Server_MongoDB_and_Redis_healthy()
    {
        var response = await _client.GetAsync(new Uri("/health/ready", UriKind.Relative));
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        json.GetProperty("status").GetString().ShouldBe("Healthy");
        json.GetProperty("checks").EnumerateArray()
            .ToDictionary(c => c.GetProperty("name").GetString()!, c => c.GetProperty("status").GetString())
            .ShouldBe(new Dictionary<string, string?> { ["database"] = "Healthy", ["redis"] = "Healthy", ["mongodb"] = "Healthy" });
    }

    [RealInfrastructureFact]
    public async Task SQL_Server_unique_index_violation_is_translated_to_UniqueConstraintException()
    {
        var email = ApiTestExtensions.UniqueEmail("dup");
        using (var first = factory.Services.CreateScope())
        {
            first.ServiceProvider.GetRequiredService<AuthDbContext>().Users.Add(new User(email, DateTime.UtcNow));
            await first.ServiceProvider.GetRequiredService<IUnitOfWork>().SaveChangesAsync(CancellationToken.None);
        }

        using var second = factory.Services.CreateScope();
        second.ServiceProvider.GetRequiredService<AuthDbContext>().Users.Add(new User(email.ToUpperInvariant(), DateTime.UtcNow));
        await Should.ThrowAsync<UniqueConstraintException>(() => second.ServiceProvider.GetRequiredService<IUnitOfWork>().SaveChangesAsync(CancellationToken.None));
    }

    [RealInfrastructureFact]
    public async Task Concurrent_duplicate_registrations_all_look_the_same_and_create_one_user()
    {
        var email = ApiTestExtensions.UniqueEmail("race");
        var responses = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ =>
            _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = Passwords.Strong })));

        responses.ShouldAllBe(r => r.StatusCode == HttpStatusCode.Accepted);
        var normalized = User.NormalizeEmail(email);
        using var scope = factory.Services.CreateScope();
        (await scope.ServiceProvider.GetRequiredService<AuthDbContext>().Users.CountAsync(u => u.NormalizedEmail == normalized)).ShouldBe(1);
    }

    [RealInfrastructureFact]
    public async Task Delivering_the_same_audit_event_twice_stores_it_once_in_MongoDB()
    {
        var log = new AuditLog(AuditEvents.LoginSucceeded, Guid.NewGuid(), null, "127.0.0.1", "it", "idempotency", DateTime.UtcNow);
        var message = AuthService.Domain.Outbox.OutboxMessage.Create(
            AuthService.Infrastructure.Outbox.OutboxMessageTypes.MongoAudit,
            JsonSerializer.Serialize(AuditEventDocument.From(log)),
            DateTime.UtcNow);
        var collection = factory.Services.GetRequiredService<IMongoCollection<AuditEventDocument>>();
        var handler = new AuthService.Infrastructure.Outbox.MongoAuditOutboxHandler(collection);

        await handler.HandleAsync(message, default);
        await handler.HandleAsync(message, default); // e.g. the worker crashed before marking it processed

        (await collection.CountDocumentsAsync(d => d.Id == log.Id)).ShouldBe(1);
    }
}
