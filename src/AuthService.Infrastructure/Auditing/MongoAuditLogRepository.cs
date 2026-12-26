using AuthService.Application.Abstractions;
using AuthService.Domain.Auditing;
using AuthService.Infrastructure.Outbox;
using MongoDB.Driver;

namespace AuthService.Infrastructure.Auditing;

/// <summary>
/// Audit log in MongoDB (append-only, high volume, flexible "details", automatic expiry with a TTL index).
/// Writes go through the transactional outbox: the event is saved in the SQL transaction of the change it
/// describes, and the outbox worker copies it to MongoDB afterwards (retrying while MongoDB is down). So an event is
/// never recorded for a change that was rolled back, and never lost for a change that was committed.
/// Reads (the admin endpoint) come straight from MongoDB, so a brand-new event shows up there after the worker ran
/// (normally milliseconds later): eventual consistency, a deliberate trade-off.
/// </summary>
public sealed class MongoAuditLogRepository(
    IMongoCollection<AuditEventDocument> collection,
    OutboxWriter outbox) : IAuditLogRepository
{
    public void Add(AuditLog entry) => outbox.EnqueueAuditEvent(AuditEventDocument.From(entry));

    public async Task<(IReadOnlyList<AuditLog> Items, int Total)> ListAsync(int page, int pageSize, Guid? userId, string? eventType, CancellationToken ct)
    {
        var f = Builders<AuditEventDocument>.Filter;
        var filter = f.Empty;
        if (userId is { } id)
        {
            filter &= f.Eq(d => d.UserId, id);
        }

        if (!string.IsNullOrWhiteSpace(eventType))
        {
            filter &= f.Eq(d => d.EventType, eventType);
        }

        var total = await collection.CountDocumentsAsync(filter, cancellationToken: ct);
        var docs = await collection.Find(filter)
            .Sort(Builders<AuditEventDocument>.Sort.Descending(d => d.OccurredAtUtc).Descending(d => d.Id))
            .Skip((page - 1) * pageSize)
            .Limit(pageSize)
            .ToListAsync(ct);
        return (docs.Select(d => d.ToDomain()).ToList(), (int)total);
    }
}

/// <summary>Creates the audit indexes once at startup (idempotent).</summary>
public static class MongoAuditIndexes
{
    public static async Task EnsureAsync(IMongoCollection<AuditEventDocument> collection, MongoOptions options, CancellationToken ct)
    {
        var keys = Builders<AuditEventDocument>.IndexKeys;
        await collection.Indexes.CreateManyAsync(
            [
                // "Show me this user's history, newest first."
                new CreateIndexModel<AuditEventDocument>(
                    keys.Ascending(d => d.UserId).Descending(d => d.OccurredAtUtc),
                    new CreateIndexOptions { Name = "userId_occurredAt" }),

                // "Show me all lockouts / token reuse events."
                new CreateIndexModel<AuditEventDocument>(
                    keys.Ascending(d => d.EventType).Descending(d => d.OccurredAtUtc),
                    new CreateIndexOptions { Name = "eventType_occurredAt" }),

                // Retention: MongoDB deletes documents older than AuditRetentionDays in the background.
                new CreateIndexModel<AuditEventDocument>(
                    keys.Ascending(d => d.OccurredAtUtc),
                    new CreateIndexOptions { Name = "occurredAt_ttl", ExpireAfter = TimeSpan.FromDays(options.AuditRetentionDays) }),
            ],
            ct);
    }
}
