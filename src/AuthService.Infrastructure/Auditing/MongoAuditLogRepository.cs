using AuthService.Application.Abstractions;
using AuthService.Domain.Auditing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MongoDB.Driver;

namespace AuthService.Infrastructure.Auditing;

/// <summary>An audit store that collects events during the request and writes them after the SQL commit.</summary>
public interface IBufferedAuditLog
{
    Task FlushAsync(CancellationToken ct);
}

/// <summary>
/// Audit log in MongoDB (append-only, high volume, flexible "details", automatic expiry with a TTL index).
/// Events are buffered for the current request (scoped) and inserted in one batch after the relational unit of work
/// commits, so an event is never recorded for a change that was rolled back. If MongoDB is down, the request still
/// succeeds and the event is written to the error log instead (availability of sign-in beats audit completeness;
/// the structured log is the backup trail).
/// </summary>
public sealed class MongoAuditLogRepository(
    IMongoCollection<AuditEventDocument> collection,
    ILogger<MongoAuditLogRepository> logger) : IAuditLogRepository, IBufferedAuditLog
{
    private readonly List<AuditEventDocument> _pending = [];

    public void Add(AuditLog entry) => _pending.Add(AuditEventDocument.From(entry));

    public async Task FlushAsync(CancellationToken ct)
    {
        if (_pending.Count == 0)
        {
            return;
        }

        var batch = _pending.ToList();
        _pending.Clear();
        try
        {
            await collection.InsertManyAsync(batch, new InsertManyOptions { IsOrdered = false }, ct);
        }
        catch (Exception ex) when (ex is MongoException or TimeoutException)
        {
            foreach (var e in batch)
            {
                logger.LogError(ex, "AUDIT WRITE FAILED {EventType} user={UserId} subject={Subject} details={Details} at={OccurredAt:O}", e.EventType, e.UserId, e.Subject, e.Details, e.OccurredAtUtc);
            }
        }
    }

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
