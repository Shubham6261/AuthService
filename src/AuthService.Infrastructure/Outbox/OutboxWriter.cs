using System.Text.Json;
using AuthService.Application.Abstractions;
using AuthService.Domain.Outbox;
using AuthService.Infrastructure.Auditing;
using AuthService.Infrastructure.Persistence;

namespace AuthService.Infrastructure.Outbox;

public static class OutboxMessageTypes
{
    public const string Email = "email.v1";
    public const string MongoAudit = "audit.mongo.v1";
}

/// <summary>
/// Adds outbox messages to the request's DbContext, so they are committed (or rolled back) together with the
/// business change. Email payloads are encrypted with Data Protection: they contain one-time links whose tokens are
/// otherwise only stored as hashes.
/// </summary>
public sealed class OutboxWriter(AuthDbContext db, ISecretProtector protector, TimeProvider time) : IOutbox
{
    /// <summary>True when this unit of work queued something, so the worker can be woken up after the commit.</summary>
    public bool HasPending { get; private set; }

    public void EnqueueEmail(EmailMessage message) =>
        Add(OutboxMessageTypes.Email, protector.Protect(JsonSerializer.Serialize(message)));

    public void EnqueueAuditEvent(AuditEventDocument document) =>
        Add(OutboxMessageTypes.MongoAudit, JsonSerializer.Serialize(document));

    /// <summary>Returns whether messages were queued since the last call, and resets the flag.</summary>
    public bool TakePending()
    {
        var pending = HasPending;
        HasPending = false;
        return pending;
    }

    private void Add(string type, string payload)
    {
        db.OutboxMessages.Add(OutboxMessage.Create(type, payload, time.GetUtcNow().UtcDateTime));
        HasPending = true;
    }
}

/// <summary>Wakes the worker right after a commit, so delivery does not wait for the next poll.</summary>
public sealed class OutboxSignal : IDisposable
{
    private readonly SemaphoreSlim _signal = new(0, 1);

    public void Notify()
    {
        try
        {
            if (_signal.CurrentCount == 0)
            {
                _signal.Release();
            }
        }
        catch (SemaphoreFullException)
        {
            // Already signalled.
        }
    }

    public Task<bool> WaitAsync(TimeSpan timeout, CancellationToken ct) => _signal.WaitAsync(timeout, ct);

    public void Dispose() => _signal.Dispose();
}
