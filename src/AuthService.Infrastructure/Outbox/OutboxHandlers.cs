using System.Text.Json;
using AuthService.Application.Abstractions;
using AuthService.Domain.Outbox;
using AuthService.Infrastructure.Auditing;
using MongoDB.Driver;

namespace AuthService.Infrastructure.Outbox;

/// <summary>Delivers one kind of outbox message. Delivery is at-least-once, so a handler must be idempotent.</summary>
public interface IOutboxHandler
{
    string Type { get; }

    Task HandleAsync(OutboxMessage message, CancellationToken ct);
}

/// <summary>Sends a queued email. (An email may, rarely, be sent twice if the process dies right after sending.)</summary>
public sealed class EmailOutboxHandler(IEmailSender email, ISecretProtector protector) : IOutboxHandler
{
    public string Type => OutboxMessageTypes.Email;

    public Task HandleAsync(OutboxMessage message, CancellationToken ct)
    {
        var mail = JsonSerializer.Deserialize<EmailMessage>(protector.Unprotect(message.Payload))
            ?? throw new InvalidOperationException("Empty email payload.");
        return email.SendAsync(mail, ct);
    }
}

/// <summary>
/// Writes a queued audit event to MongoDB. The document id is the audit event id, so a repeated delivery hits the
/// unique _id index and is treated as already done: exactly one document per event.
/// </summary>
public sealed class MongoAuditOutboxHandler(IMongoCollection<AuditEventDocument> collection) : IOutboxHandler
{
    public string Type => OutboxMessageTypes.MongoAudit;

    public async Task HandleAsync(OutboxMessage message, CancellationToken ct)
    {
        var document = JsonSerializer.Deserialize<AuditEventDocument>(message.Payload)
            ?? throw new InvalidOperationException("Empty audit payload.");
        try
        {
            await collection.InsertOneAsync(document, cancellationToken: ct);
        }
        catch (MongoWriteException ex) when (ex.WriteError?.Category == ServerErrorCategory.DuplicateKey)
        {
            // Delivered before (e.g. the worker stopped before it could mark the message processed).
        }
    }
}
