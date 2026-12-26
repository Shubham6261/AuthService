namespace AuthService.Domain.Outbox;

public enum OutboxStatus
{
    Pending = 0,
    Processed = 1,

    /// <summary>Gave up after the maximum number of attempts ("dead letter"); kept for inspection.</summary>
    Failed = 2,
}

/// <summary>
/// A side effect (an email, an audit event for MongoDB) saved in the SAME database transaction as the change that
/// caused it (transactional outbox). If the transaction rolls back, the message never exists; if it commits, a
/// background worker delivers it, retrying with exponential backoff until it succeeds or reaches the attempt limit.
/// Delivery is at-least-once, so handlers must be idempotent.
/// </summary>
public sealed class OutboxMessage
{
    private OutboxMessage()
    {
        Type = string.Empty;
        Payload = string.Empty;
    }

    public Guid Id { get; private set; }

    /// <summary>Which handler delivers it, e.g. "email.v1".</summary>
    public string Type { get; private set; }

    /// <summary>JSON (encrypted for emails, because they contain one-time links). Cleared after delivery.</summary>
    public string Payload { get; private set; }

    public OutboxStatus Status { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }
    public int Attempts { get; private set; }
    public DateTime NextAttemptAtUtc { get; private set; }

    /// <summary>Lease: while in the future, one worker owns the message and others skip it.</summary>
    public DateTime? LockedUntilUtc { get; private set; }

    /// <summary>Which claim (worker batch) holds the lease.</summary>
    public Guid? LockId { get; private set; }

    public DateTime? ProcessedAtUtc { get; private set; }
    public string? LastError { get; private set; }

    public static OutboxMessage Create(string type, string payload, DateTime nowUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(type);
        return new OutboxMessage
        {
            Id = Guid.CreateVersion7(),
            Type = type,
            Payload = payload,
            Status = OutboxStatus.Pending,
            CreatedAtUtc = nowUtc,
            NextAttemptAtUtc = nowUtc,
        };
    }

    public void MarkProcessed(DateTime nowUtc)
    {
        Status = OutboxStatus.Processed;
        ProcessedAtUtc = nowUtc;
        Attempts++;
        LastError = null;
        Payload = string.Empty;
        ReleaseLease();
    }

    /// <summary>
    /// Records a failed attempt. Retries after <c>baseDelay * 2^(attempts - 1)</c>, capped at <paramref name="maxDelay"/>;
    /// after <paramref name="maxAttempts"/> attempts the message is parked as <see cref="OutboxStatus.Failed"/>.
    /// </summary>
    public void MarkFailed(string error, DateTime nowUtc, int maxAttempts, TimeSpan baseDelay, TimeSpan maxDelay)
    {
        Attempts++;
        LastError = error.Length > 2000 ? error[..2000] : error;
        ReleaseLease();
        if (Attempts >= maxAttempts)
        {
            Status = OutboxStatus.Failed;
            return;
        }

        NextAttemptAtUtc = nowUtc + Backoff(Attempts, baseDelay, maxDelay);
    }

    public static TimeSpan Backoff(int attempts, TimeSpan baseDelay, TimeSpan maxDelay)
    {
        var exponent = Math.Clamp(attempts - 1, 0, 30);
        var ticks = baseDelay.Ticks * Math.Pow(2, exponent);
        return ticks >= maxDelay.Ticks ? maxDelay : TimeSpan.FromTicks((long)ticks);
    }

    private void ReleaseLease()
    {
        LockedUntilUtc = null;
        LockId = null;
    }
}
