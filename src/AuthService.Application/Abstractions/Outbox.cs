namespace AuthService.Application.Abstractions;

/// <summary>
/// Transactional outbox. Messages are added to the current unit of work and saved in the same transaction as the
/// business change; a background worker delivers them after the commit, with retries.
/// </summary>
public interface IOutbox
{
    /// <summary>Queues an email. Nothing is sent unless the unit of work commits.</summary>
    void EnqueueEmail(EmailMessage message);
}
