using AuthService.Application.Abstractions;
using AuthService.Domain.Auditing;

namespace AuthService.Application.Services;

/// <summary>Adds audit entries to the current unit of work, enriched with the caller's IP and user agent.</summary>
public sealed class AuditTrail(IAuditLogRepository repository, IRequestContext request, TimeProvider time)
{
    public void Record(string eventType, Guid? userId, string? subject = null, string? details = null) =>
        repository.Add(new AuditLog(eventType, userId, subject, request.IpAddress, request.UserAgent, details, time.GetUtcNow().UtcDateTime));
}
