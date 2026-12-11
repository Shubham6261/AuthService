using AuthService.Domain.Auditing;
using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;

namespace AuthService.Infrastructure.Auditing;

/// <summary>MongoDB shape of an audit event. Kept separate from the domain entity so storage concerns stay here.</summary>
public sealed class AuditEventDocument
{
    [BsonId]
    [BsonGuidRepresentation(GuidRepresentation.Standard)]
    public Guid Id { get; set; }

    [BsonElement("eventType")]
    public string EventType { get; set; } = string.Empty;

    [BsonElement("userId")]
    [BsonGuidRepresentation(GuidRepresentation.Standard)]
    [BsonIgnoreIfNull]
    public Guid? UserId { get; set; }

    [BsonElement("subject")]
    [BsonIgnoreIfNull]
    public string? Subject { get; set; }

    [BsonElement("ip")]
    [BsonIgnoreIfNull]
    public string? IpAddress { get; set; }

    [BsonElement("userAgent")]
    [BsonIgnoreIfNull]
    public string? UserAgent { get; set; }

    [BsonElement("details")]
    [BsonIgnoreIfNull]
    public string? Details { get; set; }

    /// <summary>BSON date (UTC). Also the TTL field.</summary>
    [BsonElement("occurredAt")]
    [BsonDateTimeOptions(Kind = DateTimeKind.Utc)]
    public DateTime OccurredAtUtc { get; set; }

    public static AuditEventDocument From(AuditLog log) => new()
    {
        Id = log.Id,
        EventType = log.EventType,
        UserId = log.UserId,
        Subject = log.Subject,
        IpAddress = log.IpAddress,
        UserAgent = log.UserAgent,
        Details = log.Details,
        OccurredAtUtc = log.OccurredAtUtc,
    };

    public AuditLog ToDomain() => AuditLog.Rehydrate(Id, EventType, UserId, Subject, IpAddress, UserAgent, Details, OccurredAtUtc);
}
