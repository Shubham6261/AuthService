using System.ComponentModel.DataAnnotations;

namespace AuthService.Infrastructure.Auditing;

/// <summary>
/// Section: "Mongo". When ConnectionString is set, security/audit events go to MongoDB; otherwise they are stored
/// in the relational audit_logs table (handy for tests and single-database setups).
/// </summary>
public sealed class MongoOptions
{
    public const string SectionName = "Mongo";

    public string? ConnectionString { get; set; }

    [Required]
    public string Database { get; set; } = "authservice";

    [Required]
    public string AuditCollection { get; set; } = "audit_events";

    /// <summary>Audit events are deleted automatically by a TTL index after this many days.</summary>
    [Range(1, 3650)]
    public int AuditRetentionDays { get; set; } = 365;

    public bool IsConfigured => !string.IsNullOrWhiteSpace(ConnectionString);
}
