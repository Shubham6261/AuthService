using System.ComponentModel.DataAnnotations;

namespace AuthService.Infrastructure.Outbox;

/// <summary>Section: "Outbox".</summary>
public sealed class OutboxOptions
{
    public const string SectionName = "Outbox";

    /// <summary>Runs the background worker in this instance. Every instance can run it: claims use leases.</summary>
    public bool EnableWorker { get; set; } = true;

    [Range(1, 1000)]
    public int BatchSize { get; set; } = 50;

    /// <summary>How often the worker looks for due messages when nothing wakes it up (new commits wake it at once).</summary>
    [Range(1, 3600)]
    public int PollIntervalSeconds { get; set; } = 5;

    /// <summary>A claimed message is owned by one worker for this long; after that another worker may take it.</summary>
    [Range(5, 3600)]
    public int LeaseSeconds { get; set; } = 60;

    /// <summary>Attempts before a message is parked as Failed (dead letter).</summary>
    [Range(1, 100)]
    public int MaxAttempts { get; set; } = 8;

    /// <summary>Delay before the 2nd attempt; it doubles each time (30 s, 1 min, 2 min, ...), capped at MaxRetryDelayMinutes.</summary>
    [Range(1, 3600)]
    public int BaseRetryDelaySeconds { get; set; } = 30;

    [Range(1, 1440)]
    public int MaxRetryDelayMinutes { get; set; } = 60;

    /// <summary>Quick retries inside one attempt (Polly, exponential with jitter) for blips such as a dropped connection.</summary>
    [Range(0, 5)]
    public int InProcessRetries { get; set; } = 2;

    [Range(1, 10_000)]
    public int InProcessRetryDelayMilliseconds { get; set; } = 200;

    /// <summary>Timeout for one delivery try (SMTP send, MongoDB insert).</summary>
    [Range(1, 300)]
    public int DeliveryTimeoutSeconds { get; set; } = 30;

    /// <summary>Delivered messages are deleted after this many hours (failed ones are kept for inspection).</summary>
    [Range(1, 8760)]
    public int RetentionHours { get; set; } = 168;
}
