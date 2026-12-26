using AuthService.Domain.Outbox;
using AuthService.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Polly;
using Polly.Retry;

namespace AuthService.Infrastructure.Outbox;

/// <summary>
/// Delivers due outbox messages:
/// 1. pick due, unleased Pending messages (oldest first);
/// 2. claim them with one atomic UPDATE that sets a lease (LockedUntilUtc + LockId), so two instances never deliver
///    the same message at the same time; a crashed worker's lease simply runs out and the message is retried;
/// 3. deliver each through its handler, wrapped in a Polly pipeline (quick retries with jitter + a timeout);
/// 4. mark it Processed, or record the failure and schedule the next attempt with exponential backoff
///    (parked as Failed after Outbox:MaxAttempts).
/// Each message's result is saved on its own, so a crash repeats at most the message that was in flight.
/// </summary>
public sealed class OutboxProcessor
{
    private readonly IServiceScopeFactory _scopes;
    private readonly TimeProvider _time;
    private readonly OutboxOptions _options;
    private readonly ILogger<OutboxProcessor> _logger;
    private readonly ResiliencePipeline _pipeline;

    public OutboxProcessor(IServiceScopeFactory scopes, TimeProvider time, IOptions<OutboxOptions> options, ILogger<OutboxProcessor> logger)
    {
        _scopes = scopes;
        _time = time;
        _options = options.Value;
        _logger = logger;

        var pipeline = new ResiliencePipelineBuilder();
        if (_options.InProcessRetries > 0)
        {
            pipeline.AddRetry(new RetryStrategyOptions
            {
                MaxRetryAttempts = _options.InProcessRetries,
                Delay = TimeSpan.FromMilliseconds(_options.InProcessRetryDelayMilliseconds),
                BackoffType = DelayBackoffType.Exponential,
                UseJitter = true,
                ShouldHandle = new PredicateBuilder().Handle<Exception>(ex => ex is not OperationCanceledException || ex is Polly.Timeout.TimeoutRejectedException),
            });
        }

        // Added after the retry, so the timeout applies to each try, not to all of them together.
        _pipeline = pipeline.AddTimeout(TimeSpan.FromSeconds(_options.DeliveryTimeoutSeconds)).Build();
    }

    private DateTime Now => _time.GetUtcNow().UtcDateTime;

    /// <summary>Delivers one batch. Returns how many messages were claimed (0 = nothing due).</summary>
    public async Task<int> ProcessBatchAsync(CancellationToken ct)
    {
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
        var handlers = scope.ServiceProvider.GetServices<IOutboxHandler>().ToDictionary(h => h.Type, StringComparer.Ordinal);

        var now = Now;
        var due = await db.OutboxMessages.AsNoTracking()
            .Where(m => m.Status == OutboxStatus.Pending && m.NextAttemptAtUtc <= now && (m.LockedUntilUtc == null || m.LockedUntilUtc < now))
            .OrderBy(m => m.CreatedAtUtc)
            .Select(m => m.Id)
            .Take(_options.BatchSize)
            .ToListAsync(ct);
        if (due.Count == 0)
        {
            return 0;
        }

        // Atomic claim: only rows that are still free get our lock id. Another instance racing for the same rows
        // updates none of them (its WHERE no longer matches), so each message has exactly one owner.
        var lockId = Guid.NewGuid();
        var leaseUntil = now.AddSeconds(_options.LeaseSeconds);
        await db.OutboxMessages
            .Where(m => due.Contains(m.Id) && m.Status == OutboxStatus.Pending && (m.LockedUntilUtc == null || m.LockedUntilUtc < now))
            .ExecuteUpdateAsync(s => s.SetProperty(m => m.LockedUntilUtc, leaseUntil).SetProperty(m => m.LockId, lockId), ct);

        var claimed = await db.OutboxMessages.Where(m => m.LockId == lockId).OrderBy(m => m.CreatedAtUtc).ToListAsync(ct);
        foreach (var message in claimed)
        {
            await DeliverAsync(message, handlers, ct);
            await db.SaveChangesAsync(ct);
        }

        OutboxTelemetry.Record(claimed);
        return claimed.Count;
    }

    /// <summary>Runs batches until nothing is due (used by tests and on shutdown-free paths).</summary>
    public async Task<int> ProcessUntilEmptyAsync(CancellationToken ct)
    {
        var total = 0;
        int count;
        while ((count = await ProcessBatchAsync(ct)) > 0)
        {
            total += count;
        }

        return total;
    }

    /// <summary>Deletes delivered messages older than Outbox:RetentionHours. Failed messages stay for inspection.</summary>
    public async Task<int> PurgeProcessedAsync(CancellationToken ct)
    {
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
        var cutoff = Now.AddHours(-_options.RetentionHours);
        return await db.OutboxMessages
            .Where(m => m.Status == OutboxStatus.Processed && m.ProcessedAtUtc < cutoff)
            .ExecuteDeleteAsync(ct);
    }

    private async Task DeliverAsync(OutboxMessage message, Dictionary<string, IOutboxHandler> handlers, CancellationToken ct)
    {
        if (!handlers.TryGetValue(message.Type, out var handler))
        {
            // No handler in this build (e.g. MongoDB audit messages after Mongo was switched off): park it.
            message.MarkFailed($"No handler for message type '{message.Type}'.", Now, maxAttempts: 1, TimeSpan.Zero, TimeSpan.Zero);
            _logger.LogError("Outbox message {MessageId} has unknown type {Type}; parked as failed.", message.Id, message.Type);
            return;
        }

        try
        {
            await _pipeline.ExecuteAsync(async token => await handler.HandleAsync(message, token), ct);
            message.MarkProcessed(Now);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            message.MarkFailed(
                $"{ex.GetType().Name}: {ex.Message}",
                Now,
                _options.MaxAttempts,
                TimeSpan.FromSeconds(_options.BaseRetryDelaySeconds),
                TimeSpan.FromMinutes(_options.MaxRetryDelayMinutes));

            if (message.Status == OutboxStatus.Failed)
            {
                _logger.LogError(ex, "Outbox message {MessageId} ({Type}) failed {Attempts} times; parked as failed.", message.Id, message.Type, message.Attempts);
            }
            else
            {
                _logger.LogWarning(ex, "Outbox message {MessageId} ({Type}) failed (attempt {Attempts}); next try at {NextAttempt:O}.", message.Id, message.Type, message.Attempts, message.NextAttemptAtUtc);
            }
        }
    }
}

/// <summary>
/// Hosted worker: delivers due messages, sleeps until a commit wakes it (or the poll interval passes), and purges
/// old delivered messages once an hour. Safe to run on every instance.
/// </summary>
public sealed class OutboxWorker(OutboxProcessor processor, OutboxSignal signal, IOptions<OutboxOptions> options, ILogger<OutboxWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var o = options.Value;
        var nextPurge = DateTime.UtcNow;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var claimed = await processor.ProcessBatchAsync(stoppingToken);
                if (DateTime.UtcNow >= nextPurge)
                {
                    await processor.PurgeProcessedAsync(stoppingToken);
                    nextPurge = DateTime.UtcNow.AddHours(1);
                }

                if (claimed < o.BatchSize)
                {
                    await signal.WaitAsync(TimeSpan.FromSeconds(o.PollIntervalSeconds), stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                // Database down etc.: log, back off, try again. Messages are safe in the table.
                logger.LogError(ex, "Outbox worker iteration failed.");
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(o.PollIntervalSeconds), stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
    }
}

internal static class OutboxTelemetry
{
    private static readonly System.Diagnostics.Metrics.Counter<long> Delivered =
        Application.Common.AuthTelemetry.Meter.CreateCounter<long>("authservice.outbox.delivered", description: "Outbox messages delivered.");

    private static readonly System.Diagnostics.Metrics.Counter<long> Failed =
        Application.Common.AuthTelemetry.Meter.CreateCounter<long>("authservice.outbox.failed_attempts", description: "Failed outbox delivery attempts.");

    public static void Record(IEnumerable<OutboxMessage> batch)
    {
        foreach (var message in batch)
        {
            if (message.Status == OutboxStatus.Processed)
            {
                Delivered.Add(1, new KeyValuePair<string, object?>("type", message.Type));
            }
            else
            {
                Failed.Add(1, new KeyValuePair<string, object?>("type", message.Type));
            }
        }
    }
}
