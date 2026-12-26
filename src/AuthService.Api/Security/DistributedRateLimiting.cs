using System.Diagnostics.Metrics;
using System.Threading.RateLimiting;
using AuthService.Api.Configuration;
using AuthService.Application.Common;
using StackExchange.Redis;

namespace AuthService.Api.Security;

/// <summary>Count in the current window after this hit, and the time until the window resets.</summary>
public readonly record struct RateLimitCount(long Count, TimeSpan TimeToReset);

/// <summary>A shared fixed-window counter store (Redis in production; fakes in tests).</summary>
public interface IRateLimitCounterStore
{
    /// <summary>Adds one hit to <paramref name="key"/>; the first hit starts a window of <paramref name="window"/>.</summary>
    Task<RateLimitCount> IncrementAsync(string key, TimeSpan window);
}

/// <summary>
/// Fixed-window counter in Redis: one Lua script per key does INCR and, on the first hit of a window, PEXPIRE, then
/// returns the count and the time left (PTTL). The script is atomic, so concurrent instances never lose a hit or
/// leave a counter without expiry. One key per script keeps it Redis Cluster safe (no cross-slot keys).
/// </summary>
public sealed class RedisRateLimitCounterStore(IConnectionMultiplexer redis) : IRateLimitCounterStore
{
    private const string Script = """
        local count = redis.call('INCR', KEYS[1])
        local ttl = redis.call('PTTL', KEYS[1])
        if ttl < 0 then
          redis.call('PEXPIRE', KEYS[1], ARGV[1])
          ttl = tonumber(ARGV[1])
        end
        return {count, ttl}
        """;

    public async Task<RateLimitCount> IncrementAsync(string key, TimeSpan window)
    {
        var result = await redis.GetDatabase().ScriptEvaluateAsync(Script, [new RedisKey(key)], [(long)window.TotalMilliseconds]);
        var values = (RedisResult[])result!;
        return new RateLimitCount((long)values[0], TimeSpan.FromMilliseconds((long)values[1]));
    }
}

/// <summary>
/// Global rate limiter whose counters live in Redis, so the limits hold across every instance (the in-memory limiter
/// allows about N times the limit with N instances). Same windows and keys as the in-memory limiter
/// (<see cref="RateLimitingSetup.WindowsFor"/>); the window counters are incremented concurrently (pipelined on the
/// shared multiplexer, about one round trip). A request is rejected if any window is over its limit; Retry-After is
/// the longest time left among those windows.
/// <para>
/// Fallback: if Redis fails or does not answer within <see cref="RateLimitingOptions.RedisTimeoutMilliseconds"/>, the
/// request is checked against the in-memory limits instead (never "no limit"), and Redis is not tried again for
/// <see cref="RateLimitingOptions.RedisRetryAfterFailureSeconds"/>, so an outage does not add a timeout to every request.
/// </para>
/// </summary>
public sealed class DistributedRateLimiter(
    IRateLimitCounterStore store,
    PartitionedRateLimiter<HttpContext> fallback,
    RateLimitingOptions options,
    TimeProvider time,
    ILogger<DistributedRateLimiter> logger) : PartitionedRateLimiter<HttpContext>
{
    private static readonly Counter<long> RedisFallbacks = AuthTelemetry.Meter.CreateCounter<long>(
        "auth.ratelimit.redis_fallbacks", description: "Rate-limit checks that used the in-memory limits because Redis failed");

    private readonly TimeSpan _timeout = TimeSpan.FromMilliseconds(options.RedisTimeoutMilliseconds);
    private readonly TimeSpan _retryAfterFailure = TimeSpan.FromSeconds(options.RedisRetryAfterFailureSeconds);
    private long _redisRetryAtTicks;

    /// <summary>True while Redis is skipped after a failure.</summary>
    public bool UsingFallback => time.GetUtcNow().UtcTicks < Interlocked.Read(ref _redisRetryAtTicks);

    public override RateLimiterStatistics? GetStatistics(HttpContext resource) => null;

    /// <summary>
    /// A network call cannot be made synchronously without blocking a thread, so the synchronous attempt never takes a
    /// permit (and never counts a hit); the rate-limiting middleware then calls <see cref="AcquireAsyncCore"/>.
    /// </summary>
    protected override RateLimitLease AttemptAcquireCore(HttpContext resource, int permitCount) => Lease.NotAttempted;

    protected override async ValueTask<RateLimitLease> AcquireAsyncCore(HttpContext resource, int permitCount, CancellationToken cancellationToken)
    {
        if (UsingFallback)
        {
            return await FallbackAsync(resource, permitCount, cancellationToken);
        }

        var windows = RateLimitingSetup.WindowsFor(resource, options);
        RateLimitCount[] counts;
        try
        {
            var hits = new Task<RateLimitCount>[windows.Count];
            for (var i = 0; i < windows.Count; i++)
            {
                hits[i] = store.IncrementAsync(options.RedisKeyPrefix + windows[i].Key, windows[i].Window);
            }

            counts = await Task.WhenAll(hits).WaitAsync(_timeout, time, cancellationToken);
        }
        catch (Exception ex) when (ex is RedisException or TimeoutException)
        {
            Interlocked.Exchange(ref _redisRetryAtTicks, (time.GetUtcNow() + _retryAfterFailure).UtcTicks);
            logger.LogWarning(ex, "Redis rate limiting failed; using the in-memory limits for the next {Seconds} s.", options.RedisRetryAfterFailureSeconds);
            return await FallbackAsync(resource, permitCount, cancellationToken);
        }

        TimeSpan? retryAfter = null;
        for (var i = 0; i < windows.Count; i++)
        {
            if (counts[i].Count > windows[i].PermitLimit && (retryAfter is null || counts[i].TimeToReset > retryAfter))
            {
                retryAfter = counts[i].TimeToReset;
            }
        }

        return retryAfter is null ? Lease.Acquired : Lease.Rejected(retryAfter.Value);
    }

    private ValueTask<RateLimitLease> FallbackAsync(HttpContext resource, int permitCount, CancellationToken cancellationToken)
    {
        RedisFallbacks.Add(1);
        return fallback.AcquireAsync(resource, permitCount, cancellationToken);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            fallback.Dispose();
        }

        base.Dispose(disposing);
    }

    private sealed class Lease(bool acquired, TimeSpan? retryAfter) : RateLimitLease
    {
        public static readonly Lease Acquired = new(true, null);
        public static readonly Lease NotAttempted = new(false, null);

        public static Lease Rejected(TimeSpan retryAfter) => new(false, retryAfter);

        public override bool IsAcquired => acquired;

        public override IEnumerable<string> MetadataNames => retryAfter is null ? [] : [MetadataName.RetryAfter.Name];

        public override bool TryGetMetadata(string metadataName, out object? metadata)
        {
            if (retryAfter is not null && metadataName == MetadataName.RetryAfter.Name)
            {
                metadata = retryAfter.Value;
                return true;
            }

            metadata = null;
            return false;
        }
    }
}
