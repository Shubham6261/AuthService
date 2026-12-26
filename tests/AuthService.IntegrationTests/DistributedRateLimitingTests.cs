using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Threading.RateLimiting;
using AuthService.Api.Configuration;
using AuthService.Api.Security;
using AuthService.IntegrationTests.Infrastructure;
using AuthService.IntegrationTests.RealInfrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using StackExchange.Redis;

namespace AuthService.IntegrationTests;

/// <summary>The Redis-backed limiter on its own, with a fake counter store (no Redis needed).</summary>
public sealed class DistributedRateLimiterTests
{
    private const string Prefix = "test:";
    private readonly FakeTimeProvider _time = new(DateTimeOffset.UtcNow);
    private readonly FakeCounterStore _store = new();

    private static RateLimitingOptions Options() => new()
    {
        Store = RateLimitStore.Redis,
        RedisKeyPrefix = Prefix,
        GlobalPerIpPerMinute = 1000,
        Login = new RateLimitRule { PerIpPermitLimit = 100, PerEmailPermitLimit = 2, WindowSeconds = 60 },
        RedisTimeoutMilliseconds = 250,
        RedisRetryAfterFailureSeconds = 15,
    };

    private DistributedRateLimiter Limiter(RateLimitingOptions? options = null)
    {
        options ??= Options();
        return new DistributedRateLimiter(_store, RateLimitingSetup.CreateInMemoryLimiter(options), options, _time, NullLogger<DistributedRateLimiter>.Instance);
    }

    private static DefaultHttpContext LoginRequest(string? email = "A@B.COM")
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("10.1.2.3");
        context.SetEndpoint(new Endpoint(_ => Task.CompletedTask, new EndpointMetadataCollection(new AuthRateLimitMetadata(AuthRateLimitRules.Login)), "login"));
        if (email is not null)
        {
            context.Items[RateLimitingSetup.EmailItemKey] = email;
        }

        return context;
    }

    [Fact]
    public async Task Counts_the_global_ip_and_email_windows_in_the_store_and_rejects_over_the_limit_with_retry_after()
    {
        using var limiter = Limiter();

        (await limiter.AcquireAsync(LoginRequest())).IsAcquired.ShouldBeTrue();
        (await limiter.AcquireAsync(LoginRequest())).IsAcquired.ShouldBeTrue();
        var third = await limiter.AcquireAsync(LoginRequest());

        third.IsAcquired.ShouldBeFalse();
        third.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter).ShouldBeTrue();
        retryAfter.ShouldBe(FakeCounterStore.TimeLeft);
        _store.Counts.Keys.ShouldBe(["test:global:10.1.2.3", "test:login:ip:10.1.2.3", "test:login:email:A@B.COM"], ignoreOrder: true);
        _store.Counts["test:login:email:A@B.COM"].ShouldBe(3);
        _store.Windows["test:login:email:A@B.COM"].ShouldBe(TimeSpan.FromSeconds(60));
        _store.Windows["test:global:10.1.2.3"].ShouldBe(TimeSpan.FromMinutes(1));
    }

    [Fact]
    public async Task Another_email_from_the_same_ip_is_still_allowed()
    {
        using var limiter = Limiter();
        for (var i = 0; i < 3; i++)
        {
            await limiter.AcquireAsync(LoginRequest("FIRST@X.COM"));
        }

        (await limiter.AcquireAsync(LoginRequest("SECOND@X.COM"))).IsAcquired.ShouldBeTrue();
    }

    [Fact]
    public async Task Endpoints_without_a_rule_only_use_the_global_window()
    {
        using var limiter = Limiter();
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("10.9.9.9");

        (await limiter.AcquireAsync(context)).IsAcquired.ShouldBeTrue();

        _store.Counts.Keys.ShouldBe(["test:global:10.9.9.9"]);
    }

    [Fact]
    public void The_synchronous_attempt_never_counts_a_hit()
    {
        using var limiter = Limiter();

        limiter.AttemptAcquire(LoginRequest()).IsAcquired.ShouldBeFalse();

        _store.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task When_Redis_fails_the_in_memory_limits_apply_and_Redis_is_skipped_until_the_retry_time()
    {
        using var limiter = Limiter();
        _store.Failure = new RedisConnectionException(ConnectionFailureType.UnableToConnect, "down");

        // Still limited (in memory), never "no limit".
        (await limiter.AcquireAsync(LoginRequest())).IsAcquired.ShouldBeTrue();
        (await limiter.AcquireAsync(LoginRequest())).IsAcquired.ShouldBeTrue();
        (await limiter.AcquireAsync(LoginRequest())).IsAcquired.ShouldBeFalse();
        limiter.UsingFallback.ShouldBeTrue();
        _store.Calls.ShouldBe(3); // only the first request tried Redis (3 windows); the next two went straight to memory

        // Redis is back, but it is retried only after RedisRetryAfterFailureSeconds.
        _store.Failure = null;
        _time.Advance(TimeSpan.FromSeconds(14));
        await limiter.AcquireAsync(LoginRequest("OTHER@X.COM"));
        _store.Calls.ShouldBe(3);

        _time.Advance(TimeSpan.FromSeconds(2));
        limiter.UsingFallback.ShouldBeFalse();
        (await limiter.AcquireAsync(LoginRequest("OTHER@X.COM"))).IsAcquired.ShouldBeTrue();
        _store.Calls.ShouldBe(6);
    }

    [Fact]
    public async Task A_slow_Redis_times_out_and_the_request_uses_the_in_memory_limits()
    {
        using var limiter = Limiter();
        _store.Hang = true;

        var pending = limiter.AcquireAsync(LoginRequest()).AsTask();
        pending.IsCompleted.ShouldBeFalse();
        _time.Advance(TimeSpan.FromMilliseconds(250));

        (await pending.WaitAsync(TimeSpan.FromSeconds(5))).IsAcquired.ShouldBeTrue();
        limiter.UsingFallback.ShouldBeTrue();
    }

    [Fact]
    public void Store_Redis_without_a_Redis_connection_string_fails_at_startup()
    {
        using var factory = new ConfiguredApiFactory(new() { ["RateLimiting:Store"] = "Redis" });

        Should.Throw<InvalidOperationException>(() => factory.CreateClient()).Message.ShouldContain("ConnectionStrings:Redis");
    }

    [Fact]
    public async Task With_Redis_unreachable_the_API_keeps_answering_and_still_limits_in_memory()
    {
        using var factory = new ConfiguredApiFactory(new()
        {
            ["ConnectionStrings:Redis"] = "127.0.0.1:1,abortConnect=false,connectTimeout=200",
            ["RateLimiting:Store"] = "Redis",
            ["RateLimiting:Login:PerEmailPermitLimit"] = "3",
        });
        var client = factory.CreateClient();
        var email = ApiTestExtensions.UniqueEmail("rl-down");

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 4; i++)
        {
            statuses.Add((await client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Wrong-Password-1" })).StatusCode);
        }

        statuses.ShouldBe([HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.TooManyRequests]);
    }

    /// <summary>In-memory stand-in for Redis that can fail or hang on demand.</summary>
    private sealed class FakeCounterStore : IRateLimitCounterStore
    {
        public static readonly TimeSpan TimeLeft = TimeSpan.FromSeconds(42);
        private int _calls;

        public ConcurrentDictionary<string, long> Counts { get; } = new();
        public ConcurrentDictionary<string, TimeSpan> Windows { get; } = new();
        public Exception? Failure { get; set; }
        public bool Hang { get; set; }
        public int Calls => Volatile.Read(ref _calls);

        public Task<RateLimitCount> IncrementAsync(string key, TimeSpan window)
        {
            Interlocked.Increment(ref _calls);
            if (Failure is not null)
            {
                return Task.FromException<RateLimitCount>(Failure);
            }

            if (Hang)
            {
                return new TaskCompletionSource<RateLimitCount>().Task;
            }

            Windows[key] = window;
            return Task.FromResult(new RateLimitCount(Counts.AddOrUpdate(key, 1, (_, c) => c + 1), TimeLeft));
        }
    }
}

/// <summary>The Redis limiter over HTTP against a real Redis (local or Testcontainers).</summary>
[Trait("Category", RealInfrastructure.RealInfrastructure.Category)]
public sealed class RedisRateLimitingTests
{
    private static Dictionary<string, string?> RedisSettings(string prefix) => new()
    {
        ["ConnectionStrings:Redis"] = RealInfrastructure.RealInfrastructure.RedisConnectionString,
        ["RateLimiting:Store"] = "Redis",
        ["RateLimiting:RedisKeyPrefix"] = prefix,
        ["RateLimiting:Login:PerEmailPermitLimit"] = "3",
        ["RateLimiting:Login:WindowSeconds"] = "120",
    };

    private static string NewPrefix() => $"authservice-it-rl:{Guid.NewGuid():N}:";

    [RealRedisFact]
    public async Task The_per_email_limit_is_shared_by_two_instances()
    {
        var prefix = NewPrefix();
        using var instanceA = new ConfiguredApiFactory(RedisSettings(prefix));
        using var instanceB = new ConfiguredApiFactory(RedisSettings(prefix));
        var a = instanceA.CreateClient();
        var b = instanceB.CreateClient();
        var email = ApiTestExtensions.UniqueEmail("shared");
        Task<HttpResponseMessage> Login(HttpClient client) => client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Wrong-Password-1" });

        (await Login(a)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Login(a)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Login(b)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        // In-memory limits would allow 3 more on B; the shared counter says the email has used all 3.
        var rejected = await Login(b);
        rejected.StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        rejected.Headers.RetryAfter!.Delta!.Value.TotalSeconds.ShouldBeInRange(1, 120);
        rejected.Content.Headers.ContentType!.MediaType.ShouldBe("application/problem+json");
        (await Login(a)).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
    }

    [RealRedisFact]
    public async Task Counters_are_Redis_keys_that_expire_with_their_window()
    {
        var prefix = NewPrefix();
        using var factory = new ConfiguredApiFactory(RedisSettings(prefix));
        var client = factory.CreateClient();
        var email = ApiTestExtensions.UniqueEmail("ttl");
        await client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Wrong-Password-1" });

        var redis = factory.Services.GetRequiredService<IConnectionMultiplexer>().GetDatabase();
        var key = $"{prefix}login:email:{email.ToUpperInvariant()}";
        ((long)await redis.StringGetAsync(key)).ShouldBe(1);
        var ttl = await redis.KeyTimeToLiveAsync(key);
        ttl.ShouldNotBeNull();
        ttl.Value.ShouldBeInRange(TimeSpan.FromSeconds(100), TimeSpan.FromSeconds(120));
        // Every counter (global per IP, login per IP, login per email) has an expiry, so none can live forever.
        var server = factory.Services.GetRequiredService<IConnectionMultiplexer>().GetServers()[0];
        var keys = new List<RedisKey>();
        await foreach (var k in server.KeysAsync(pattern: prefix + "*"))
        {
            keys.Add(k);
        }

        keys.Count.ShouldBe(3);
        foreach (var k in keys)
        {
            (await redis.KeyTimeToLiveAsync(k)).ShouldNotBeNull();
        }
    }

    [RealRedisFact]
    public async Task The_counter_script_counts_atomically_and_sets_the_expiry_only_once()
    {
        using var multiplexer = await ConnectionMultiplexer.ConnectAsync(RealInfrastructure.RealInfrastructure.RedisConnectionString);
        var store = new RedisRateLimitCounterStore(multiplexer);
        var key = NewPrefix() + "counter";

        var counts = await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => store.IncrementAsync(key, TimeSpan.FromSeconds(30))));
        counts.Select(c => c.Count).Order().ShouldBe(Enumerable.Range(1, 50).Select(i => (long)i));

        await Task.Delay(1100);
        var later = await store.IncrementAsync(key, TimeSpan.FromSeconds(30));
        later.Count.ShouldBe(51);
        later.TimeToReset.ShouldBeLessThan(TimeSpan.FromSeconds(29.5)); // the window was not restarted by later hits

        await multiplexer.GetDatabase().KeyDeleteAsync(key);
    }
}

/// <summary>The normal test API with a few settings changed.</summary>
internal sealed class ConfiguredApiFactory(Dictionary<string, string?> overrides) : AuthApiFactory
{
    protected override IDictionary<string, string?> Settings
    {
        get
        {
            var settings = base.Settings;
            foreach (var (key, value) in overrides)
            {
                settings[key] = value;
            }

            return settings;
        }
    }
}
