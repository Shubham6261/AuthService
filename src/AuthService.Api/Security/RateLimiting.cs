using System.Globalization;
using System.Text.Json;
using System.Threading.RateLimiting;
using AuthService.Api.Configuration;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Mvc;

namespace AuthService.Api.Security;

/// <summary>Marks an endpoint as protected by one of the auth rate-limit rules.</summary>
public sealed record AuthRateLimitMetadata(string Rule);

public static class AuthRateLimitRules
{
    public const string Login = "login";
    public const string Register = "register";
    public const string ForgotPassword = "forgot-password";
    public const string Token = "token";
}
/// <summary>One fixed-window counter that applies to a request: its key, how many requests it allows and the window.</summary>
public readonly record struct RateLimitWindow(string Key, int PermitLimit, TimeSpan Window);

/// <summary>
/// Rate limiting with ASP.NET Core's built-in RateLimiter. Up to three fixed windows apply, all must allow a request:
/// 1. a global per-IP limit for the whole API;
/// 2. a per-IP limit for the sensitive endpoint (login/register/forgot-password/token);
/// 3. a per-email limit for the same endpoint, so one account cannot be attacked from many IPs.
/// Store "Memory" (default): the counters are per instance; with N instances the effective limit is about N times
/// higher and account lockout (in the database) is the global backstop. Store "Redis": the counters live in Redis and
/// are shared by every instance (<see cref="DistributedRateLimiter"/>), with the in-memory limits as the fallback
/// while Redis is unreachable. See README "Scaling".
/// </summary>
public static class RateLimitingSetup
{
    public const string EmailItemKey = "__ratelimit_email";

    public static IServiceCollection AddAuthRateLimiting(this IServiceCollection services, RateLimitingOptions options, bool redisConfigured)
    {
        if (options.Enabled && options.Store == RateLimitStore.Redis && !redisConfigured)
        {
            throw new InvalidOperationException("RateLimiting:Store is Redis but ConnectionStrings:Redis is empty. Set the Redis connection string or use Store=Memory.");
        }

        services.AddRateLimiter(limiter =>
        {
            limiter.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            limiter.OnRejected = async (context, ct) =>
            {
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                {
                    context.HttpContext.Response.Headers.RetryAfter = ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
                }

                var problem = new ProblemDetails
                {
                    Status = StatusCodes.Status429TooManyRequests,
                    Title = "Too Many Requests",
                    Detail = "Too many requests. Please wait and try again.",
                };
                await context.HttpContext.Response.WriteAsJsonAsync(problem, (JsonSerializerOptions?)null, "application/problem+json", ct);
            };

            if (options.Enabled && options.Store == RateLimitStore.Memory)
            {
                limiter.GlobalLimiter = CreateInMemoryLimiter(options);
            }
        });

        if (options.Enabled && options.Store == RateLimitStore.Redis)
        {
            services.AddSingleton<IRateLimitCounterStore, RedisRateLimitCounterStore>();
            services.AddOptions<RateLimiterOptions>().Configure<IServiceProvider>((limiter, sp) =>
                limiter.GlobalLimiter = new DistributedRateLimiter(
                    sp.GetRequiredService<IRateLimitCounterStore>(),
                    CreateInMemoryLimiter(options),
                    options,
                    sp.GetRequiredService<TimeProvider>(),
                    sp.GetRequiredService<ILogger<DistributedRateLimiter>>()));
        }

        return services;
    }

    /// <summary>The per-instance limiter: one fixed-window limiter per window key, chained so all must allow.</summary>
    public static PartitionedRateLimiter<HttpContext> CreateInMemoryLimiter(RateLimitingOptions options) =>
        PartitionedRateLimiter.CreateChained(
            PartitionedRateLimiter.Create<HttpContext, string>(ctx => Partition(GlobalWindow(ctx, options))),
            PartitionedRateLimiter.Create<HttpContext, string>(ctx => Partition(RuleWindows(ctx, options).Ip)),
            PartitionedRateLimiter.Create<HttpContext, string>(ctx => Partition(RuleWindows(ctx, options).Email)));

    /// <summary>Every window that applies to this request (global first). Used by the Redis limiter.</summary>
    public static IReadOnlyList<RateLimitWindow> WindowsFor(HttpContext ctx, RateLimitingOptions options)
    {
        var (ip, email) = RuleWindows(ctx, options);
        var windows = new List<RateLimitWindow>(3) { GlobalWindow(ctx, options) };
        if (ip is { } ipWindow)
        {
            windows.Add(ipWindow);
        }

        if (email is { } emailWindow)
        {
            windows.Add(emailWindow);
        }

        return windows;
    }

    private static RateLimitPartition<string> Partition(RateLimitWindow? window) => window is { } w
        ? RateLimitPartition.GetFixedWindowLimiter(w.Key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = w.PermitLimit,
            Window = w.Window,
            QueueLimit = 0,
            AutoReplenishment = true,
        })
        : RateLimitPartition.GetNoLimiter("none");

    private static RateLimitWindow GlobalWindow(HttpContext ctx, RateLimitingOptions options) =>
        new("global:" + ClientIp(ctx), options.GlobalPerIpPerMinute, TimeSpan.FromMinutes(1));

    private static (RateLimitWindow? Ip, RateLimitWindow? Email) RuleWindows(HttpContext ctx, RateLimitingOptions options)
    {
        var name = ctx.GetEndpoint()?.Metadata.GetMetadata<AuthRateLimitMetadata>()?.Rule ?? string.Empty;
        RateLimitRule? rule = name switch
        {
            AuthRateLimitRules.Login => options.Login,
            AuthRateLimitRules.Register => options.Register,
            AuthRateLimitRules.ForgotPassword => options.ForgotPassword,
            AuthRateLimitRules.Token => options.Token,
            _ => null,
        };
        if (rule is null)
        {
            return (null, null);
        }

        var window = TimeSpan.FromSeconds(rule.WindowSeconds);
        var ip = new RateLimitWindow($"{name}:ip:{ClientIp(ctx)}", rule.PerIpPermitLimit, window);
        RateLimitWindow? email = ctx.Items[EmailItemKey] is string normalizedEmail
            ? new RateLimitWindow($"{name}:email:{normalizedEmail}", rule.PerEmailPermitLimit, window)
            : null;
        return (ip, email);
    }

    private static string ClientIp(HttpContext ctx) => ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
}

/// <summary>
/// The rate limiter runs before model binding, so it cannot see the JSON body. For rate-limited endpoints this
/// middleware peeks at the "email" field (the body is buffered and rewound, so the endpoint still reads it).
/// The body is read the same way whether or not it has a Content-Length header (chunked uploads have none), and
/// bodies larger than <see cref="MaxPeekBytes"/> are refused with 413. Otherwise a client could skip the
/// per-email limit just by sending chunked or padded requests.
/// </summary>
public sealed class RateLimitEmailExtractionMiddleware(RequestDelegate next)
{
    /// <summary>The auth request bodies (email, password, token) are tiny; 16 KB is far more than any of them needs.</summary>
    public const int MaxPeekBytes = 16 * 1024;

    public async Task InvokeAsync(HttpContext context)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<AuthRateLimitMetadata>() is not null
            && context.Request.HasJsonContentType()
            && context.Request.ContentLength is not 0)
        {
            if (context.Request.ContentLength > MaxPeekBytes)
            {
                await RejectTooLargeAsync(context);
                return;
            }

            context.Request.EnableBuffering();
            var body = await ReadUpToAsync(context.Request.Body, MaxPeekBytes + 1, context.RequestAborted);
            context.Request.Body.Position = 0;
            if (body.Length > MaxPeekBytes)
            {
                await RejectTooLargeAsync(context);
                return;
            }

            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    foreach (var property in doc.RootElement.EnumerateObject())
                    {
                        if (property.NameEquals("email") || property.Name.Equals("email", StringComparison.OrdinalIgnoreCase))
                        {
                            if (property.Value.ValueKind == JsonValueKind.String && property.Value.GetString() is { Length: > 0 and <= 254 } email)
                            {
                                context.Items[RateLimitingSetup.EmailItemKey] = email.Trim().ToUpperInvariant();
                            }

                            break;
                        }
                    }
                }
            }
            catch (JsonException)
            {
                // Invalid JSON: the endpoint will reject it with 400.
            }
        }

        await next(context);
    }

    /// <summary>Reads at most <paramref name="limit"/> bytes, so a huge body is never fully loaded into memory.</summary>
    private static async Task<ReadOnlyMemory<byte>> ReadUpToAsync(Stream body, int limit, CancellationToken ct)
    {
        var buffer = new byte[limit];
        var total = 0;
        int read;
        while (total < limit && (read = await body.ReadAsync(buffer.AsMemory(total, limit - total), ct)) > 0)
        {
            total += read;
        }

        return buffer.AsMemory(0, total);
    }

    private static Task RejectTooLargeAsync(HttpContext context)
    {
        context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
        var problem = new ProblemDetails
        {
            Status = StatusCodes.Status413PayloadTooLarge,
            Title = "Payload Too Large",
            Detail = $"The request body must not be larger than {MaxPeekBytes} bytes.",
        };
        return context.Response.WriteAsJsonAsync(problem, (JsonSerializerOptions?)null, "application/problem+json", context.RequestAborted);
    }
}
