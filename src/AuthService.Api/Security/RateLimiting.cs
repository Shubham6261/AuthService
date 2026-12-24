using System.Globalization;
using System.Text.Json;
using System.Threading.RateLimiting;
using AuthService.Api.Configuration;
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

/// <summary>
/// Rate limiting with ASP.NET Core's built-in RateLimiter. Three limiters are chained, all must allow a request:
/// 1. a global per-IP limit for the whole API;
/// 2. a per-IP limit for the sensitive endpoint (login/register/forgot-password/token);
/// 3. a per-email limit for the same endpoint, so one account cannot be attacked from many IPs.
/// Limits are per instance (in memory). With N instances the effective limit is about N times higher; account
/// lockout (stored in the database) is the global backstop. See README "Scaling".
/// </summary>
public static class RateLimitingSetup
{
    public const string EmailItemKey = "__ratelimit_email";

    public static IServiceCollection AddAuthRateLimiting(this IServiceCollection services, RateLimitingOptions options)
    {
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

            if (!options.Enabled)
            {
                return;
            }

            limiter.GlobalLimiter = PartitionedRateLimiter.CreateChained(
                PartitionedRateLimiter.Create<HttpContext, string>(ctx =>
                    RateLimitPartition.GetFixedWindowLimiter("global:" + ClientIp(ctx), _ => Window(options.GlobalPerIpPerMinute, 60))),
                PartitionedRateLimiter.Create<HttpContext, string>(ctx =>
                {
                    var rule = RuleFor(ctx, options, out var name);
                    return rule is null
                        ? RateLimitPartition.GetNoLimiter("none")
                        : RateLimitPartition.GetFixedWindowLimiter($"{name}:ip:{ClientIp(ctx)}", _ => Window(rule.PerIpPermitLimit, rule.WindowSeconds));
                }),
                PartitionedRateLimiter.Create<HttpContext, string>(ctx =>
                {
                    var rule = RuleFor(ctx, options, out var name);
                    return rule is null || ctx.Items[EmailItemKey] is not string email
                        ? RateLimitPartition.GetNoLimiter("none")
                        : RateLimitPartition.GetFixedWindowLimiter($"{name}:email:{email}", _ => Window(rule.PerEmailPermitLimit, rule.WindowSeconds));
                }));
        });

        return services;
    }

    private static FixedWindowRateLimiterOptions Window(int permits, int seconds) => new()
    {
        PermitLimit = permits,
        Window = TimeSpan.FromSeconds(seconds),
        QueueLimit = 0,
        AutoReplenishment = true,
    };

    private static RateLimitRule? RuleFor(HttpContext ctx, RateLimitingOptions options, out string name)
    {
        name = ctx.GetEndpoint()?.Metadata.GetMetadata<AuthRateLimitMetadata>()?.Rule ?? string.Empty;
        return name switch
        {
            AuthRateLimitRules.Login => options.Login,
            AuthRateLimitRules.Register => options.Register,
            AuthRateLimitRules.ForgotPassword => options.ForgotPassword,
            AuthRateLimitRules.Token => options.Token,
            _ => null,
        };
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
