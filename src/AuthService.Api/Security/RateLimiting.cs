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
/// </summary>
public sealed class RateLimitEmailExtractionMiddleware(RequestDelegate next)
{
    private const int MaxPeekBytes = 16 * 1024;

    public async Task InvokeAsync(HttpContext context)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<AuthRateLimitMetadata>() is not null
            && context.Request.HasJsonContentType()
            && context.Request.ContentLength is > 0 and <= MaxPeekBytes)
        {
            context.Request.EnableBuffering();
            try
            {
                using var doc = await JsonDocument.ParseAsync(context.Request.Body, cancellationToken: context.RequestAborted);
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
            finally
            {
                context.Request.Body.Position = 0;
            }
        }

        await next(context);
    }
}
