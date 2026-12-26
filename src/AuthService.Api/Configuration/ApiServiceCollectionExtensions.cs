using AuthService.Api.Endpoints;
using AuthService.Api.Http;
using AuthService.Api.Observability;
using AuthService.Api.Security;
using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Options;
using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using StackExchange.Redis;

namespace AuthService.Api.Configuration;

public static class ApiServiceCollectionExtensions
{
    public static IServiceCollection AddApi(this IServiceCollection services, IConfiguration configuration, IHostEnvironment environment)
    {
        services.AddHttpContextAccessor();
        services.AddScoped<IRequestContext, HttpRequestContext>();

        services.AddOptions<CorsOptions>().Bind(configuration.GetSection(CorsOptions.SectionName));
        services.AddOptions<SecurityOptions>().Bind(configuration.GetSection(SecurityOptions.SectionName)).ValidateDataAnnotations().ValidateOnStart();
        services.AddOptions<RateLimitingOptions>().Bind(configuration.GetSection(RateLimitingOptions.SectionName)).ValidateDataAnnotations().ValidateOnStart();
        services.AddOptions<ExternalAuthOptions>().Bind(configuration.GetSection(ExternalAuthOptions.SectionName));
        services.AddOptions<TelemetryOptions>().Bind(configuration.GetSection(TelemetryOptions.SectionName));

        // Errors: RFC 7807 ProblemDetails everywhere, with the trace and correlation ids for support.
        services.AddProblemDetails(o => o.CustomizeProblemDetails = ctx =>
        {
            ctx.ProblemDetails.Instance ??= ctx.HttpContext.Request.Path;
            ctx.ProblemDetails.Extensions["traceId"] = System.Diagnostics.Activity.Current?.TraceId.ToString() ?? ctx.HttpContext.TraceIdentifier;
            if (ctx.HttpContext.Items[CorrelationIdMiddleware.HeaderName] is string correlationId)
            {
                ctx.ProblemDetails.Extensions["correlationId"] = correlationId;
            }
        });
        services.AddExceptionHandler<GlobalExceptionHandler>();

        AddAuthentication(services, configuration);

        var rateLimiting = configuration.GetSection(RateLimitingOptions.SectionName).Get<RateLimitingOptions>() ?? new RateLimitingOptions();
        services.AddAuthRateLimiting(rateLimiting, redisConfigured: !string.IsNullOrWhiteSpace(configuration.GetConnectionString("Redis")));

        // CORS: bearer tokens (not cookies) are used, so credentials are not allowed.
        var cors = configuration.GetSection(CorsOptions.SectionName).Get<CorsOptions>() ?? new CorsOptions();
        services.AddCors(o => o.AddDefaultPolicy(p => p
            .WithOrigins(cors.AllowedOrigins)
            .WithMethods("GET", "POST", "PUT", "DELETE")
            .WithHeaders("Authorization", "Content-Type", CorrelationIdMiddleware.HeaderName)
            .WithExposedHeaders(CorrelationIdMiddleware.HeaderName, "Retry-After")
            .SetPreflightMaxAge(TimeSpan.FromHours(1))));

        // Trust X-Forwarded-* only from known proxies (nginx), so clients cannot fake their IP for rate limiting.
        var security = configuration.GetSection(SecurityOptions.SectionName).Get<SecurityOptions>() ?? new SecurityOptions();
        services.Configure<ForwardedHeadersOptions>(o =>
        {
            o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            o.ForwardLimit = 1;
            foreach (var proxy in security.KnownProxies)
            {
                if (System.Net.IPAddress.TryParse(proxy, out var ip))
                {
                    o.KnownProxies.Add(ip);
                }
                else if (System.Net.IPNetwork.TryParse(proxy, out var network))
                {
                    o.KnownIPNetworks.Add(network);
                }
            }
        });
        services.AddHsts(o =>
        {
            o.MaxAge = TimeSpan.FromDays(365);
            o.IncludeSubDomains = true;
            o.Preload = false;
        });

        services.AddOpenApi(o => o.AddDocumentTransformer<BearerSecuritySchemeTransformer>());

        AddHealthChecks(services, configuration);
        AddOpenTelemetry(services, configuration, environment);
        return services;
    }

    private static void AddAuthentication(IServiceCollection services, IConfiguration configuration)
    {
        services.AddSingleton<IConfigureOptions<JwtBearerOptions>, ConfigureJwtBearer>();
        var authentication = services
            .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer()

            // Short-lived cookie that only carries the external profile between the provider callback and our callback.
            .AddCookie(ExternalAuthEndpoints.ExternalCookieScheme, o =>
            {
                o.Cookie.Name = "__Host-authsvc-external";
                o.Cookie.HttpOnly = true;
                o.Cookie.SameSite = SameSiteMode.Lax;
                o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                o.ExpireTimeSpan = TimeSpan.FromMinutes(5);
                o.SlidingExpiration = false;
                o.Events = new CookieAuthenticationEvents
                {
                    OnRedirectToLogin = ctx =>
                    {
                        ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        return Task.CompletedTask;
                    },
                };
            });

        var external = configuration.GetSection(ExternalAuthOptions.SectionName).Get<ExternalAuthOptions>() ?? new ExternalAuthOptions();
        if (external.Google.IsConfigured)
        {
            authentication.AddGoogle("Google", o =>
            {
                o.SignInScheme = ExternalAuthEndpoints.ExternalCookieScheme;
                o.ClientId = external.Google.ClientId!;
                o.ClientSecret = external.Google.ClientSecret!;
                o.CallbackPath = "/signin-google";
                o.UsePkce = true;
                o.SaveTokens = false;
                o.Scope.Add("email");
                o.ClaimActions.MapJsonKey("email_verified", "email_verified");
                o.CorrelationCookie.SameSite = SameSiteMode.Lax;
                o.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;
            });
        }

        if (external.GitHub.IsConfigured)
        {
            authentication.AddGitHub("GitHub", o =>
            {
                o.SignInScheme = ExternalAuthEndpoints.ExternalCookieScheme;
                o.ClientId = external.GitHub.ClientId!;
                o.ClientSecret = external.GitHub.ClientSecret!;
                o.CallbackPath = "/signin-github";
                o.UsePkce = true;
                o.SaveTokens = false;
                o.Scope.Add("user:email");
                o.CorrelationCookie.SameSite = SameSiteMode.Lax;
                o.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;
            });
        }

        var userPolicy = new AuthorizationPolicyBuilder(JwtBearerDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .RequireClaim(AuthClaims.TokenUse, "user")
            .Build();
        services.AddAuthorizationBuilder()
            .SetDefaultPolicy(userPolicy)
            .AddAuthPolicies();
    }

    private static void AddHealthChecks(IServiceCollection services, IConfiguration configuration)
    {
        var checks = services.AddHealthChecks()
            .AddDbContextCheck<AuthDbContext>("database", tags: ["ready"]);

        if (!string.IsNullOrWhiteSpace(configuration.GetConnectionString("Redis")))
        {
            checks.Add(new Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckRegistration(
                "redis",
                sp => new RedisHealthCheck(sp.GetRequiredService<IConnectionMultiplexer>()),
                failureStatus: null,
                tags: ["ready"]));
        }

        if (!string.IsNullOrWhiteSpace(configuration["Mongo:ConnectionString"]))
        {
            checks.Add(new Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckRegistration(
                "mongodb",
                sp => new MongoHealthCheck(sp.GetRequiredService<MongoDB.Driver.IMongoDatabase>()),
                failureStatus: null,
                tags: ["ready"]));
        }
    }

    private static void AddOpenTelemetry(IServiceCollection services, IConfiguration configuration, IHostEnvironment environment)
    {
        var telemetry = configuration.GetSection(TelemetryOptions.SectionName).Get<TelemetryOptions>() ?? new TelemetryOptions();
        var otel = services.AddOpenTelemetry()
            .ConfigureResource(r => r
                .AddService(telemetry.ServiceName, serviceVersion: typeof(ApiServiceCollectionExtensions).Assembly.GetName().Version?.ToString())
                .AddAttributes([new KeyValuePair<string, object>("deployment.environment", environment.EnvironmentName)]))
            .WithTracing(t => t
                .AddSource(AuthTelemetry.Name)
                .AddAspNetCoreInstrumentation(o => o.Filter = ctx => !ctx.Request.Path.StartsWithSegments("/health"))
                .AddHttpClientInstrumentation())
            .WithMetrics(m => m
                .AddMeter(AuthTelemetry.Name)
                .AddAspNetCoreInstrumentation()
                .AddHttpClientInstrumentation()
                .AddRuntimeInstrumentation());

        if (!string.IsNullOrWhiteSpace(telemetry.OtlpEndpoint))
        {
            otel.UseOtlpExporter(OpenTelemetry.Exporter.OtlpExportProtocol.Grpc, new Uri(telemetry.OtlpEndpoint));
        }
    }
}
