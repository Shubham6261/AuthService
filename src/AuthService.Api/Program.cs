using AuthService.Api.Configuration;
using AuthService.Api.Endpoints;
using AuthService.Api.Observability;
using AuthService.Api.Security;
using AuthService.Application;
using AuthService.Infrastructure;
using AuthService.Infrastructure.Persistence;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using Scalar.AspNetCore;
using Serilog;
using Serilog.Formatting.Compact;

var builder = WebApplication.CreateBuilder(args);

// Optional, git-ignored local overrides (e.g. the SQL Server password) for people who prefer a file to user-secrets.
// Environment variables and command-line arguments are re-added so they still win over it.
builder.Configuration.AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: false)
    .AddEnvironmentVariables()
    .AddCommandLine(args);

// Structured JSON logs to stdout (12-factor): Docker / systemd / any log shipper can collect them.
builder.Services.AddSerilog((services, logger) => logger
    .ReadFrom.Configuration(builder.Configuration)
    .ReadFrom.Services(services)
    .Enrich.FromLogContext()
    .Enrich.WithProperty("Service", "auth-service")
    .WriteTo.Console(new RenderedCompactJsonFormatter()));

builder.WebHost.ConfigureKestrel((context, kestrel) =>
{
    kestrel.AddServerHeader = false;
    kestrel.Limits.MaxRequestBodySize = context.Configuration.GetValue<long?>("Security:MaxRequestBodyBytes") ?? 64 * 1024;
    kestrel.Limits.MaxRequestHeadersTotalSize = 32 * 1024;
});

builder.Services
    .AddApplication()
    .AddInfrastructure(builder.Configuration)
    .AddApi(builder.Configuration, builder.Environment);

var app = builder.Build();

var security = app.Services.GetRequiredService<IOptions<SecurityOptions>>().Value;

app.UseForwardedHeaders();
app.UseMiddleware<CorrelationIdMiddleware>();
app.UseSerilogRequestLogging(o => o.GetLevel = (ctx, _, ex) =>
    ex is not null || ctx.Response.StatusCode >= 500 ? Serilog.Events.LogEventLevel.Error
    : ctx.Request.Path.StartsWithSegments("/health") ? Serilog.Events.LogEventLevel.Verbose
    : Serilog.Events.LogEventLevel.Information);
app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseMiddleware<SecurityHeadersMiddleware>();

if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}

if (security.UseHttpsRedirection)
{
    // Health probes come over plain HTTP from Docker / the load balancer, so they are not redirected.
    app.UseWhen(ctx => !ctx.Request.Path.StartsWithSegments("/health"), branch => branch.UseHttpsRedirection());
}

app.UseRouting();
app.UseCors();
app.UseMiddleware<RateLimitEmailExtractionMiddleware>();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

if (app.Environment.IsDevelopment() || security.EnableApiDocs)
{
    app.MapOpenApi();
    app.MapScalarApiReference(o => o.WithTitle("AuthService API"));
}

app.MapAuthEndpoints();
app.MapExternalAuthEndpoints();
app.MapMfaEndpoints();
app.MapUserEndpoints();
app.MapAdminEndpoints();
app.MapOAuthEndpoints();
app.MapWellKnownEndpoints();

// GET / : a small landing document so opening the base URL in a browser shows where to go.
app.MapGet("/", (HttpContext ctx) =>
{
    var docs = app.Environment.IsDevelopment() || security.EnableApiDocs;
    var baseUrl = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
    return Results.Ok(new
    {
        service = "AuthService",
        status = "running",
        environment = app.Environment.EnvironmentName,
        links = new Dictionary<string, string?>
        {
            ["apiReference"] = docs ? $"{baseUrl}/scalar/" : null,
            ["openApi"] = docs ? $"{baseUrl}/openapi/v1.json" : null,
            ["health"] = $"{baseUrl}/health",
            ["liveness"] = $"{baseUrl}/health/live",
            ["readiness"] = $"{baseUrl}/health/ready",
            ["openidConfiguration"] = $"{baseUrl}/.well-known/openid-configuration",
            ["jwks"] = $"{baseUrl}/.well-known/jwks.json",
        },
    });
}).ExcludeFromDescription().AllowAnonymous();

// /health: every registered check (database, MongoDB, Redis) with details, for people and dashboards.
app.MapHealthChecks("/health", new HealthCheckOptions { ResponseWriter = HealthCheckResponseWriter.WriteAsync });
app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false, ResponseWriter = HealthCheckResponseWriter.WriteAsync });
app.MapHealthChecks("/health/ready", new HealthCheckOptions { Predicate = c => c.Tags.Contains("ready"), ResponseWriter = HealthCheckResponseWriter.WriteAsync });

await app.Services.InitializeDatabaseAsync();
await app.RunAsync();

/// <summary>Entry point; public so integration tests can use WebApplicationFactory&lt;Program&gt;.</summary>
public partial class Program;
