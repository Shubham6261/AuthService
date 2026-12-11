using System.ComponentModel.DataAnnotations;

namespace AuthService.Api.Configuration;

/// <summary>Section: "Cors". Browser origins allowed to call the API.</summary>
public sealed class CorsOptions
{
    public const string SectionName = "Cors";

    public string[] AllowedOrigins { get; set; } = [];
}

/// <summary>Section: "Security".</summary>
public sealed class SecurityOptions
{
    public const string SectionName = "Security";

    public bool UseHttpsRedirection { get; set; } = true;

    [Range(1024, 10 * 1024 * 1024)]
    public long MaxRequestBodyBytes { get; set; } = 64 * 1024;

    /// <summary>Show the OpenAPI document and Scalar UI. On by default in Development.</summary>
    public bool EnableApiDocs { get; set; }

    /// <summary>Reverse proxies (nginx) whose X-Forwarded-For / X-Forwarded-Proto headers are trusted.</summary>
    public string[] KnownProxies { get; set; } = [];
}

public sealed class RateLimitRule
{
    [Range(1, 100000)]
    public int PerIpPermitLimit { get; set; } = 20;

    [Range(1, 100000)]
    public int PerEmailPermitLimit { get; set; } = 10;

    [Range(1, 86400)]
    public int WindowSeconds { get; set; } = 60;
}

/// <summary>Section: "RateLimiting".</summary>
public sealed class RateLimitingOptions
{
    public const string SectionName = "RateLimiting";

    public bool Enabled { get; set; } = true;

    public RateLimitRule Login { get; set; } = new() { PerIpPermitLimit = 20, PerEmailPermitLimit = 10, WindowSeconds = 60 };
    public RateLimitRule Register { get; set; } = new() { PerIpPermitLimit = 10, PerEmailPermitLimit = 3, WindowSeconds = 300 };
    public RateLimitRule ForgotPassword { get; set; } = new() { PerIpPermitLimit = 10, PerEmailPermitLimit = 3, WindowSeconds = 300 };
    public RateLimitRule Token { get; set; } = new() { PerIpPermitLimit = 60, PerEmailPermitLimit = 60, WindowSeconds = 60 };

    /// <summary>Requests per IP per minute across the whole API.</summary>
    [Range(1, 1000000)]
    public int GlobalPerIpPerMinute { get; set; } = 600;
}

/// <summary>Section: "ExternalAuth". Client ids and secrets come from environment variables or user-secrets, never from git.</summary>
public sealed class ExternalAuthOptions
{
    public const string SectionName = "ExternalAuth";

    public OAuthProviderOptions Google { get; set; } = new();
    public OAuthProviderOptions GitHub { get; set; } = new();

    /// <summary>Front-end URLs we may redirect to after external login (prevents open redirects).</summary>
    public string[] AllowedReturnUrls { get; set; } = [];
}

public sealed class OAuthProviderOptions
{
    public string? ClientId { get; set; }
    public string? ClientSecret { get; set; }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(ClientId) && !string.IsNullOrWhiteSpace(ClientSecret);
}

/// <summary>Section: "OpenTelemetry".</summary>
public sealed class TelemetryOptions
{
    public const string SectionName = "OpenTelemetry";

    public string ServiceName { get; set; } = "auth-service";

    /// <summary>OTLP collector endpoint, e.g. http://otel-collector:4317. Empty = no exporter.</summary>
    public string? OtlpEndpoint { get; set; }
}
