using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace AuthService.Application.Common;

/// <summary>Custom OpenTelemetry signals: a trace source and business metrics.</summary>
public static class AuthTelemetry
{
    public const string Name = "AuthService";

    public static readonly ActivitySource ActivitySource = new(Name);

    private static readonly Meter Meter = new(Name);

    public static readonly Counter<long> LoginsSucceeded = Meter.CreateCounter<long>("auth.logins.succeeded", description: "Successful sign-ins");
    public static readonly Counter<long> LoginsFailed = Meter.CreateCounter<long>("auth.logins.failed", description: "Failed sign-ins");
    public static readonly Counter<long> Lockouts = Meter.CreateCounter<long>("auth.lockouts", description: "Accounts locked after too many failures");
    public static readonly Counter<long> TokensIssued = Meter.CreateCounter<long>("auth.tokens.issued", description: "Access tokens issued");
    public static readonly Counter<long> RefreshReuseDetected = Meter.CreateCounter<long>("auth.refresh.reuse_detected", description: "Refresh token reuse (likely theft) detected");
    public static readonly Counter<long> Registrations = Meter.CreateCounter<long>("auth.registrations", description: "New accounts registered");
}
