using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using AuthService.Application.Abstractions;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;

namespace AuthService.Benchmarks;

/// <summary>
/// The requests a busy auth service serves most: JWKS/discovery (downstream services), authenticated calls
/// (JWT validation + revocation checks), token validation as used by introspection, and refresh-token rotation.
/// Everything goes through the real HTTP pipeline (TestServer), so routing, auth middleware and JSON are included.
/// </summary>
[MemoryDiagnoser]
public class HotPathBenchmarks
{
    private BenchmarkApiFactory _factory = null!;
    private HttpClient _client = null!;
    private IAccessTokenValidator _validator = null!;
    private string _accessToken = null!;
    private string _refreshToken = null!;

    [Params(Stack.InMemory, Stack.SqlServerRedisMongo)]
    public Stack Stack { get; set; }

    [GlobalSetup]
    public async Task SetupAsync()
    {
        _factory = new BenchmarkApiFactory(Stack);
        _client = _factory.CreateClient();
        _validator = _factory.Services.GetRequiredService<IAccessTokenValidator>();

        var login = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email = BenchmarkApiFactory.AdminEmail, password = BenchmarkApiFactory.AdminPassword });
        login.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await login.Content.ReadAsStringAsync());
        _accessToken = doc.RootElement.GetProperty("access_token").GetString()!;
        _refreshToken = doc.RootElement.GetProperty("refresh_token").GetString()!;
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _client.Dispose();
        _factory.Dispose();
    }

    [Benchmark(Description = "GET /.well-known/jwks.json")]
    public async Task<int> Jwks()
    {
        using var response = await _client.GetAsync(new Uri("/.well-known/jwks.json", UriKind.Relative));
        return (await response.Content.ReadAsByteArrayAsync()).Length;
    }

    [Benchmark(Description = "GET /.well-known/openid-configuration")]
    public async Task<int> Discovery()
    {
        using var response = await _client.GetAsync(new Uri("/.well-known/openid-configuration", UriKind.Relative));
        return (await response.Content.ReadAsByteArrayAsync()).Length;
    }

    [Benchmark(Description = "GET /api/v1/users/me (Bearer)")]
    public async Task<int> Me()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/users/me");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _accessToken);
        using var response = await _client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadAsByteArrayAsync()).Length;
    }

    [Benchmark(Description = "Validate access token (introspection path)")]
    public async Task<bool> ValidateAccessToken() =>
        await _validator.ValidateAsync(_accessToken, CancellationToken.None) is not null;

    [Benchmark(Description = "POST /api/v1/auth/refresh (rotation)")]
    public async Task<int> Refresh()
    {
        using var response = await _client.PostAsJsonAsync("/api/v1/auth/refresh", new { refreshToken = _refreshToken });
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadAsByteArrayAsync();
        using var doc = JsonDocument.Parse(body);
        _refreshToken = doc.RootElement.GetProperty("refresh_token").GetString()!;
        return body.Length;
    }
}

/// <summary>Sign-in with the real PBKDF2 cost (210,000 iterations). Kept separate: it is slow by design.</summary>
[MemoryDiagnoser]
public class LoginBenchmarks
{
    private BenchmarkApiFactory _factory = null!;
    private HttpClient _client = null!;

    [Params(Stack.InMemory, Stack.SqlServerRedisMongo)]
    public Stack Stack { get; set; }

    [GlobalSetup]
    public void Setup()
    {
        _factory = new BenchmarkApiFactory(Stack);
        _client = _factory.CreateClient();
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _client.Dispose();
        _factory.Dispose();
    }

    [Benchmark(Description = "POST /api/v1/auth/login (PBKDF2 210k)")]
    public async Task<int> Login()
    {
        using var response = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email = BenchmarkApiFactory.AdminEmail, password = BenchmarkApiFactory.AdminPassword });
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadAsByteArrayAsync()).Length;
    }
}
