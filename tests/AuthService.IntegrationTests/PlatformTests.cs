using System.Net;
using AuthService.IntegrationTests.Infrastructure;

namespace AuthService.IntegrationTests;

public class PlatformTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    [Fact]
    public async Task Liveness_is_healthy_without_checking_dependencies()
    {
        var response = await _client.GetAsync("/health/live");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var json = await response.JsonAsync();
        json.GetProperty("status").GetString().ShouldBe("Healthy");
        json.GetProperty("checks").GetArrayLength().ShouldBe(0);
    }

    [Fact]
    public async Task Readiness_checks_the_database()
    {
        var response = await _client.GetAsync("/health/ready");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var json = await response.JsonAsync();
        json.GetProperty("checks").EnumerateArray().Select(c => c.GetProperty("name").GetString()).ShouldContain("database");
    }

    [Fact]
    public async Task Security_headers_are_set()
    {
        var response = await _client.GetAsync("/health/live");

        response.Headers.GetValues("X-Content-Type-Options").Single().ShouldBe("nosniff");
        response.Headers.GetValues("X-Frame-Options").Single().ShouldBe("DENY");
        response.Headers.GetValues("Referrer-Policy").Single().ShouldBe("no-referrer");
        response.Headers.GetValues("Content-Security-Policy").Single().ShouldContain("default-src 'none'");
        response.Headers.CacheControl!.NoStore.ShouldBeTrue();
        response.Headers.Contains("Server").ShouldBeFalse();
    }

    [Fact]
    public async Task Correlation_id_is_echoed_or_generated()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/health/live");
        request.Headers.Add("X-Correlation-ID", "my-trace-123");
        var echoed = await _client.SendAsync(request);
        echoed.Headers.GetValues("X-Correlation-ID").Single().ShouldBe("my-trace-123");

        var bad = new HttpRequestMessage(HttpMethod.Get, "/health/live");
        bad.Headers.TryAddWithoutValidation("X-Correlation-ID", "<script>alert(1)</script>");
        var replaced = await _client.SendAsync(bad);
        replaced.Headers.GetValues("X-Correlation-ID").Single().ShouldNotContain("<");
    }

    [Fact]
    public async Task Cors_allows_only_configured_origins()
    {
        var allowed = new HttpRequestMessage(HttpMethod.Options, "/api/v1/auth/login");
        allowed.Headers.Add("Origin", "https://app.test");
        allowed.Headers.Add("Access-Control-Request-Method", "POST");
        var allowedResponse = await _client.SendAsync(allowed);
        allowedResponse.Headers.GetValues("Access-Control-Allow-Origin").Single().ShouldBe("https://app.test");

        var denied = new HttpRequestMessage(HttpMethod.Options, "/api/v1/auth/login");
        denied.Headers.Add("Origin", "https://evil.example");
        denied.Headers.Add("Access-Control-Request-Method", "POST");
        (await _client.SendAsync(denied)).Headers.Contains("Access-Control-Allow-Origin").ShouldBeFalse();
    }

    [Fact]
    public async Task OpenApi_document_has_the_bearer_scheme()
    {
        var response = await _client.GetAsync("/openapi/v1.json");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var json = await response.JsonAsync();
        json.GetProperty("components").GetProperty("securitySchemes").GetProperty("Bearer").GetProperty("scheme").GetString().ShouldBe("bearer");
        json.GetProperty("paths").TryGetProperty("/api/v1/auth/login", out _).ShouldBeTrue();
    }

    [Fact]
    public async Task Api_docs_ui_is_served()
    {
        var response = await _client.GetAsync("/scalar/");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
    }
}
