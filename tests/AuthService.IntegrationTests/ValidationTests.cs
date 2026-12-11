using System.Net;
using System.Net.Http.Json;
using System.Text;
using AuthService.IntegrationTests.Infrastructure;

namespace AuthService.IntegrationTests;

public class ValidationTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    [Fact]
    public async Task Weak_password_returns_validation_problem_details()
    {
        var response = await _client.PostAsJsonAsync("/api/v1/auth/register", new { email = "weak@test.com", password = "password" });

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        response.Content.Headers.ContentType!.MediaType.ShouldBe("application/problem+json");
        var json = await response.JsonAsync();
        json.GetProperty("status").GetInt32().ShouldBe(400);
        var errors = json.GetProperty("errors").GetProperty("Password").EnumerateArray().Select(e => e.GetString()).ToList();
        errors.ShouldContain(e => e!.Contains("too common", StringComparison.Ordinal));
        json.TryGetProperty("traceId", out _).ShouldBeTrue();
    }

    [Theory]
    [InlineData("/api/v1/auth/register", "{\"email\":\"not-an-email\",\"password\":\"Correct-Horse-42-Battery\"}")]
    [InlineData("/api/v1/auth/login", "{\"email\":\"\",\"password\":\"\"}")]
    [InlineData("/api/v1/auth/forgot-password", "{\"email\":\"nope\"}")]
    [InlineData("/api/v1/auth/refresh", "{\"refreshToken\":\"\"}")]
    [InlineData("/api/v1/auth/login/mfa", "{\"mfaToken\":\"x\"}")]
    [InlineData("/api/v1/auth/reset-password", "{\"token\":\"t\",\"newPassword\":\"short\"}")]
    [InlineData("/api/v1/auth/verify-email", "{\"token\":\"\"}")]
    public async Task Invalid_input_returns_400(string url, string body)
    {
        var response = await _client.PostAsync(url, new StringContent(body, Encoding.UTF8, "application/json"));

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.JsonAsync()).TryGetProperty("errors", out _).ShouldBeTrue();
    }

    [Fact]
    public async Task Malformed_json_returns_400_problem_details()
    {
        var response = await _client.PostAsync("/api/v1/auth/login", new StringContent("{not json", Encoding.UTF8, "application/json"));

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        response.Content.Headers.ContentType!.MediaType.ShouldBe("application/problem+json");
    }

    [Fact]
    public async Task Unknown_route_returns_404_problem_details()
    {
        var response = await _client.GetAsync("/api/v1/does-not-exist");

        response.StatusCode.ShouldBe(HttpStatusCode.NotFound);
        response.Content.Headers.ContentType!.MediaType.ShouldBe("application/problem+json");
    }
}
