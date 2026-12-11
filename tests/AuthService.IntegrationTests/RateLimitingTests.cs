using System.Net;
using System.Net.Http.Json;
using AuthService.IntegrationTests.Infrastructure;

namespace AuthService.IntegrationTests;

public class RateLimitingTests(RateLimitedApiFactory factory) : IClassFixture<RateLimitedApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    [Fact]
    public async Task Login_is_limited_per_email()
    {
        var email = ApiTestExtensions.UniqueEmail("rl");
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 4; i++)
        {
            statuses.Add((await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Wrong-Password-1" })).StatusCode);
        }

        statuses.ShouldBe([HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.TooManyRequests]);

        // A different email from the same IP is still allowed (the per-IP limit is high).
        (await _client.PostAsJsonAsync("/api/v1/auth/login", new { email = ApiTestExtensions.UniqueEmail(), password = "Wrong-Password-1" }))
            .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Rejected_request_has_retry_after_and_problem_details()
    {
        var email = ApiTestExtensions.UniqueEmail("rl2");
        HttpResponseMessage last = null!;
        for (var i = 0; i < 3; i++)
        {
            last = await _client.PostAsJsonAsync("/api/v1/auth/forgot-password", new { email });
        }

        last.StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        last.Headers.RetryAfter.ShouldNotBeNull();
        last.Content.Headers.ContentType!.MediaType.ShouldBe("application/problem+json");
        (await last.JsonAsync()).GetProperty("status").GetInt32().ShouldBe(429);
    }

    [Fact]
    public async Task Register_is_limited_per_ip()
    {
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 3; i++)
        {
            statuses.Add((await _client.PostAsJsonAsync("/api/v1/auth/register", new { email = ApiTestExtensions.UniqueEmail("ip"), password = Passwords.Strong })).StatusCode);
        }

        statuses.ShouldBe([HttpStatusCode.Accepted, HttpStatusCode.Accepted, HttpStatusCode.TooManyRequests]);
    }
}
