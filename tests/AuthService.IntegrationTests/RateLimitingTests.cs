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

    [Fact]
    public async Task Per_email_limit_also_applies_to_chunked_requests_without_content_length()
    {
        var email = ApiTestExtensions.UniqueEmail("rl-chunked");
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 4; i++)
        {
            using var content = new ChunkedJsonContent($$"""{"email":"{{email}}","password":"Wrong-Password-1"}""");
            statuses.Add((await _client.PostAsync("/api/v1/auth/login", content)).StatusCode);
        }

        statuses.ShouldBe([HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.TooManyRequests]);
    }

    [Fact]
    public async Task Oversized_bodies_on_rate_limited_endpoints_are_refused_instead_of_skipping_the_email_limit()
    {
        var padding = new string(' ', 20 * 1024);
        var json = $$"""{"email":"{{ApiTestExtensions.UniqueEmail("rl-big")}}","password":"Wrong-Password-1"}{{padding}}""";

        using var withLength = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
        var declared = await _client.PostAsync("/api/v1/auth/login", withLength);
        declared.StatusCode.ShouldBe(HttpStatusCode.RequestEntityTooLarge);
        declared.Content.Headers.ContentType!.MediaType.ShouldBe("application/problem+json");

        using var chunked = new ChunkedJsonContent(json);
        (await _client.PostAsync("/api/v1/auth/login", chunked)).StatusCode.ShouldBe(HttpStatusCode.RequestEntityTooLarge);
    }

    /// <summary>JSON body whose length is not known up front, so it is sent without a Content-Length header.</summary>
    private sealed class ChunkedJsonContent : HttpContent
    {
        private readonly byte[] _bytes;

        public ChunkedJsonContent(string json)
        {
            _bytes = System.Text.Encoding.UTF8.GetBytes(json);
            Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
            Headers.TryAddWithoutValidation(RateLimitedApiFactory.UnknownLengthHeader, "1");
        }

        protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context) => stream.WriteAsync(_bytes).AsTask();

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
