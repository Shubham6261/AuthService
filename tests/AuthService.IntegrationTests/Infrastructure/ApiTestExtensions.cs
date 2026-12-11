using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using AuthService.Application.Dtos;
using OtpNet;

namespace AuthService.IntegrationTests.Infrastructure;

public static class Passwords
{
    public const string Strong = "Correct-Horse-42-Battery";
    public const string Strong2 = "Another-Strong-Pass-77";
}

public static class ApiTestExtensions
{
    public static string UniqueEmail(string prefix = "user") => $"{prefix}-{Guid.NewGuid():N}@test.com";

    /// <summary>Register + verify email through the real endpoints.</summary>
    public static async Task<string> RegisterVerifiedAsync(this HttpClient client, AuthApiFactory factory, string? email = null, string password = Passwords.Strong)
    {
        email ??= UniqueEmail();
        var register = await client.PostAsJsonAsync("/api/v1/auth/register", new { email, password });
        register.StatusCode.ShouldBe(HttpStatusCode.Accepted);
        var verify = await client.PostAsJsonAsync("/api/v1/auth/verify-email", new { token = factory.Email.LastTokenFor(email) });
        verify.StatusCode.ShouldBe(HttpStatusCode.OK);
        return email;
    }

    public static async Task<TokenResponse> LoginAsync(this HttpClient client, string email, string password = Passwords.Strong)
    {
        var response = await client.PostAsJsonAsync("/api/v1/auth/login", new { email, password });
        response.StatusCode.ShouldBe(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        return (await response.Content.ReadFromJsonAsync<TokenResponse>())!;
    }

    public static Task<HttpResponseMessage> RefreshAsync(this HttpClient client, string refreshToken) =>
        client.PostAsJsonAsync("/api/v1/auth/refresh", new { refreshToken });

    public static HttpRequestMessage WithBearer(this HttpRequestMessage request, string token)
    {
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    public static Task<HttpResponseMessage> GetAsync(this HttpClient client, string url, string token) =>
        client.SendAsync(new HttpRequestMessage(HttpMethod.Get, url).WithBearer(token));

    public static Task<HttpResponseMessage> PostAsync(this HttpClient client, string url, string token, object? body = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url).WithBearer(token);
        if (body is not null)
        {
            request.Content = JsonContent.Create(body);
        }

        return client.SendAsync(request);
    }

    public static Task<HttpResponseMessage> DeleteAsync(this HttpClient client, string url, string token) =>
        client.SendAsync(new HttpRequestMessage(HttpMethod.Delete, url).WithBearer(token));

    public static Task<HttpResponseMessage> PostFormAsync(this HttpClient client, string url, Dictionary<string, string> form, (string Id, string Secret)? basic = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new FormUrlEncodedContent(form) };
        if (basic is { } b)
        {
            var raw = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(b.Id)}:{Uri.EscapeDataString(b.Secret)}"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", raw);
        }

        return client.SendAsync(request);
    }

    public static async Task<JsonElement> JsonAsync(this HttpResponseMessage response) =>
        JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

    public static string Totp(string secret, DateTimeOffset now) => new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(now.UtcDateTime);
}
