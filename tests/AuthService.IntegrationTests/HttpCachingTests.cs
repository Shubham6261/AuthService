using System.Net;
using System.Net.Http.Headers;
using AuthService.Application.Dtos;
using AuthService.IntegrationTests.Infrastructure;

namespace AuthService.IntegrationTests;

/// <summary>JWKS and discovery are pre-serialized and revalidated with ETags (304 Not Modified).</summary>
public class HttpCachingTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    [Theory]
    [InlineData("/.well-known/jwks.json")]
    [InlineData("/.well-known/openid-configuration")]
    public async Task Discovery_documents_send_an_ETag_and_answer_304_when_it_matches(string url)
    {
        var first = await _client.GetAsync(url);
        first.StatusCode.ShouldBe(HttpStatusCode.OK);
        first.Content.Headers.ContentType!.MediaType.ShouldBe("application/json");
        var etag = first.Headers.ETag;
        etag.ShouldNotBeNull();
        etag.IsWeak.ShouldBeFalse();

        using var revalidate = new HttpRequestMessage(HttpMethod.Get, url);
        revalidate.Headers.IfNoneMatch.Add(etag);
        var second = await _client.SendAsync(revalidate);

        second.StatusCode.ShouldBe(HttpStatusCode.NotModified);
        (await second.Content.ReadAsByteArrayAsync()).ShouldBeEmpty();
        second.Headers.ETag.ShouldBe(etag);
        second.Headers.CacheControl!.Public.ShouldBeTrue();
    }

    [Fact]
    public async Task A_stale_ETag_gets_the_full_document()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/.well-known/jwks.json");
        request.Headers.IfNoneMatch.Add(new EntityTagHeaderValue("\"not-the-current-version\""));

        var response = await _client.SendAsync(request);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await response.JsonAsync()).GetProperty("keys").GetArrayLength().ShouldBeGreaterThan(0);
    }

    [Fact]
    public async Task Jwks_ETag_changes_after_key_rotation_and_tokens_from_the_new_key_validate()
    {
        var before = (await _client.GetAsync("/.well-known/jwks.json")).Headers.ETag!;
        var admin = await _client.LoginAsync(AuthApiFactory.AdminEmail, AuthApiFactory.AdminPassword);

        (await _client.PostAsync("/api/v1/admin/keys/rotate", admin.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);

        var after = await _client.GetAsync("/.well-known/jwks.json");
        after.Headers.ETag.ShouldNotBe(before);
        (await after.JsonAsync()).GetProperty("keys").GetArrayLength().ShouldBe(2);

        // The JwtBearer configuration and the introspection validator are cached per key set; both must pick up the new key.
        var fresh = await _client.LoginAsync(AuthApiFactory.AdminEmail, AuthApiFactory.AdminPassword);
        (await _client.GetAsync("/api/v1/users/me", fresh.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await _client.GetAsync("/api/v1/users/me", admin.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }
}
