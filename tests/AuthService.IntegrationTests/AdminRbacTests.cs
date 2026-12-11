using System.Net;
using System.Net.Http.Json;
using AuthService.Application.Dtos;
using AuthService.IntegrationTests.Infrastructure;
using Microsoft.IdentityModel.JsonWebTokens;

namespace AuthService.IntegrationTests;

public class AdminRbacTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private Task<TokenResponse> AdminAsync() => _client.LoginAsync(AuthApiFactory.AdminEmail, AuthApiFactory.AdminPassword);

    private async Task<Guid> UserIdAsync(string accessToken) =>
        (await (await _client.GetAsync("/api/v1/users/me", accessToken)).Content.ReadFromJsonAsync<UserProfileResponse>())!.Id;

    [Fact]
    public async Task Seeded_admin_has_admin_role_and_permissions()
    {
        var admin = await AdminAsync();
        var jwt = new JsonWebToken(admin.AccessToken);

        jwt.Claims.Where(c => c.Type == "role").Select(c => c.Value).ShouldBe(["Admin", "User"], ignoreOrder: true);
        jwt.Claims.Where(c => c.Type == "permission").Select(c => c.Value).ShouldContain("users:read");
    }

    [Theory]
    [InlineData("GET", "/api/v1/admin/users")]
    [InlineData("GET", "/api/v1/admin/audit-logs")]
    [InlineData("POST", "/api/v1/admin/keys/rotate")]
    public async Task Normal_user_gets_403_admin_gets_200(string method, string url)
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var user = await _client.LoginAsync(email);
        var admin = await AdminAsync();

        var asUser = await _client.SendAsync(new HttpRequestMessage(new HttpMethod(method), url).WithBearer(user.AccessToken));
        var asAdmin = await _client.SendAsync(new HttpRequestMessage(new HttpMethod(method), url).WithBearer(admin.AccessToken));
        var anonymous = await _client.SendAsync(new HttpRequestMessage(new HttpMethod(method), url));

        asUser.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        asAdmin.StatusCode.ShouldBe(HttpStatusCode.OK);
        anonymous.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task List_users_supports_search_and_paging()
    {
        var email = await _client.RegisterVerifiedAsync(factory, ApiTestExtensions.UniqueEmail("findme"));
        var admin = await AdminAsync();

        var response = await _client.GetAsync($"/api/v1/admin/users?search={Uri.EscapeDataString(email[..20])}&pageSize=5", admin.AccessToken);

        var page = (await response.Content.ReadFromJsonAsync<PagedResponse<UserSummaryResponse>>())!;
        page.Total.ShouldBe(1);
        page.Items.Single().Email.ShouldBe(email);
        page.PageSize.ShouldBe(5);
    }

    [Fact]
    public async Task Assigning_a_role_grants_access_after_next_login_and_removing_it_revokes_tokens()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var user = await _client.LoginAsync(email);
        var userId = await UserIdAsync(user.AccessToken);
        var admin = await AdminAsync();

        (await _client.PostAsync($"/api/v1/admin/users/{userId}/roles", admin.AccessToken, new { role = "Admin" })).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        var promoted = await _client.LoginAsync(email);
        (await _client.GetAsync("/api/v1/admin/users", promoted.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);

        (await _client.DeleteAsync($"/api/v1/admin/users/{userId}/roles/Admin", admin.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await _client.GetAsync("/api/v1/admin/users", promoted.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var demoted = await _client.LoginAsync(email);
        (await _client.GetAsync("/api/v1/admin/users", demoted.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Unknown_user_or_role_returns_404()
    {
        var admin = await AdminAsync();

        (await _client.PostAsync($"/api/v1/admin/users/{Guid.NewGuid()}/roles", admin.AccessToken, new { role = "Admin" })).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        var adminId = await UserIdAsync(admin.AccessToken);
        (await _client.PostAsync($"/api/v1/admin/users/{adminId}/roles", admin.AccessToken, new { role = "Wizard" })).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Admin_cannot_lock_themselves()
    {
        var admin = await AdminAsync();
        var adminId = await UserIdAsync(admin.AccessToken);

        (await _client.PostAsync($"/api/v1/admin/users/{adminId}/lock", admin.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await _client.DeleteAsync($"/api/v1/admin/users/{adminId}/roles/Admin", admin.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task Locking_a_user_kills_their_tokens_and_blocks_login_until_unlocked()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var user = await _client.LoginAsync(email);
        var userId = await UserIdAsync(user.AccessToken);
        var admin = await AdminAsync();

        (await _client.PostAsync($"/api/v1/admin/users/{userId}/lock", admin.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await _client.GetAsync("/api/v1/users/me", user.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.RefreshAsync(user.RefreshToken!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = Passwords.Strong })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        (await _client.PostAsync($"/api/v1/admin/users/{userId}/unlock", admin.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        await _client.LoginAsync(email);
    }

    [Fact]
    public async Task Audit_log_records_security_events()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var user = await _client.LoginAsync(email);
        var userId = await UserIdAsync(user.AccessToken);
        await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Wrong-Password-1" });
        var admin = await AdminAsync();

        var logs = (await (await _client.GetAsync($"/api/v1/admin/audit-logs?userId={userId}", admin.AccessToken)).Content.ReadFromJsonAsync<PagedResponse<AuditLogResponse>>())!;

        logs.Items.Select(l => l.EventType).ShouldBe(
            ["login.failed", "login.succeeded", "user.email_verified", "user.registered"], ignoreOrder: true);
    }

    [Fact]
    public async Task Key_rotation_publishes_both_keys_and_old_tokens_keep_working()
    {
        var admin = await AdminAsync();
        var oldKid = new JsonWebToken(admin.AccessToken).Kid;

        var rotate = await _client.PostAsync("/api/v1/admin/keys/rotate", admin.AccessToken);
        var newKid = (await rotate.Content.ReadFromJsonAsync<KeyRotationResponse>())!.ActiveKeyId;

        var jwks = await (await _client.GetAsync("/.well-known/jwks.json")).JsonAsync();
        var kids = jwks.GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kid").GetString()).ToList();
        kids.ShouldContain(oldKid);
        kids[0].ShouldBe(newKid);
        (await _client.GetAsync("/api/v1/users/me", admin.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.OK);
        new JsonWebToken((await AdminAsync()).AccessToken).Kid.ShouldBe(newKid);
    }
}
