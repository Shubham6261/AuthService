using System.Net;
using System.Net.Http.Json;
using AuthService.Application.Dtos;
using AuthService.IntegrationTests.Infrastructure;
using Microsoft.IdentityModel.JsonWebTokens;

namespace AuthService.IntegrationTests;

public class MfaTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private readonly HttpClient _client = factory.CreateClient();

    private string Code(string secret) => ApiTestExtensions.Totp(secret, factory.Time.GetUtcNow());

    private async Task<(string Email, string Secret, IReadOnlyList<string> RecoveryCodes, TokenResponse Session)> EnrollAsync()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var session = await _client.LoginAsync(email);

        var enroll = await _client.PostAsync("/api/v1/mfa/enroll", session.AccessToken);
        enroll.StatusCode.ShouldBe(HttpStatusCode.OK);
        var enrollment = (await enroll.Content.ReadFromJsonAsync<MfaEnrollmentResponse>())!;
        enrollment.OtpAuthUri.ShouldContain("secret=" + enrollment.Secret);

        var verify = await _client.PostAsync("/api/v1/mfa/enroll/verify", session.AccessToken, new { code = Code(enrollment.Secret) });
        verify.StatusCode.ShouldBe(HttpStatusCode.OK);
        var codes = (await verify.Content.ReadFromJsonAsync<RecoveryCodesResponse>())!;

        factory.Time.Advance(TimeSpan.FromSeconds(30));
        return (email, enrollment.Secret, codes.RecoveryCodes, session);
    }

    private async Task<string> StartLoginAsync(string email)
    {
        var response = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = Passwords.Strong });
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var challenge = (await response.Content.ReadFromJsonAsync<MfaChallengeResponse>())!;
        challenge.MfaRequired.ShouldBeTrue();
        return challenge.MfaToken;
    }

    [Fact]
    public async Task Enroll_then_login_requires_and_accepts_a_totp_code()
    {
        var (email, secret, codes, _) = await EnrollAsync();
        codes.Count.ShouldBe(10);

        var mfaToken = await StartLoginAsync(email);
        var wrong = await _client.PostAsJsonAsync("/api/v1/auth/login/mfa", new { mfaToken, code = "000000" });
        wrong.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        var ok = await _client.PostAsJsonAsync("/api/v1/auth/login/mfa", new { mfaToken, code = Code(secret) });
        ok.StatusCode.ShouldBe(HttpStatusCode.OK);
        var tokens = (await ok.Content.ReadFromJsonAsync<TokenResponse>())!;
        new JsonWebToken(tokens.AccessToken).GetClaim("amr").Value.ShouldBe("mfa");

        var me = await (await _client.GetAsync("/api/v1/users/me", tokens.AccessToken)).Content.ReadFromJsonAsync<UserProfileResponse>();
        me!.MfaEnabled.ShouldBeTrue();
    }

    [Fact]
    public async Task Recovery_code_signs_in_once()
    {
        var (email, _, codes, _) = await EnrollAsync();

        var first = await _client.PostAsJsonAsync("/api/v1/auth/login/mfa", new { mfaToken = await StartLoginAsync(email), recoveryCode = codes[3] });
        first.StatusCode.ShouldBe(HttpStatusCode.OK);

        var again = await _client.PostAsJsonAsync("/api/v1/auth/login/mfa", new { mfaToken = await StartLoginAsync(email), recoveryCode = codes[3] });
        again.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Enrolling_twice_conflicts_and_bad_verify_code_fails()
    {
        var email = await _client.RegisterVerifiedAsync(factory);
        var session = await _client.LoginAsync(email);
        await _client.PostAsync("/api/v1/mfa/enroll", session.AccessToken);

        (await _client.PostAsync("/api/v1/mfa/enroll/verify", session.AccessToken, new { code = "000000" })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        var (_, _, _, enrolledSession) = await EnrollAsync();
        (await _client.PostAsync("/api/v1/mfa/enroll", enrolledSession.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task Regenerate_and_disable()
    {
        var (email, secret, oldCodes, session) = await EnrollAsync();

        var regen = await _client.PostAsync("/api/v1/mfa/recovery-codes", session.AccessToken, new { code = Code(secret) });
        regen.StatusCode.ShouldBe(HttpStatusCode.OK);
        var newCodes = (await regen.Content.ReadFromJsonAsync<RecoveryCodesResponse>())!.RecoveryCodes;
        newCodes.ShouldNotContain(oldCodes[0]);
        factory.Time.Advance(TimeSpan.FromSeconds(30));

        (await _client.PostAsync("/api/v1/mfa/disable", session.AccessToken, new { code = "000000" })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _client.PostAsync("/api/v1/mfa/disable", session.AccessToken, new { code = Code(secret) })).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        // Password alone is enough again.
        await _client.LoginAsync(email);
    }

    [Fact]
    public async Task Invalid_mfa_token_is_rejected()
    {
        var response = await _client.PostAsJsonAsync("/api/v1/auth/login/mfa", new { mfaToken = "made-up", code = "123456" });
        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await response.JsonAsync()).GetProperty("code").GetString().ShouldBe("mfa.invalid_challenge");
    }

    [Fact]
    public async Task Guessing_the_code_to_disable_mfa_locks_the_account_with_403()
    {
        var (_, secret, _, session) = await EnrollAsync();

        // Lockout:MaxFailedAttempts is 3 in the test factory.
        for (var i = 0; i < 2; i++)
        {
            (await _client.PostAsync("/api/v1/mfa/disable", session.AccessToken, new { code = "000000" })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }

        var locked = await _client.PostAsync("/api/v1/mfa/disable", session.AccessToken, new { code = "000000" });
        locked.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await locked.JsonAsync()).GetProperty("code").GetString().ShouldBe("mfa.locked");

        // The right code does not help while the lockout lasts.
        (await _client.PostAsync("/api/v1/mfa/disable", session.AccessToken, new { code = Code(secret) })).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }
}
