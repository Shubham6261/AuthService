using System.Security.Claims;
using AuthService.Application.Abstractions;
using AuthService.Application.Common;
using AuthService.Infrastructure.Tokens;

namespace AuthService.UnitTests.Tokens;

/// <summary>The jti, sid and security-stamp lookups run concurrently (one Redis round trip instead of three).</summary>
public class RevocationCheckerTests
{
    private static readonly Guid UserId = Guid.NewGuid();
    private static readonly Guid SessionId = Guid.NewGuid();

    private static ClaimsPrincipal UserToken(string stamp = "stamp-1") => new(new ClaimsIdentity(
    [
        new Claim(AuthClaims.JwtId, "jti-1"),
        new Claim(AuthClaims.TokenUse, "user"),
        new Claim(AuthClaims.SessionId, SessionId.ToString()),
        new Claim(AuthClaims.Subject, UserId.ToString()),
        new Claim(AuthClaims.SecurityStamp, stamp),
    ]));

    [Fact]
    public async Task All_three_lookups_are_started_before_any_of_them_completes()
    {
        var store = new PendingStore();
        var check = new AccessTokenRevocationChecker(store).IsRevokedAsync(UserToken(), default);

        store.Started.ShouldBe(["jti", "sid", "sst"], ignoreOrder: true);
        check.IsCompleted.ShouldBeFalse();

        store.Complete(jtiRevoked: false, sidRevoked: false, stamp: "stamp-1");
        (await check).ShouldBeFalse();
    }

    [Theory]
    [InlineData(true, false, "stamp-1")]
    [InlineData(false, true, "stamp-1")]
    [InlineData(false, false, "stamp-2")]
    public async Task Any_single_signal_revokes_the_token(bool jtiRevoked, bool sidRevoked, string currentStamp)
    {
        var store = new PendingStore();
        var check = new AccessTokenRevocationChecker(store).IsRevokedAsync(UserToken(), default);
        store.Complete(jtiRevoked, sidRevoked, currentStamp);

        (await check).ShouldBeTrue();
    }

    [Fact]
    public async Task No_published_stamp_means_not_revoked()
    {
        var store = new PendingStore();
        var check = new AccessTokenRevocationChecker(store).IsRevokedAsync(UserToken(), default);
        store.Complete(false, false, stamp: null);

        (await check).ShouldBeFalse();
    }

    [Fact]
    public async Task Client_tokens_only_check_the_jti()
    {
        var store = new PendingStore();
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(AuthClaims.JwtId, "jti-1"), new Claim(AuthClaims.TokenUse, "client")]));

        var check = new AccessTokenRevocationChecker(store).IsRevokedAsync(principal, default);
        store.Started.ShouldBe(["jti"]);
        store.Complete(false, false, null);

        (await check).ShouldBeFalse();
    }

    [Fact]
    public async Task Token_without_jti_is_rejected_without_any_lookup()
    {
        var store = new PendingStore();

        (await new AccessTokenRevocationChecker(store).IsRevokedAsync(new ClaimsPrincipal(new ClaimsIdentity()), default)).ShouldBeTrue();
        store.Started.ShouldBeEmpty();
    }

    /// <summary>Lookups stay pending until the test completes them, like slow network calls.</summary>
    private sealed class PendingStore : ITokenRevocationStore
    {
        private readonly TaskCompletionSource<bool> _jti = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _sid = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<string?> _stamp = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public List<string> Started { get; } = [];

        public void Complete(bool jtiRevoked, bool sidRevoked, string? stamp)
        {
            _jti.TrySetResult(jtiRevoked);
            _sid.TrySetResult(sidRevoked);
            _stamp.TrySetResult(stamp);
        }

        public Task<bool> IsAccessTokenRevokedAsync(string jwtId, CancellationToken ct)
        {
            Started.Add("jti");
            return _jti.Task;
        }

        public Task<bool> IsSessionRevokedAsync(Guid sessionId, CancellationToken ct)
        {
            Started.Add("sid");
            return _sid.Task;
        }

        public Task<string?> GetSecurityStampAsync(Guid userId, CancellationToken ct)
        {
            Started.Add("sst");
            return _stamp.Task;
        }

        public Task RevokeAccessTokenAsync(string jwtId, DateTime expiresAtUtc, CancellationToken ct) => throw new NotSupportedException();
        public Task RevokeSessionAsync(Guid sessionId, CancellationToken ct) => throw new NotSupportedException();
        public Task PublishSecurityStampAsync(Guid userId, string securityStamp, CancellationToken ct) => throw new NotSupportedException();
    }
}
