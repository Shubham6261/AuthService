using AuthService.Application.Options;
using AuthService.Infrastructure.Security;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using OtpNet;

namespace AuthService.UnitTests.Security;

public class TotpServiceTests
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));
    private readonly TotpService _service;
    private readonly string _secret;

    public TotpServiceTests()
    {
        _service = new TotpService(_time, Options.Create(new AccountOptions { MfaIssuer = "Auth Svc" }));
        _secret = _service.GenerateSecret();
    }

    private string CodeAt(DateTime utc) => new Totp(Base32Encoding.ToBytes(_secret)).ComputeTotp(utc);

    [Fact]
    public void Generates_a_160_bit_base32_secret()
    {
        Base32Encoding.ToBytes(_secret).Length.ShouldBe(20);
        _service.GenerateSecret().ShouldNotBe(_secret);
    }

    [Fact]
    public void Accepts_the_current_code_and_reports_the_time_step()
    {
        var now = _time.GetUtcNow().UtcDateTime;

        _service.VerifyCode(_secret, CodeAt(now), out var step).ShouldBeTrue();

        step.ShouldBe(new DateTimeOffset(now).ToUnixTimeSeconds() / 30);
    }

    [Fact]
    public void Accepts_one_step_of_clock_drift()
    {
        var now = _time.GetUtcNow().UtcDateTime;
        _service.VerifyCode(_secret, CodeAt(now.AddSeconds(-30)), out _).ShouldBeTrue();
        _service.VerifyCode(_secret, CodeAt(now.AddSeconds(30)), out _).ShouldBeTrue();
    }

    [Fact]
    public void Rejects_old_codes()
    {
        var old = CodeAt(_time.GetUtcNow().UtcDateTime);
        _time.Advance(TimeSpan.FromSeconds(90));

        _service.VerifyCode(_secret, old, out _).ShouldBeFalse();
    }

    [Theory]
    [InlineData("")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("abcdef")]
    public void Rejects_malformed_codes(string code) => _service.VerifyCode(_secret, code, out _).ShouldBeFalse();

    [Fact]
    public void Rejects_a_code_for_another_secret()
    {
        var otherSecret = _service.GenerateSecret();
        var code = new Totp(Base32Encoding.ToBytes(otherSecret)).ComputeTotp(_time.GetUtcNow().UtcDateTime);
        if (code == CodeAt(_time.GetUtcNow().UtcDateTime))
        {
            return; // 1 in a million collision
        }

        _service.VerifyCode(_secret, code, out _).ShouldBeFalse();
    }

    [Fact]
    public void Builds_an_otpauth_uri()
    {
        var uri = _service.BuildProvisioningUri("ABC234", "user@test.com");

        uri.ShouldBe("otpauth://totp/Auth%20Svc:user%40test.com?secret=ABC234&issuer=Auth%20Svc&algorithm=SHA1&digits=6&period=30");
    }
}
