using AuthService.Application.Dtos;
using AuthService.Application.Validation;
using AuthService.UnitTests.Support;

namespace AuthService.UnitTests.Validation;

public class ValidatorTests
{
    [Theory]
    [InlineData("", "Correct-Horse-42", "Email")]
    [InlineData("not-an-email", "Correct-Horse-42", "Email")]
    [InlineData("ok@test.com", "short", "Password")]
    [InlineData("ok@test.com", "Password123!", "Password")]
    public void Register_validation_fails(string email, string password, string property)
    {
        var result = new RegisterRequestValidator(TestPolicies.Default()).Validate(new RegisterRequest(email, password));

        result.IsValid.ShouldBeFalse();
        result.Errors.ShouldContain(e => e.PropertyName == property);
    }

    [Fact]
    public void Register_validation_passes() =>
        new RegisterRequestValidator(TestPolicies.Default()).Validate(new RegisterRequest("ok@test.com", Passwords.Strong)).IsValid.ShouldBeTrue();

    [Fact]
    public void Register_email_over_254_chars_fails() =>
        new RegisterRequestValidator(TestPolicies.Default()).Validate(new RegisterRequest(new string('a', 250) + "@t.com", Passwords.Strong)).IsValid.ShouldBeFalse();

    [Theory]
    [InlineData("123456", null, true)]
    [InlineData(null, "abcde-fghij", true)]
    [InlineData(null, null, false)]
    [InlineData("123456", "abcde-fghij", false)]
    [InlineData("12345a", null, false)]
    public void Mfa_login_needs_exactly_one_factor(string? code, string? recovery, bool valid) =>
        new MfaLoginRequestValidator().Validate(new MfaLoginRequest("challenge", code, recovery)).IsValid.ShouldBe(valid);

    [Theory]
    [InlineData("123456", true)]
    [InlineData("12345", false)]
    [InlineData("", false)]
    public void Mfa_code_is_six_digits(string code, bool valid) =>
        new MfaCodeRequestValidator().Validate(new MfaCodeRequest(code)).IsValid.ShouldBe(valid);

    [Fact]
    public void Change_password_requires_a_different_strong_password()
    {
        var validator = new ChangePasswordRequestValidator(TestPolicies.Default());

        validator.Validate(new ChangePasswordRequest(Passwords.Strong, Passwords.Strong)).IsValid.ShouldBeFalse();
        validator.Validate(new ChangePasswordRequest(Passwords.Strong, "weak")).IsValid.ShouldBeFalse();
        validator.Validate(new ChangePasswordRequest(Passwords.Strong, Passwords.Strong2)).IsValid.ShouldBeTrue();
    }

    [Fact]
    public void Reset_password_validation()
    {
        var validator = new ResetPasswordRequestValidator(TestPolicies.Default());

        validator.Validate(new ResetPasswordRequest("", Passwords.Strong)).IsValid.ShouldBeFalse();
        validator.Validate(new ResetPasswordRequest(new string('x', 600), Passwords.Strong)).IsValid.ShouldBeFalse();
        validator.Validate(new ResetPasswordRequest("token", Passwords.Strong)).IsValid.ShouldBeTrue();
    }

    [Theory]
    [InlineData("Orders", new[] { "orders:read" }, true)]
    [InlineData("", new[] { "orders:read" }, false)]
    [InlineData("Orders", new string[0], false)]
    [InlineData("Orders", new[] { "bad scope!" }, false)]
    public void Create_client_validation(string name, string[] scopes, bool valid) =>
        new CreateClientRequestValidator().Validate(new CreateClientRequest(name, scopes)).IsValid.ShouldBe(valid);

    [Fact]
    public void Simple_token_validators()
    {
        new RefreshRequestValidator().Validate(new RefreshRequest("")).IsValid.ShouldBeFalse();
        new RefreshRequestValidator().Validate(new RefreshRequest("abc")).IsValid.ShouldBeTrue();
        new VerifyEmailRequestValidator().Validate(new VerifyEmailRequest("")).IsValid.ShouldBeFalse();
        new ExternalExchangeRequestValidator().Validate(new ExternalExchangeRequest("code")).IsValid.ShouldBeTrue();
        new EmailOnlyRequestValidator().Validate(new EmailOnlyRequest("nope")).IsValid.ShouldBeFalse();
        new LoginRequestValidator().Validate(new LoginRequest("", "")).Errors.Count.ShouldBe(2);
        new AssignRoleRequestValidator().Validate(new AssignRoleRequest("Admin")).IsValid.ShouldBeTrue();
        new LogoutRequestValidator().Validate(new LogoutRequest(null)).IsValid.ShouldBeTrue();
    }
}
