using AuthService.Application.Options;
using AuthService.Application.Security;
using AuthService.UnitTests.Support;
using Microsoft.Extensions.Options;

namespace AuthService.UnitTests.Security;

public class PasswordPolicyTests
{
    private readonly IPasswordPolicy _policy = TestPolicies.Default();

    [Theory]
    [InlineData("Correct-Horse-42-Battery")]
    [InlineData("Tr0ub4dor&3xtra")]
    [InlineData("Ünïcødé-Pässwörd-9")]
    public void Accepts_strong_passwords(string password) => _policy.Validate(password).ShouldBeEmpty();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Requires_a_password(string? password) => _policy.Validate(password).ShouldContain("Password is required.");

    [Fact]
    public void Rejects_short_passwords() =>
        _policy.Validate("Ab1!xyz").ShouldContain(p => p.Contains("at least 10", StringComparison.Ordinal));

    [Fact]
    public void Rejects_too_long_passwords() =>
        _policy.Validate("Aa1!" + new string('x', 200)).ShouldContain(p => p.Contains("at most 128", StringComparison.Ordinal));

    [Theory]
    [InlineData("alllowercase-1!", "uppercase")]
    [InlineData("ALLUPPERCASE-1!", "lowercase")]
    [InlineData("NoDigitsHere-!!", "digit")]
    [InlineData("NoSymbols12345a", "symbol")]
    public void Enforces_character_classes(string password, string expected) =>
        _policy.Validate(password).ShouldContain(p => p.Contains(expected, StringComparison.Ordinal));

    [Theory]
    [InlineData("password123")]
    [InlineData("Password123!")]
    [InlineData("P@ssw0rd")]
    [InlineData("Qwerty@123")]
    [InlineData("Welcome@123")]
    [InlineData("Admin@123")]
    [InlineData("Iloveyou2024!!")]
    public void Rejects_common_and_breached_passwords(string password) =>
        _policy.Validate(password).ShouldContain(p => p.Contains("too common", StringComparison.Ordinal));

    [Fact]
    public void Rejects_password_containing_the_email() =>
        _policy.Validate("Shubham-Secure-99", "shubham@example.com").ShouldContain(p => p.Contains("email", StringComparison.Ordinal));

    [Fact]
    public void Character_class_rules_are_configurable()
    {
        var relaxed = new PasswordPolicy(Options.Create(new PasswordPolicyOptions
        {
            MinLength = 12,
            RequireDigit = false,
            RequireNonAlphanumeric = false,
            RequireUppercase = false,
        }));

        relaxed.Validate("correct horse battery staple").ShouldBeEmpty();
        relaxed.Validate("shortpass").ShouldNotBeEmpty();
    }

    [Fact]
    public void Built_in_common_password_list_is_loaded() => PasswordPolicy.CommonPasswordCount.ShouldBeGreaterThan(100);
}
