using AuthService.Application.Security;

namespace AuthService.UnitTests.Security;

public class SecureTokenTests
{
    [Fact]
    public void Generated_tokens_are_random_and_url_safe()
    {
        var tokens = Enumerable.Range(0, 200).Select(_ => SecureToken.Generate()).ToList();

        tokens.Distinct().Count().ShouldBe(200);
        tokens.ShouldAllBe(t => t.Length == 43 && t.All(c => char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_'));
    }

    [Fact]
    public void Rejects_weak_lengths() => Should.Throw<ArgumentOutOfRangeException>(() => SecureToken.Generate(8));

    [Fact]
    public void Hash_is_deterministic_sha256_hex()
    {
        var hash = SecureToken.Hash("abc");

        hash.ShouldBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        SecureToken.Hash("abc").ShouldBe(hash);
        SecureToken.Hash("abd").ShouldNotBe(hash);
    }

    [Fact]
    public void Hash_never_equals_the_raw_token()
    {
        var raw = SecureToken.Generate();
        SecureToken.Hash(raw).ShouldNotContain(raw);
    }

    [Fact]
    public void Fixed_time_equals()
    {
        SecureToken.FixedTimeEquals("abc", "abc").ShouldBeTrue();
        SecureToken.FixedTimeEquals("abc", "abd").ShouldBeFalse();
        SecureToken.FixedTimeEquals("abc", "abcd").ShouldBeFalse();
    }

    [Fact]
    public void Recovery_codes_have_expected_format_and_normalize()
    {
        var codes = RecoveryCodes.Generate(10);

        codes.Count.ShouldBe(10);
        codes.Distinct().Count().ShouldBe(10);
        codes.ShouldAllBe(c => c.Length == 11 && c[5] == '-');
        var code = codes[0];
        RecoveryCodes.Hash(code.ToUpperInvariant().Replace("-", " ", StringComparison.Ordinal)).ShouldBe(RecoveryCodes.Hash(code));
    }
}
