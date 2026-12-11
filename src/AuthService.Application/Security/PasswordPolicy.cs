using System.Reflection;
using AuthService.Application.Options;
using Microsoft.Extensions.Options;

namespace AuthService.Application.Security;

public interface IPasswordPolicy
{
    /// <summary>Returns the list of rule violations; empty means the password is acceptable.</summary>
    IReadOnlyList<string> Validate(string? password, string? email = null);
}

/// <summary>
/// Length + character classes + a built-in list of common/breached passwords.
/// NIST SP 800-63B says the length and the breached-password check matter most, so both are always on;
/// character classes are configurable.
/// </summary>
public sealed class PasswordPolicy : IPasswordPolicy
{
    private static readonly Lazy<HashSet<string>> CommonPasswords = new(LoadCommonPasswords);
    private readonly PasswordPolicyOptions _options;

    public PasswordPolicy(IOptions<PasswordPolicyOptions> options) => _options = options.Value;

    public static int CommonPasswordCount => CommonPasswords.Value.Count;

    public IReadOnlyList<string> Validate(string? password, string? email = null)
    {
        var problems = new List<string>();
        if (string.IsNullOrEmpty(password))
        {
            problems.Add("Password is required.");
            return problems;
        }

        if (password.Length < _options.MinLength)
        {
            problems.Add($"Password must be at least {_options.MinLength} characters long.");
        }

        if (password.Length > _options.MaxLength)
        {
            problems.Add($"Password must be at most {_options.MaxLength} characters long.");
        }

        if (_options.RequireUppercase && !password.Any(char.IsUpper))
        {
            problems.Add("Password must contain an uppercase letter.");
        }

        if (_options.RequireLowercase && !password.Any(char.IsLower))
        {
            problems.Add("Password must contain a lowercase letter.");
        }

        if (_options.RequireDigit && !password.Any(char.IsDigit))
        {
            problems.Add("Password must contain a digit.");
        }

        if (_options.RequireNonAlphanumeric && password.All(char.IsLetterOrDigit))
        {
            problems.Add("Password must contain a symbol (for example ! @ # $).");
        }

        if (_options.BlockCommonPasswords && IsCommon(password))
        {
            problems.Add("Password is too common or has appeared in a data breach.");
        }

        if (!string.IsNullOrWhiteSpace(email))
        {
            var localPart = email.Split('@')[0];
            if (localPart.Length >= 3 && password.Contains(localPart, StringComparison.OrdinalIgnoreCase))
            {
                problems.Add("Password must not contain your email address.");
            }
        }

        return problems;
    }

    /// <summary>
    /// Matches the list exactly and also after stripping common decorations
    /// ("Password123!" reduces to "password"), which is how users usually satisfy complexity rules.
    /// </summary>
    internal static bool IsCommon(string password)
    {
        var lower = password.ToLowerInvariant();
        if (CommonPasswords.Value.Contains(lower))
        {
            return true;
        }

        var core = lower.TrimEnd('!', '@', '#', '$', '%', '^', '&', '*', '?', '.', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0');
        return core.Length >= 4 && CommonPasswords.Value.Contains(core);
    }

    private static HashSet<string> LoadCommonPasswords()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var name = assembly.GetManifestResourceNames().Single(n => n.EndsWith("common-passwords.txt", StringComparison.Ordinal));
        using var stream = assembly.GetManifestResourceStream(name)!;
        using var reader = new StreamReader(stream);
        var set = new HashSet<string>(StringComparer.Ordinal);
        while (reader.ReadLine() is { } line)
        {
            var trimmed = line.Trim();
            if (trimmed.Length > 0 && !trimmed.StartsWith('#'))
            {
                set.Add(trimmed.ToLowerInvariant());
            }
        }

        return set;
    }
}
