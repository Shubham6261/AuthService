using AuthService.Application.Dtos;
using AuthService.Application.Security;
using FluentValidation;

namespace AuthService.Application.Validation;

internal static class RuleExtensions
{
    public static IRuleBuilderOptions<T, string> ValidEmail<T>(this IRuleBuilder<T, string> rule) =>
        rule.NotEmpty().MaximumLength(254).EmailAddress();

    public static IRuleBuilderOptions<T, string> ValidOpaqueToken<T>(this IRuleBuilder<T, string> rule) =>
        rule.NotEmpty().MaximumLength(512);

    public static IRuleBuilderOptionsConditions<T, string> StrongPassword<T>(this IRuleBuilder<T, string> rule, IPasswordPolicy policy, Func<T, string?> email) =>
        rule.Custom((password, context) =>
        {
            foreach (var problem in policy.Validate(password, email(context.InstanceToValidate)))
            {
                context.AddFailure(problem);
            }
        });
}

public sealed class RegisterRequestValidator : AbstractValidator<RegisterRequest>
{
    public RegisterRequestValidator(IPasswordPolicy policy)
    {
        RuleFor(x => x.Email).ValidEmail();
        RuleFor(x => x.Password).StrongPassword(policy, x => x.Email);
    }
}

public sealed class LoginRequestValidator : AbstractValidator<LoginRequest>
{
    public LoginRequestValidator()
    {
        RuleFor(x => x.Email).NotEmpty().MaximumLength(254);
        RuleFor(x => x.Password).NotEmpty().MaximumLength(1024);
    }
}

public sealed class MfaLoginRequestValidator : AbstractValidator<MfaLoginRequest>
{
    public MfaLoginRequestValidator()
    {
        RuleFor(x => x.MfaToken).ValidOpaqueToken();
        RuleFor(x => x).Must(x => !string.IsNullOrWhiteSpace(x.Code) ^ !string.IsNullOrWhiteSpace(x.RecoveryCode))
            .WithName("code")
            .WithMessage("Provide either 'code' (from the authenticator app) or 'recoveryCode', not both.");
        RuleFor(x => x.Code).Matches("^[0-9]{6}$").When(x => !string.IsNullOrWhiteSpace(x.Code)).WithMessage("Code must be 6 digits.");
        RuleFor(x => x.RecoveryCode).MaximumLength(32);
    }
}

public sealed class RefreshRequestValidator : AbstractValidator<RefreshRequest>
{
    public RefreshRequestValidator() => RuleFor(x => x.RefreshToken).ValidOpaqueToken();
}

public sealed class LogoutRequestValidator : AbstractValidator<LogoutRequest>
{
    public LogoutRequestValidator() => RuleFor(x => x.RefreshToken).MaximumLength(512);
}

public sealed class VerifyEmailRequestValidator : AbstractValidator<VerifyEmailRequest>
{
    public VerifyEmailRequestValidator() => RuleFor(x => x.Token).ValidOpaqueToken();
}

public sealed class EmailOnlyRequestValidator : AbstractValidator<EmailOnlyRequest>
{
    public EmailOnlyRequestValidator() => RuleFor(x => x.Email).ValidEmail();
}

public sealed class ResetPasswordRequestValidator : AbstractValidator<ResetPasswordRequest>
{
    public ResetPasswordRequestValidator(IPasswordPolicy policy)
    {
        RuleFor(x => x.Token).ValidOpaqueToken();

        // The email is checked again in the service once the user is known.
        RuleFor(x => x.NewPassword).StrongPassword(policy, _ => null);
    }
}

public sealed class ChangePasswordRequestValidator : AbstractValidator<ChangePasswordRequest>
{
    public ChangePasswordRequestValidator(IPasswordPolicy policy)
    {
        RuleFor(x => x.CurrentPassword).NotEmpty().MaximumLength(1024);
        RuleFor(x => x.NewPassword).StrongPassword(policy, _ => null);
        RuleFor(x => x.NewPassword).NotEqual(x => x.CurrentPassword).WithMessage("The new password must be different from the current password.");
    }
}

public sealed class MfaCodeRequestValidator : AbstractValidator<MfaCodeRequest>
{
    public MfaCodeRequestValidator() => RuleFor(x => x.Code).NotEmpty().Matches("^[0-9]{6}$").WithMessage("Code must be 6 digits.");
}

public sealed class AssignRoleRequestValidator : AbstractValidator<AssignRoleRequest>
{
    public AssignRoleRequestValidator() => RuleFor(x => x.Role).NotEmpty().MaximumLength(64);
}

public sealed class CreateClientRequestValidator : AbstractValidator<CreateClientRequest>
{
    public CreateClientRequestValidator()
    {
        RuleFor(x => x.Name).NotEmpty().MaximumLength(100);
        RuleFor(x => x.Scopes).NotNull().Must(s => s is { Count: > 0 and <= 20 }).WithMessage("Provide between 1 and 20 scopes.");
        RuleForEach(x => x.Scopes).NotEmpty().MaximumLength(64).Matches("^[A-Za-z0-9:._-]+$").WithMessage("Scopes may only contain letters, digits and : . _ -");
    }
}

public sealed class ExternalExchangeRequestValidator : AbstractValidator<ExternalExchangeRequest>
{
    public ExternalExchangeRequestValidator() => RuleFor(x => x.Code).ValidOpaqueToken();
}
