using AuthService.Application.Security;
using AuthService.Application.Services;
using FluentValidation;
using Microsoft.Extensions.DependencyInjection;

namespace AuthService.Application;

public static class DependencyInjection
{
    public static IServiceCollection AddApplication(this IServiceCollection services)
    {
        services.AddSingleton<IPasswordPolicy, PasswordPolicy>();
        services.AddValidatorsFromAssemblyContaining<PasswordPolicy>(ServiceLifetime.Singleton);

        services.AddScoped<AuditTrail>();
        services.AddScoped<SessionIssuer>();
        services.AddScoped<AuthenticationService>();
        services.AddScoped<AccountService>();
        services.AddScoped<MfaService>();
        services.AddScoped<ExternalLoginService>();
        services.AddScoped<ClientCredentialsService>();
        services.AddScoped<IntrospectionService>();
        services.AddScoped<AdminService>();
        services.AddScoped<UserProfileService>();
        return services;
    }
}
