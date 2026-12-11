namespace AuthService.Application.Dtos;

public sealed record RegisterRequest(string Email, string Password);

public sealed record LoginRequest(string Email, string Password);

public sealed record MfaLoginRequest(string MfaToken, string? Code, string? RecoveryCode);

public sealed record RefreshRequest(string RefreshToken);

public sealed record LogoutRequest(string? RefreshToken);

public sealed record VerifyEmailRequest(string Token);

public sealed record EmailOnlyRequest(string Email);

public sealed record ResetPasswordRequest(string Token, string NewPassword);

public sealed record ChangePasswordRequest(string CurrentPassword, string NewPassword);

public sealed record MfaCodeRequest(string Code);

public sealed record AssignRoleRequest(string Role);

public sealed record CreateClientRequest(string Name, IReadOnlyList<string> Scopes);

public sealed record ExternalExchangeRequest(string Code);

/// <summary>Claims taken from an external provider after a successful OAuth callback.</summary>
public sealed record ExternalLoginInfo(string Provider, string ProviderKey, string? Email, bool EmailVerified);
