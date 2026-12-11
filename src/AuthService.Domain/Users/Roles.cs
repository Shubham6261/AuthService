namespace AuthService.Domain.Users;

/// <summary>Built-in role names.</summary>
public static class Roles
{
    public const string Admin = "Admin";
    public const string User = "User";
}

/// <summary>
/// Fine-grained permissions. Roles are a bag of these, and API policies check the permission,
/// not the role name, so new roles can be added without touching code.
/// </summary>
public static class Permissions
{
    public const string UsersRead = "users:read";
    public const string UsersManage = "users:manage";
    public const string RolesAssign = "roles:assign";
    public const string ClientsManage = "clients:manage";
    public const string KeysManage = "keys:manage";
    public const string AuditRead = "audit:read";

    public static readonly IReadOnlyList<string> All =
        [UsersRead, UsersManage, RolesAssign, ClientsManage, KeysManage, AuditRead];
}
