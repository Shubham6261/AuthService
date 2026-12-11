namespace AuthService.Domain.Users;

/// <summary>A named group of permissions, for example "Admin" or "User".</summary>
public sealed class Role
{
    private readonly List<RolePermission> _permissions = [];

    private Role()
    {
        Name = string.Empty;
        NormalizedName = string.Empty;
    }

    public Role(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        Id = Guid.CreateVersion7();
        Name = name.Trim();
        NormalizedName = Normalize(name);
    }

    public Guid Id { get; private set; }
    public string Name { get; private set; }
    public string NormalizedName { get; private set; }
    public IReadOnlyCollection<RolePermission> Permissions => _permissions;

    public static string Normalize(string name) => name.Trim().ToUpperInvariant();

    public void GrantPermission(string permission)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(permission);
        if (_permissions.Any(p => p.Permission == permission))
        {
            return;
        }

        _permissions.Add(new RolePermission(Id, permission));
    }
}

public sealed class RolePermission
{
    private RolePermission()
    {
        Permission = string.Empty;
    }

    public RolePermission(Guid roleId, string permission)
    {
        RoleId = roleId;
        Permission = permission;
    }

    public Guid RoleId { get; private set; }
    public string Permission { get; private set; }
}

public sealed class UserRole
{
    private UserRole()
    {
    }

    internal UserRole(User user, Role role)
    {
        UserId = user.Id;
        RoleId = role.Id;
        Role = role;
    }

    public Guid UserId { get; private set; }
    public Guid RoleId { get; private set; }
    public Role? Role { get; private set; }
}
