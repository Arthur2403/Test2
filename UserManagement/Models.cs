namespace UserManagement;

public enum UserRole
{
    Reader = 0,
    Editor = 1,
    Admin = 2
}

public sealed class User
{
    public int Id { get; set; }
    public string Email { get; set; } = string.Empty;
    public string FullName { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public UserRole Role { get; set; } = UserRole.Reader;
}

public sealed record UserResponse(int Id, string Email, string FullName, UserRole Role);