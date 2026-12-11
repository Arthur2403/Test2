namespace UserManagement.Core;

public interface IUserRepository
{
    Task<int> CreateAsync(User user, CancellationToken ct = default);
    Task<User?> GetByIdAsync(int id, CancellationToken ct = default);
    Task<IReadOnlyList<User>> GetAllAsync(CancellationToken ct = default);
    Task<bool> UpdateAsync(User user, CancellationToken ct = default);
    Task<bool> DeleteAsync(int id, CancellationToken ct = default);
}

public interface IPasswordHasher
{
    string HashPassword(string plainPassword);
    bool VerifyPassword(string plainPassword, string storedHash);
}

public interface IAccessControl
{
    bool CanRead(UserRole actorRole);
    bool CanCreate(UserRole actorRole);
    bool CanUpdate(UserRole actorRole, int actorUserId, int targetUserId);
    bool CanDelete(UserRole actorRole, int actorUserId, int targetUserId);
}