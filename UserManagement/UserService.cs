using System.Net.Mail;

namespace UserManagement.Core;

public sealed class UserService
{
    private readonly IUserRepository _repository;
    private readonly IPasswordHasher _passwordHasher;
    private readonly IAccessControl _accessControl;

    public UserService(
        IUserRepository repository,
        IPasswordHasher passwordHasher,
        IAccessControl accessControl)
    {
        _repository = repository;
        _passwordHasher = passwordHasher;
        _accessControl = accessControl;
    }

    public async Task<UserResponse> CreateUserAsync(
        int actorUserId,
        UserRole actorRole,
        string email,
        string fullName,
        string plainPassword,
        UserRole assignedRole = UserRole.Reader,
        CancellationToken ct = default)
    {
        if (!_accessControl.CanCreate(actorRole))
        {
            throw new UnauthorizedAccessException("Current role is not allowed to create users.");
        }

        ValidateEmail(email);
        ValidateFullName(fullName);
        ValidatePassword(plainPassword);

        var passwordHash = _passwordHasher.HashPassword(plainPassword);
        if (string.IsNullOrWhiteSpace(passwordHash) || passwordHash == plainPassword)
        {
            throw new InvalidOperationException("Password was not properly hashed.");
        }

        var user = new User
        {
            Email = email.Trim(),
            FullName = fullName.Trim(),
            PasswordHash = passwordHash,
            Role = assignedRole
        };

        var createdId = await _repository.CreateAsync(user, ct);
        if (createdId <= 0)
        {
            throw new InvalidOperationException("Repository returned invalid created user id.");
        }

        user.Id = createdId;
        return ToValidResponse(user);
    }

    public async Task<UserResponse?> GetUserByIdAsync(
        UserRole actorRole,
        int id,
        CancellationToken ct = default)
    {
        if (!_accessControl.CanRead(actorRole))
        {
            throw new UnauthorizedAccessException("Current role is not allowed to read users.");
        }

        if (id <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(id), "User id must be greater than zero.");
        }

        var user = await _repository.GetByIdAsync(id, ct);
        return user is null ? null : ToValidResponse(user);
    }

    public async Task<IReadOnlyList<UserResponse>> GetAllUsersAsync(
        UserRole actorRole,
        CancellationToken ct = default)
    {
        if (!_accessControl.CanRead(actorRole))
        {
            throw new UnauthorizedAccessException("Current role is not allowed to list users.");
        }

        var users = await _repository.GetAllAsync(ct);
        return users.Select(ToValidResponse).ToList();
    }

    public async Task<bool> UpdateUserAsync(
        int actorUserId,
        UserRole actorRole,
        int targetUserId,
        string email,
        string fullName,
        UserRole role,
        string? newPlainPassword = null,
        CancellationToken ct = default)
    {
        if (targetUserId <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(targetUserId), "Target user id must be greater than zero.");
        }

        if (!_accessControl.CanUpdate(actorRole, actorUserId, targetUserId))
        {
            throw new UnauthorizedAccessException("Current role is not allowed to update this user.");
        }

        ValidateEmail(email);
        ValidateFullName(fullName);

        var existing = await _repository.GetByIdAsync(targetUserId, ct);
        if (existing is null)
        {
            return false;
        }

        var updatedHash = existing.PasswordHash;
        if (!string.IsNullOrWhiteSpace(newPlainPassword))
        {
            ValidatePassword(newPlainPassword);
            updatedHash = _passwordHasher.HashPassword(newPlainPassword);
        }

        var updatedUser = new User
        {
            Id = existing.Id,
            Email = email.Trim(),
            FullName = fullName.Trim(),
            PasswordHash = updatedHash,
            Role = role
        };

        return await _repository.UpdateAsync(updatedUser, ct);
    }

    public async Task<bool> DeleteUserAsync(
        int actorUserId,
        UserRole actorRole,
        int targetUserId,
        CancellationToken ct = default)
    {
        if (targetUserId <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(targetUserId), "Target user id must be greater than zero.");
        }

        if (!_accessControl.CanDelete(actorRole, actorUserId, targetUserId))
        {
            throw new UnauthorizedAccessException("Current role is not allowed to delete this user.");
        }

        return await _repository.DeleteAsync(targetUserId, ct);
    }

    private static void ValidateEmail(string email)
    {
        if (string.IsNullOrWhiteSpace(email))
        {
            throw new ArgumentException("Email is required.", nameof(email));
        }

        try
        {
            _ = new MailAddress(email.Trim());
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("Invalid email format.", nameof(email), ex);
        }
    }

    private static void ValidateFullName(string fullName)
    {
        if (string.IsNullOrWhiteSpace(fullName) || fullName.Trim().Length < 2)
        {
            throw new ArgumentException("Full name must contain at least 2 characters.", nameof(fullName));
        }
    }

    private static void ValidatePassword(string password)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < 6)
        {
            throw new ArgumentException("Password must be at least 6 characters long.", nameof(password));
        }
    }

    private static UserResponse ToValidResponse(User user)
    {
        if (user.Id <= 0)
        {
            throw new InvalidOperationException("Output user has invalid Id.");
        }

        if (string.IsNullOrWhiteSpace(user.Email) || string.IsNullOrWhiteSpace(user.FullName))
        {
            throw new InvalidOperationException("Output user is missing required fields.");
        }

        return new UserResponse(user.Id, user.Email, user.FullName, user.Role);
    }
}