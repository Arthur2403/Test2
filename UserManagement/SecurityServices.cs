using System.Security.Cryptography;
using System.Text;

namespace UserManagement.Core;

public sealed class Sha256PasswordHasher : IPasswordHasher
{
    public string HashPassword(string plainPassword)
    {
        if (string.IsNullOrWhiteSpace(plainPassword))
        {
            throw new ArgumentException("Password must not be empty.", nameof(plainPassword));
        }

        var saltBytes = RandomNumberGenerator.GetBytes(16);
        var saltHex = Convert.ToHexString(saltBytes);
        var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes($"{saltHex}:{plainPassword}"));
        var hashHex = Convert.ToHexString(hashBytes);

        return $"{saltHex}:{hashHex}";
    }

    public bool VerifyPassword(string plainPassword, string storedHash)
    {
        if (string.IsNullOrWhiteSpace(plainPassword) || string.IsNullOrWhiteSpace(storedHash))
        {
            return false;
        }

        var parts = storedHash.Split(':', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 2)
        {
            return false;
        }

        var saltHex = parts[0];
        var expectedHashHex = parts[1];
        var computedBytes = SHA256.HashData(Encoding.UTF8.GetBytes($"{saltHex}:{plainPassword}"));
        var computedHex = Convert.ToHexString(computedBytes);

        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(computedHex),
            Encoding.UTF8.GetBytes(expectedHashHex));
    }
}

public sealed class RoleAccessControl : IAccessControl
{
    public bool CanRead(UserRole actorRole) =>
        actorRole is UserRole.Reader or UserRole.Editor or UserRole.Admin;

    public bool CanCreate(UserRole actorRole) =>
        actorRole is UserRole.Editor or UserRole.Admin;

    public bool CanUpdate(UserRole actorRole, int actorUserId, int targetUserId) =>
        actorRole == UserRole.Admin || (actorRole == UserRole.Editor && actorUserId == targetUserId);

    public bool CanDelete(UserRole actorRole, int actorUserId, int targetUserId) =>
        actorRole == UserRole.Admin || actorUserId == targetUserId;
}