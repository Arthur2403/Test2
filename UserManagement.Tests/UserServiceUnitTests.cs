using Moq;
using System.Timers;
using UserManagement.Core;
using Xunit;

namespace UserManagement.Tests;

public sealed class UserServiceUnitTests
{
    private readonly Mock<IUserRepository> _repoMock = new();
    private readonly IPasswordHasher _passwordHasher = new Sha256PasswordHasher();
    private readonly IAccessControl _accessControl = new RoleAccessControl();
    private readonly UserService _service;

    public UserServiceUnitTests()
    {
        _service = new UserService(_repoMock.Object, _passwordHasher, _accessControl);
    }

    [Fact]
    public async Task CreateUserAsync_ValidAdminInput_HashesPasswordAndCallsRepository()
    {
        const string plainPassword = "SecretPassword123";
        User? capturedUser = null;

        _repoMock
            .Setup(r => r.CreateAsync(It.IsAny<User>(), It.IsAny<CancellationToken>()))
            .Callback<User, CancellationToken>((u, _) =>
            {
                capturedUser = u;
                u.Id = 42;
            })
            .ReturnsAsync(42);

        var response = await _service.CreateUserAsync(
            actorUserId: 1,
            actorRole: UserRole.Admin,
            email: "bob@example.com",
            fullName: "Bob Marley",
            plainPassword: plainPassword,
            assignedRole: UserRole.Reader);

        Assert.Equal(42, response.Id);
        Assert.Equal("bob@example.com", response.Email);
        Assert.Equal("Bob Marley", response.FullName);
        Assert.Equal(UserRole.Reader, response.Role);

        Assert.NotNull(capturedUser);
        Assert.NotEqual(plainPassword, capturedUser!.PasswordHash);
        Assert.True(_passwordHasher.VerifyPassword(plainPassword, capturedUser.PasswordHash));
        _repoMock.Verify(r => r.CreateAsync(It.IsAny<User>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Theory]
    [InlineData("", "Valid Name", "password123")]
    [InlineData("not-an-email", "Valid Name", "password123")]
    [InlineData("valid@example.com", "A", "password123")]
    [InlineData("valid@example.com", "Valid Name", "123")]
    public async Task CreateUserAsync_InvalidInput_ThrowsArgumentExceptionWithoutCallingRepository(
        string email,
        string fullName,
        string password)
    {
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _service.CreateUserAsync(
                actorUserId: 1,
                actorRole: UserRole.Admin,
                email: email,
                fullName: fullName,
                plainPassword: password));

        _repoMock.Verify(r => r.CreateAsync(It.IsAny<User>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task CreateUserAsync_ReaderRole_ThrowsUnauthorizedAccessException()
    {
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            _service.CreateUserAsync(
                actorUserId: 5,
                actorRole: UserRole.Reader,
                email: "new@example.com",
                fullName: "New User",
                plainPassword: "password123"));

        _repoMock.Verify(r => r.CreateAsync(It.IsAny<User>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task UpdateUserAsync_EditorUpdatingOwnProfile_Succeeds()
    {
        var existingUser = new User
        {
            Id = 10,
            Email = "old@example.com",
            FullName = "Old Name",
            PasswordHash = "SALT:EXISTINGHASH",
            Role = UserRole.Editor
        };

        _repoMock
            .Setup(r => r.GetByIdAsync(10, It.IsAny<CancellationToken>()))
            .ReturnsAsync(existingUser);

        _repoMock
            .Setup(r => r.UpdateAsync(It.IsAny<User>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);

        var updated = await _service.UpdateUserAsync(
            actorUserId: 10,
            actorRole: UserRole.Editor,
            targetUserId: 10,
            email: "new@example.com",
            fullName: "New Name",
            role: UserRole.Editor);

        Assert.True(updated);
        _repoMock.Verify(r => r.UpdateAsync(It.Is<User>(u => u.Email == "new@example.com"), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task UpdateUserAsync_EditorUpdatingAnotherUser_ThrowsUnauthorizedAccessException()
    {
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            _service.UpdateUserAsync(
                actorUserId: 10,
                actorRole: UserRole.Editor,
                targetUserId: 20,
                email: "other@example.com",
                fullName: "Other Name",
                role: UserRole.Editor));

        _repoMock.Verify(r => r.UpdateAsync(It.IsAny<User>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task GetUserByIdAsync_CorruptedOutputFromRepository_ThrowsInvalidOperationException()
    {
        _repoMock
            .Setup(r => r.GetByIdAsync(7, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new User
            {
                Id = 7,
                Email = "",
                FullName = "Broken Record",
                PasswordHash = "SALT:HASH",
                Role = UserRole.Reader
            });

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _service.GetUserByIdAsync(UserRole.Admin, 7));
    }
}