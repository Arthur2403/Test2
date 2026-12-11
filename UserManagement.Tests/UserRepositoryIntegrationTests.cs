using System.Data;
using Microsoft.Data.Sqlite;
using UserManagement.Core;
using Xunit;

namespace UserManagement.Tests;

public sealed class UserRepositoryIntegrationTests : IDisposable
{
    private readonly SqliteConnection _keepAliveConnection;
    private readonly string _connectionString;
    private readonly DapperUserRepository _repository;

    public UserRepositoryIntegrationTests()
    {
        var dbName = $"test_users_{Guid.NewGuid():N}";
        _connectionString = $"Data Source={dbName};Mode=Memory;Cache=Shared";
        _keepAliveConnection = new SqliteConnection(_connectionString);
        _keepAliveConnection.Open();

        using var cmd = _keepAliveConnection.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE Users (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                Email TEXT NOT NULL,
                FullName TEXT NOT NULL,
                PasswordHash TEXT NOT NULL,
                Role INTEGER NOT NULL
            );
            """;
        cmd.ExecuteNonQuery();

        _repository = new DapperUserRepository(() =>
        {
            IDbConnection conn = new SqliteConnection(_connectionString);
            return conn;
        });
    }

    [Fact]
    public async Task CrudLifecycle_CreateReadUpdateDelete_WorksAgainstRealSqliteDatabase()
    {
        var newUser = new User
        {
            Email = "alice@example.com",
            FullName = "Alice Smith",
            PasswordHash = "SALT:HASHED_VALUE",
            Role = UserRole.Editor
        };

        var createdId = await _repository.CreateAsync(newUser);
        Assert.True(createdId > 0);

        var loaded = await _repository.GetByIdAsync(createdId);
        Assert.NotNull(loaded);
        Assert.Equal("alice@example.com", loaded!.Email);
        Assert.Equal("Alice Smith", loaded.FullName);
        Assert.Equal("SALT:HASHED_VALUE", loaded.PasswordHash);
        Assert.Equal(UserRole.Editor, loaded.Role);

        var allUsers = await _repository.GetAllAsync();
        Assert.Single(allUsers);

        loaded.FullName = "Alice Updated";
        loaded.Role = UserRole.Admin;
        var updated = await _repository.UpdateAsync(loaded);
        Assert.True(updated);

        var afterUpdate = await _repository.GetByIdAsync(createdId);
        Assert.NotNull(afterUpdate);
        Assert.Equal("Alice Updated", afterUpdate!.FullName);
        Assert.Equal(UserRole.Admin, afterUpdate.Role);

        var deleted = await _repository.DeleteAsync(createdId);
        Assert.True(deleted);

        var afterDelete = await _repository.GetByIdAsync(createdId);
        Assert.Null(afterDelete);
    }

    public void Dispose()
    {
        _keepAliveConnection.Dispose();
    }
}