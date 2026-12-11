using System.Data;
using Dapper;

namespace UserManagement.Core;

public sealed class DapperUserRepository : IUserRepository
{
    private readonly Func<IDbConnection> _connectionFactory;

    public DapperUserRepository(Func<IDbConnection> connectionFactory)
    {
        _connectionFactory = connectionFactory;
    }

    public async Task<int> CreateAsync(User user, CancellationToken ct = default)
    {
        const string sql = """
            INSERT INTO Users (Email, FullName, PasswordHash, Role)
            VALUES (@Email, @FullName, @PasswordHash, @Role);
            SELECT last_insert_rowid();
            """;

        using var connection = _connectionFactory();
        if (connection.State != ConnectionState.Open)
        {
            connection.Open();
        }

        var command = new CommandDefinition(sql, new
        {
            user.Email,
            user.FullName,
            user.PasswordHash,
            Role = (int)user.Role
        }, cancellationToken: ct);

        var id = await connection.ExecuteScalarAsync<long>(command);
        user.Id = (int)id;
        return user.Id;
    }

    public async Task<User?> GetByIdAsync(int id, CancellationToken ct = default)
    {
        const string sql = """
            SELECT Id, Email, FullName, PasswordHash, Role
            FROM Users
            WHERE Id = @Id;
            """;

        using var connection = _connectionFactory();
        if (connection.State != ConnectionState.Open)
        {
            connection.Open();
        }

        var command = new CommandDefinition(sql, new { Id = id }, cancellationToken: ct);
        return await connection.QuerySingleOrDefaultAsync<User>(command);
    }

    public async Task<IReadOnlyList<User>> GetAllAsync(CancellationToken ct = default)
    {
        const string sql = """
            SELECT Id, Email, FullName, PasswordHash, Role
            FROM Users
            ORDER BY Id;
            """;

        using var connection = _connectionFactory();
        if (connection.State != ConnectionState.Open)
        {
            connection.Open();
        }

        var command = new CommandDefinition(sql, cancellationToken: ct);
        var items = await connection.QueryAsync<User>(command);
        return items.ToList();
    }

    public async Task<bool> UpdateAsync(User user, CancellationToken ct = default)
    {
        const string sql = """
            UPDATE Users
            SET Email = @Email,
                FullName = @FullName,
                PasswordHash = @PasswordHash,
                Role = @Role
            WHERE Id = @Id;
            """;

        using var connection = _connectionFactory();
        if (connection.State != ConnectionState.Open)
        {
            connection.Open();
        }

        var command = new CommandDefinition(sql, new
        {
            user.Id,
            user.Email,
            user.FullName,
            user.PasswordHash,
            Role = (int)user.Role
        }, cancellationToken: ct);

        var rowsAffected = await connection.ExecuteAsync(command);
        return rowsAffected > 0;
    }

    public async Task<bool> DeleteAsync(int id, CancellationToken ct = default)
    {
        const string sql = """
            DELETE FROM Users
            WHERE Id = @Id;
            """;

        using var connection = _connectionFactory();
        if (connection.State != ConnectionState.Open)
        {
            connection.Open();
        }

        var command = new CommandDefinition(sql, new { Id = id }, cancellationToken: ct);
        var rowsAffected = await connection.ExecuteAsync(command);
        return rowsAffected > 0;
    }
}