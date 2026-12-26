using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;

namespace AuthService.Infrastructure.Persistence;

/// <summary>
/// Holds an EF Core compiled query per database provider. A compiled query keeps the executor of the provider it
/// first ran on, so one static instance cannot serve both SQL Server and SQLite. Production uses a single provider,
/// but the test suite runs both in one process; this keeps each provider on its own compiled query.
/// </summary>
internal sealed class CompiledQuery<TQuery>(Func<TQuery> compile)
    where TQuery : class
{
    private readonly ConcurrentDictionary<string, TQuery> _byProvider = new(StringComparer.Ordinal);

    public TQuery For(DbContext db) => _byProvider.GetOrAdd(db.Database.ProviderName ?? string.Empty, _ => compile());
}
