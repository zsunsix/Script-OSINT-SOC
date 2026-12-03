using Microsoft.EntityFrameworkCore;

namespace VulnPlatform.Infrastructure;

internal static class TenantScope
{
    /// <summary>
    /// Executa a operação numa transação com app.tenant_id configurado (set_config local à transação),
    /// que é o que as políticas de RLS usam. O commit só ocorre se a operação terminar sem exceção.
    /// </summary>
    public static async Task<T> RunAsync<T>(
        VulnDbContext db, Guid tenantId, Func<Task<T>> operation, CancellationToken cancellationToken)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT set_config('app.tenant_id', {tenantId.ToString()}, true)", cancellationToken);
        var result = await operation();
        await transaction.CommitAsync(cancellationToken);
        return result;
    }
}
