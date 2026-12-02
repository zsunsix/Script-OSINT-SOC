using Microsoft.EntityFrameworkCore;
using VulnPlatform.Application;
using VulnPlatform.Domain;

namespace VulnPlatform.Infrastructure;

public sealed class PostgresAssetStore(VulnDbContext db) : IAssetStore
{
    public async Task<IReadOnlyList<Asset>> ListAsync(Guid tenantId, CancellationToken cancellationToken)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        await SetTenantAsync(tenantId, cancellationToken);
        var assets = await db.Assets
            .AsNoTracking()
            .OrderBy(asset => asset.Name)
            .ToListAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return assets;
    }

    public async Task<Asset?> GetAsync(Guid tenantId, Guid assetId, CancellationToken cancellationToken)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        await SetTenantAsync(tenantId, cancellationToken);
        var asset = await db.Assets
            .AsNoTracking()
            .SingleOrDefaultAsync(item => item.Id == assetId, cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return asset;
    }

    public async Task<Asset> CreateAsync(Asset asset, CancellationToken cancellationToken)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        await SetTenantAsync(asset.TenantId, cancellationToken);
        db.Assets.Add(asset);
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return asset;
    }

    public async Task<Asset?> UpdateAsync(Asset asset, CancellationToken cancellationToken)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        await SetTenantAsync(asset.TenantId, cancellationToken);
        var existing = await db.Assets.SingleOrDefaultAsync(item => item.Id == asset.Id, cancellationToken);
        if (existing is null)
            return null;

        existing.Name = asset.Name;
        existing.HostName = asset.HostName;
        existing.IpAddress = asset.IpAddress;
        existing.OperatingSystem = asset.OperatingSystem;
        existing.Owner = asset.Owner;
        existing.Criticality = asset.Criticality;
        existing.InternetExposed = asset.InternetExposed;
        existing.DataSensitive = asset.DataSensitive;
        existing.UpdatedAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return existing;
    }

    public async Task<bool> DeleteAsync(Guid tenantId, Guid assetId, CancellationToken cancellationToken)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        await SetTenantAsync(tenantId, cancellationToken);
        var asset = await db.Assets.SingleOrDefaultAsync(item => item.Id == assetId, cancellationToken);
        if (asset is null)
            return false;

        db.Assets.Remove(asset);
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    private Task<int> SetTenantAsync(Guid tenantId, CancellationToken cancellationToken)
    {
        return db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT set_config('app.tenant_id', {tenantId.ToString()}, true)",
            cancellationToken);
    }
}
