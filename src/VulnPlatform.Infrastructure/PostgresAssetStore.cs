using Microsoft.EntityFrameworkCore;
using VulnPlatform.Application;
using VulnPlatform.Domain;

namespace VulnPlatform.Infrastructure;

public sealed class PostgresAssetStore(VulnDbContext db) : IAssetStore
{
    public Task<IReadOnlyList<Asset>> ListAsync(Guid tenantId, CancellationToken cancellationToken) =>
        TenantScope.RunAsync<IReadOnlyList<Asset>>(db, tenantId, async () =>
            await db.Assets.AsNoTracking().OrderBy(asset => asset.Name).ToListAsync(cancellationToken),
            cancellationToken);

    public Task<Asset?> GetAsync(Guid tenantId, Guid assetId, CancellationToken cancellationToken) =>
        TenantScope.RunAsync(db, tenantId, () =>
            db.Assets.AsNoTracking().SingleOrDefaultAsync(item => item.Id == assetId, cancellationToken),
            cancellationToken);

    public Task<Asset> CreateAsync(Asset asset, CancellationToken cancellationToken) =>
        TenantScope.RunAsync(db, asset.TenantId, async () =>
        {
            db.Assets.Add(asset);
            await db.SaveChangesAsync(cancellationToken);
            return asset;
        }, cancellationToken);

    public Task<int> CreateManyAsync(Guid tenantId, IReadOnlyList<Asset> assets, CancellationToken cancellationToken)
    {
        if (assets.Any(asset => asset.TenantId != tenantId))
            throw new ArgumentException("Todos os ativos devem pertencer ao tenant informado.", nameof(assets));

        return TenantScope.RunAsync(db, tenantId, async () =>
        {
            db.Assets.AddRange(assets);
            await db.SaveChangesAsync(cancellationToken);
            return assets.Count;
        }, cancellationToken);
    }

    public Task<Asset?> UpdateAsync(Asset asset, CancellationToken cancellationToken) =>
        TenantScope.RunAsync(db, asset.TenantId, async () =>
        {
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
            return existing;
        }, cancellationToken);

    public Task<bool> DeleteAsync(Guid tenantId, Guid assetId, CancellationToken cancellationToken) =>
        TenantScope.RunAsync(db, tenantId, async () =>
            await db.Assets.Where(item => item.Id == assetId).ExecuteDeleteAsync(cancellationToken) > 0,
            cancellationToken);
}
