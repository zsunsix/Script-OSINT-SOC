using Microsoft.EntityFrameworkCore;
using VulnPlatform.Application;
using VulnPlatform.Domain;

namespace VulnPlatform.Infrastructure;

public sealed class PostgresSoftwareStore(VulnDbContext db) : ISoftwareStore
{
    public Task<IReadOnlyList<AssetSoftware>?> ListAsync(Guid tenantId, Guid assetId, CancellationToken cancellationToken) =>
        TenantScope.RunAsync<IReadOnlyList<AssetSoftware>?>(db, tenantId, async () =>
        {
            if (!await db.Assets.AnyAsync(asset => asset.Id == assetId, cancellationToken))
                return null;

            return await db.Software.AsNoTracking()
                .Where(software => software.AssetId == assetId)
                .OrderBy(software => software.Vendor).ThenBy(software => software.Product).ThenBy(software => software.Version)
                .ToListAsync(cancellationToken);
        }, cancellationToken);

    public Task<AssetSoftware?> AddAsync(AssetSoftware software, CancellationToken cancellationToken) =>
        TenantScope.RunAsync(db, software.TenantId, async () =>
        {
            // O ativo precisa existir e ser visível para o tenant (RLS); evita vincular software a ativo alheio.
            if (!await db.Assets.AnyAsync(asset => asset.Id == software.AssetId, cancellationToken))
                return null;

            var existing = await db.Software.AsNoTracking().SingleOrDefaultAsync(item =>
                item.AssetId == software.AssetId && item.Vendor == software.Vendor
                && item.Product == software.Product && item.Version == software.Version, cancellationToken);
            if (existing is not null)
                return existing;

            db.Software.Add(software);
            await db.SaveChangesAsync(cancellationToken);
            return software;
        }, cancellationToken);

    public Task<bool> DeleteAsync(Guid tenantId, Guid assetId, Guid softwareId, CancellationToken cancellationToken) =>
        TenantScope.RunAsync(db, tenantId, async () =>
            await db.Software.Where(item => item.Id == softwareId && item.AssetId == assetId)
                .ExecuteDeleteAsync(cancellationToken) > 0,
            cancellationToken);
}
