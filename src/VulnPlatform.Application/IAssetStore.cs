using VulnPlatform.Domain;

namespace VulnPlatform.Application;

public interface IAssetStore
{
    Task<IReadOnlyList<Asset>> ListAsync(Guid tenantId, CancellationToken cancellationToken);
    Task<Asset?> GetAsync(Guid tenantId, Guid assetId, CancellationToken cancellationToken);
    Task<Asset> CreateAsync(Asset asset, CancellationToken cancellationToken);
    Task<Asset?> UpdateAsync(Asset asset, CancellationToken cancellationToken);
    Task<bool> DeleteAsync(Guid tenantId, Guid assetId, CancellationToken cancellationToken);
}
