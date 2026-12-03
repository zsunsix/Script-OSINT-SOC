using VulnPlatform.Domain;

namespace VulnPlatform.Application;

public interface IAssetStore
{
    Task<IReadOnlyList<Asset>> ListAsync(Guid tenantId, CancellationToken cancellationToken);
    Task<Asset?> GetAsync(Guid tenantId, Guid assetId, CancellationToken cancellationToken);
    Task<Asset> CreateAsync(Asset asset, CancellationToken cancellationToken);
    /// <summary>Insere todos os ativos numa única transação (tudo ou nada).</summary>
    Task<int> CreateManyAsync(Guid tenantId, IReadOnlyList<Asset> assets, CancellationToken cancellationToken);
    Task<Asset?> UpdateAsync(Asset asset, CancellationToken cancellationToken);
    Task<bool> DeleteAsync(Guid tenantId, Guid assetId, CancellationToken cancellationToken);
}

public interface ISoftwareStore
{
    /// <summary>Retorna null se o ativo não existir para o tenant.</summary>
    Task<IReadOnlyList<AssetSoftware>?> ListAsync(Guid tenantId, Guid assetId, CancellationToken cancellationToken);
    /// <summary>Retorna null se o ativo não existir para o tenant; o registro existente se já houver duplicata.</summary>
    Task<AssetSoftware?> AddAsync(AssetSoftware software, CancellationToken cancellationToken);
    Task<bool> DeleteAsync(Guid tenantId, Guid assetId, Guid softwareId, CancellationToken cancellationToken);
}

public interface IFindingStore
{
    Task<PagedResult<FindingView>> ListAsync(Guid tenantId, FindingQuery query, CancellationToken cancellationToken);
    Task<FindingView?> GetAsync(Guid tenantId, Guid findingId, CancellationToken cancellationToken);
    Task<FindingView?> SetStatusAsync(Guid tenantId, Guid findingId, string status, string? note, CancellationToken cancellationToken);
    Task<DashboardKpis> GetKpisAsync(Guid tenantId, CancellationToken cancellationToken);
}
