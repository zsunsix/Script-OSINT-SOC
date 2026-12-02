using VulnPlatform.Domain;

namespace VulnPlatform.Domain.Tests;

public sealed class AssetTests
{
    [Fact]
    public void NewAssetHasTenantIsolationFieldsAndDefaults()
    {
        var tenantId = Guid.NewGuid();
        var asset = new Asset
        {
            TenantId = tenantId,
            Name = "Server-01",
            Criticality = 5
        };

        Assert.Equal(tenantId, asset.TenantId);
        Assert.Equal("Server-01", asset.Name);
        Assert.Equal(5, asset.Criticality);
        Assert.NotEqual(Guid.Empty, asset.Id);
        Assert.True(asset.CreatedAt <= DateTimeOffset.UtcNow);
    }
}
