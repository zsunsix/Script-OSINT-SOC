using Microsoft.EntityFrameworkCore;
using VulnPlatform.Domain;

namespace VulnPlatform.Infrastructure;

public sealed class VulnDbContext(DbContextOptions<VulnDbContext> options) : DbContext(options)
{
    public DbSet<Asset> Assets => Set<Asset>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Asset>(entity =>
        {
            entity.ToTable("assets");
            entity.HasKey(asset => asset.Id);
            entity.Property(asset => asset.Id).HasColumnName("id");
            entity.Property(asset => asset.TenantId).HasColumnName("tenant_id").IsRequired();
            entity.Property(asset => asset.Name).HasColumnName("name").HasMaxLength(200).IsRequired();
            entity.Property(asset => asset.HostName).HasColumnName("host_name").HasMaxLength(255);
            entity.Property(asset => asset.IpAddress).HasColumnName("ip_address").HasMaxLength(45);
            entity.Property(asset => asset.OperatingSystem).HasColumnName("operating_system").HasMaxLength(200);
            entity.Property(asset => asset.Owner).HasColumnName("owner").HasMaxLength(200);
            entity.Property(asset => asset.Criticality).HasColumnName("criticality").IsRequired();
            entity.Property(asset => asset.InternetExposed).HasColumnName("internet_exposed").IsRequired();
            entity.Property(asset => asset.DataSensitive).HasColumnName("data_sensitive").IsRequired();
            entity.Property(asset => asset.CreatedAt).HasColumnName("created_at").IsRequired();
            entity.Property(asset => asset.UpdatedAt).HasColumnName("updated_at").IsRequired();
            entity.HasIndex(asset => new { asset.TenantId, asset.Name });
        });
    }
}
