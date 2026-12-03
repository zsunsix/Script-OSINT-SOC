using Microsoft.EntityFrameworkCore;
using VulnPlatform.Domain;

namespace VulnPlatform.Infrastructure;

public sealed class VulnDbContext(DbContextOptions<VulnDbContext> options) : DbContext(options)
{
    public DbSet<Asset> Assets => Set<Asset>();
    public DbSet<AssetSoftware> Software => Set<AssetSoftware>();
    public DbSet<Finding> Findings => Set<Finding>();
    public DbSet<Cve> Cves => Set<Cve>();
    public DbSet<KevEntry> Kev => Set<KevEntry>();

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

        modelBuilder.Entity<AssetSoftware>(entity =>
        {
            entity.ToTable("asset_software");
            entity.HasKey(software => software.Id);
            entity.Property(software => software.Vendor).HasMaxLength(200);
            entity.Property(software => software.Product).HasMaxLength(200);
            entity.Property(software => software.Version).HasMaxLength(100);
        });

        modelBuilder.Entity<Finding>(entity =>
        {
            entity.ToTable("findings");
            entity.HasKey(finding => finding.Id);
            entity.Property(finding => finding.RiskBreakdown).HasColumnType("jsonb");
        });

        modelBuilder.Entity<Cve>(entity =>
        {
            entity.ToTable("cves");
            entity.HasKey(cve => cve.CveId);
        });

        modelBuilder.Entity<KevEntry>(entity =>
        {
            entity.ToTable("kev_entries");
            entity.HasKey(kev => kev.CveId);
        });

        modelBuilder.Entity<CveCpeMatch>(entity =>
        {
            entity.ToTable("cve_cpe_matches");
            entity.HasKey(match => match.Id);
        });

        modelBuilder.Entity<SyncStateRow>(entity =>
        {
            entity.ToTable("sync_state");
            entity.HasKey(state => state.Source);
        });
    }
}
