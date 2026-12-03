namespace VulnPlatform.Domain;

public sealed class AssetSoftware
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid TenantId { get; set; }
    public Guid AssetId { get; set; }
    public string Vendor { get; set; } = string.Empty;
    public string Product { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public static class FindingStatus
{
    public const string Open = "Open";
    public const string Accepted = "Accepted";
    public const string FalsePositive = "FalsePositive";
    public const string Resolved = "Resolved";

    /// <summary>Estados que um analista pode definir na triagem (Resolved é controlado pelo risk engine).</summary>
    public static readonly IReadOnlySet<string> Triage = new HashSet<string>(StringComparer.Ordinal)
    {
        Open, Accepted, FalsePositive
    };
}

public sealed class Finding
{
    public Guid Id { get; set; }
    public Guid TenantId { get; set; }
    public Guid AssetId { get; set; }
    public Guid SoftwareId { get; set; }
    public string CveId { get; set; } = string.Empty;
    public int RiskScore { get; set; }
    public string RiskBreakdown { get; set; } = "{}";
    public string Status { get; set; } = FindingStatus.Open;
    public string? StatusNote { get; set; }
    public DateTimeOffset FirstSeenAt { get; set; }
    public DateTimeOffset LastSeenAt { get; set; }
}

public sealed class Cve
{
    public string CveId { get; set; } = string.Empty;
    public string? Description { get; set; }
    public DateTimeOffset? PublishedAt { get; set; }
    public DateTimeOffset? LastModifiedAt { get; set; }
    public decimal? CvssScore { get; set; }
    public string? CvssVector { get; set; }
    public string? Severity { get; set; }
    public bool ExploitReference { get; set; }
}

public sealed class KevEntry
{
    public string CveId { get; set; } = string.Empty;
    public string? VendorProject { get; set; }
    public string? Product { get; set; }
    public DateOnly? DateAdded { get; set; }
    public DateOnly? DueDate { get; set; }
    public bool KnownRansomware { get; set; }
}

/// <summary>Linha de cve_cpe_matches (somente leitura na API).</summary>
public sealed class CveCpeMatch
{
    public long Id { get; set; }
    public string CveId { get; set; } = string.Empty;
    public string Criteria { get; set; } = string.Empty;
    public string Part { get; set; } = string.Empty;
    public string Vendor { get; set; } = string.Empty;
    public string Product { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string? VersionStartIncluding { get; set; }
    public string? VersionStartExcluding { get; set; }
    public string? VersionEndIncluding { get; set; }
    public string? VersionEndExcluding { get; set; }
}

public sealed class SyncStateRow
{
    public string Source { get; set; } = string.Empty;
    public string? Cursor { get; set; }
    public DateTimeOffset? LastSuccess { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}
