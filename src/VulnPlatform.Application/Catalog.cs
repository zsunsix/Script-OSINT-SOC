namespace VulnPlatform.Application;

public sealed record CatalogQuery(
    string? Search = null,
    string? Vendor = null,
    string? Product = null,
    bool KevOnly = false,
    string? Severity = null,
    decimal? MinCvss = null,
    string Sort = CatalogSort.Recent,
    int Limit = 25,
    int Offset = 0);

public static class CatalogSort
{
    public const string Recent = "recent";
    public const string Cvss = "cvss";
    public const string KevAdded = "kev";
    public static readonly IReadOnlySet<string> All = new HashSet<string> { Recent, Cvss, KevAdded };
}

public sealed record CatalogCveSummary(
    string CveId,
    string? Description,
    DateTimeOffset? PublishedAt,
    decimal? CvssScore,
    string? Severity,
    bool InKev,
    DateOnly? KevDateAdded,
    bool KnownRansomware);

public sealed record CatalogCveDetail(
    string CveId,
    string? Description,
    DateTimeOffset? PublishedAt,
    DateTimeOffset? LastModifiedAt,
    decimal? CvssScore,
    string? CvssVector,
    string? Severity,
    bool ExploitReference,
    CatalogKevInfo? Kev,
    IReadOnlyList<CatalogAffected> Affected);

public sealed record CatalogKevInfo(string? VendorProject, string? Product, DateOnly? DateAdded, DateOnly? DueDate, bool KnownRansomware);

public sealed record CatalogAffected(
    string Part, string Vendor, string Product, string Version,
    string? VersionStartIncluding, string? VersionStartExcluding,
    string? VersionEndIncluding, string? VersionEndExcluding);

public sealed record CatalogStats(
    int TotalCves,
    int KevEntries,
    int CriticalCves,
    DateTimeOffset? NvdLastSync,
    DateTimeOffset? KevLastSync,
    bool NvdFullLoadInProgress);

public interface ICatalogStore
{
    Task<PagedResult<CatalogCveSummary>> SearchAsync(CatalogQuery query, CancellationToken cancellationToken);
    Task<CatalogCveDetail?> GetAsync(string cveId, CancellationToken cancellationToken);
    Task<CatalogStats> GetStatsAsync(CancellationToken cancellationToken);
}
