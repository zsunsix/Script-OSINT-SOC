namespace VulnPlatform.Application;

public sealed record AssetRequest(
    string Name,
    string? HostName,
    string? IpAddress,
    string? OperatingSystem,
    string? Owner,
    int Criticality,
    bool InternetExposed,
    bool DataSensitive);

public sealed record SoftwareRequest(string Vendor, string Product, string Version);

public sealed record FindingStatusRequest(string Status, string? Note);

public sealed record FindingQuery(int Limit = 50, int Offset = 0, string? Status = null, int? MinScore = null, Guid? AssetId = null);

public sealed record PagedResult<T>(IReadOnlyList<T> Items, int Total, int Limit, int Offset);

public sealed record FindingView(
    Guid Id,
    Guid AssetId,
    string AssetName,
    Guid SoftwareId,
    string Vendor,
    string Product,
    string Version,
    string CveId,
    string? Description,
    decimal? CvssScore,
    string? Severity,
    bool InKev,
    bool KnownRansomware,
    int RiskScore,
    string RiskBreakdown,
    string Status,
    string? StatusNote,
    DateTimeOffset FirstSeenAt,
    DateTimeOffset LastSeenAt);

public sealed record DashboardKpis(
    int TotalAssets,
    int InternetExposedAssets,
    int AssetsWithOpenFindings,
    int OpenFindings,
    int CriticalFindings,
    int HighFindings,
    int MediumFindings,
    int LowFindings,
    int KevFindings,
    double AverageRiskScore,
    IReadOnlyList<TopCve> TopCves);

public sealed record TopCve(string CveId, int AffectedAssets, int MaxRiskScore, bool InKev);
