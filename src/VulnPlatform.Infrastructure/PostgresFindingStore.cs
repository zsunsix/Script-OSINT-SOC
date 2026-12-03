using Microsoft.EntityFrameworkCore;
using VulnPlatform.Application;
using VulnPlatform.Domain;

namespace VulnPlatform.Infrastructure;

public sealed class PostgresFindingStore(VulnDbContext db) : IFindingStore
{
    public const int CriticalThreshold = 80;
    public const int HighThreshold = 60;
    public const int MediumThreshold = 40;

    public Task<PagedResult<FindingView>> ListAsync(Guid tenantId, FindingQuery query, CancellationToken cancellationToken) =>
        TenantScope.RunAsync(db, tenantId, async () =>
        {
            var findings = db.Findings.AsNoTracking();
            if (!string.IsNullOrWhiteSpace(query.Status))
                findings = findings.Where(finding => finding.Status == query.Status);
            if (query.MinScore is { } minScore)
                findings = findings.Where(finding => finding.RiskScore >= minScore);
            if (query.AssetId is { } assetId)
                findings = findings.Where(finding => finding.AssetId == assetId);

            var total = await findings.CountAsync(cancellationToken);
            var items = await Project(findings
                    .OrderByDescending(finding => finding.RiskScore)
                    .ThenBy(finding => finding.CveId)
                    .ThenBy(finding => finding.Id)
                    .Skip(query.Offset)
                    .Take(query.Limit))
                .ToListAsync(cancellationToken);
            return new PagedResult<FindingView>(items, total, query.Limit, query.Offset);
        }, cancellationToken);

    public Task<FindingView?> GetAsync(Guid tenantId, Guid findingId, CancellationToken cancellationToken) =>
        TenantScope.RunAsync(db, tenantId, () =>
            Project(db.Findings.AsNoTracking().Where(finding => finding.Id == findingId))
                .SingleOrDefaultAsync(cancellationToken),
            cancellationToken);

    public Task<FindingView?> SetStatusAsync(
        Guid tenantId, Guid findingId, string status, string? note, CancellationToken cancellationToken) =>
        TenantScope.RunAsync(db, tenantId, async () =>
        {
            var updated = await db.Findings.Where(finding => finding.Id == findingId)
                .ExecuteUpdateAsync(setters => setters
                    .SetProperty(finding => finding.Status, status)
                    .SetProperty(finding => finding.StatusNote, note), cancellationToken);
            if (updated == 0)
                return null;

            return await Project(db.Findings.AsNoTracking().Where(finding => finding.Id == findingId))
                .SingleOrDefaultAsync(cancellationToken);
        }, cancellationToken);

    public Task<DashboardKpis> GetKpisAsync(Guid tenantId, CancellationToken cancellationToken) =>
        TenantScope.RunAsync(db, tenantId, async () =>
        {
            var totalAssets = await db.Assets.CountAsync(cancellationToken);
            var exposedAssets = await db.Assets.CountAsync(asset => asset.InternetExposed, cancellationToken);

            var open = db.Findings.Where(finding => finding.Status == FindingStatus.Open);
            var scores = await open.Select(finding => finding.RiskScore).ToListAsync(cancellationToken);
            var assetsWithOpen = await open.Select(finding => finding.AssetId).Distinct().CountAsync(cancellationToken);
            var kevFindings = await open.CountAsync(finding => db.Kev.Any(kev => kev.CveId == finding.CveId), cancellationToken);

            var topCves = await open
                .GroupBy(finding => finding.CveId)
                .Select(group => new
                {
                    CveId = group.Key,
                    Assets = group.Select(finding => finding.AssetId).Distinct().Count(),
                    MaxScore = group.Max(finding => finding.RiskScore)
                })
                .OrderByDescending(row => row.MaxScore).ThenByDescending(row => row.Assets).ThenBy(row => row.CveId)
                .Take(5)
                .ToListAsync(cancellationToken);
            var topIds = topCves.Select(row => row.CveId).ToList();
            var kevIds = await db.Kev.Where(kev => topIds.Contains(kev.CveId)).Select(kev => kev.CveId).ToListAsync(cancellationToken);

            return new DashboardKpis(
                totalAssets,
                exposedAssets,
                assetsWithOpen,
                scores.Count,
                scores.Count(score => score >= CriticalThreshold),
                scores.Count(score => score is >= HighThreshold and < CriticalThreshold),
                scores.Count(score => score is >= MediumThreshold and < HighThreshold),
                scores.Count(score => score < MediumThreshold),
                kevFindings,
                scores.Count == 0 ? 0 : Math.Round(scores.Average(), 1),
                topCves.Select(row => new TopCve(row.CveId, row.Assets, row.MaxScore, kevIds.Contains(row.CveId))).ToList());
        }, cancellationToken);

    private IQueryable<FindingView> Project(IQueryable<Finding> findings) =>
        from finding in findings
        join asset in db.Assets on finding.AssetId equals asset.Id
        join software in db.Software on finding.SoftwareId equals software.Id
        join cve in db.Cves on finding.CveId equals cve.CveId
        from kev in db.Kev.Where(kev => kev.CveId == finding.CveId).DefaultIfEmpty()
        select new FindingView(
            finding.Id,
            asset.Id,
            asset.Name,
            software.Id,
            software.Vendor,
            software.Product,
            software.Version,
            cve.CveId,
            cve.Description,
            cve.CvssScore,
            cve.Severity,
            kev != null,
            kev != null && kev.KnownRansomware,
            finding.RiskScore,
            finding.RiskBreakdown,
            finding.Status,
            finding.StatusNote,
            finding.FirstSeenAt,
            finding.LastSeenAt);
}
