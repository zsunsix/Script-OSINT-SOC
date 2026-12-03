using Microsoft.EntityFrameworkCore;
using VulnPlatform.Application;
using VulnPlatform.Domain;

namespace VulnPlatform.Infrastructure;

/// <summary>Consulta pública do catálogo global (sem dados de tenant; não usa RLS).</summary>
public sealed class PostgresCatalogStore(VulnDbContext db) : ICatalogStore
{
    public async Task<PagedResult<CatalogCveSummary>> SearchAsync(CatalogQuery query, CancellationToken cancellationToken)
    {
        var cves = db.Cves.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(query.Search))
        {
            var search = query.Search.Trim();
            if (search.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase))
            {
                var prefix = EscapeLike(search.ToUpperInvariant()) + "%";
                cves = cves.Where(cve => EF.Functions.Like(cve.CveId, prefix));
            }
            else
            {
                var pattern = "%" + EscapeLike(search) + "%";
                cves = cves.Where(cve => cve.Description != null && EF.Functions.ILike(cve.Description, pattern));
            }
        }

        if (!string.IsNullOrWhiteSpace(query.Vendor) || !string.IsNullOrWhiteSpace(query.Product))
        {
            var vendor = string.IsNullOrWhiteSpace(query.Vendor) ? null : Cpe.Normalize(query.Vendor);
            var product = string.IsNullOrWhiteSpace(query.Product) ? null : Cpe.Normalize(query.Product);
            cves = cves.Where(cve => db.Set<CveCpeMatch>().Any(match =>
                match.CveId == cve.CveId
                && (vendor == null || match.Vendor == vendor)
                && (product == null || match.Product == product)));
        }

        if (!string.IsNullOrWhiteSpace(query.Severity))
        {
            var severity = query.Severity.Trim().ToUpperInvariant();
            cves = cves.Where(cve => cve.Severity == severity);
        }

        if (query.MinCvss is { } minCvss)
            cves = cves.Where(cve => cve.CvssScore >= minCvss);

        var rows =
            from cve in cves
            from kev in db.Kev.Where(kev => kev.CveId == cve.CveId).DefaultIfEmpty()
            select new { Cve = cve, Kev = kev };
        if (query.KevOnly)
            rows = rows.Where(row => row.Kev != null);

        var total = await rows.CountAsync(cancellationToken);
        var ordered = query.Sort switch
        {
            CatalogSort.Cvss => rows.OrderByDescending(row => row.Cve.CvssScore.HasValue)
                .ThenByDescending(row => row.Cve.CvssScore).ThenByDescending(row => row.Cve.PublishedAt),
            CatalogSort.KevAdded => rows.OrderByDescending(row => row.Kev != null)
                .ThenByDescending(row => row.Kev!.DateAdded).ThenByDescending(row => row.Cve.PublishedAt),
            _ => rows.OrderByDescending(row => row.Cve.PublishedAt.HasValue)
                .ThenByDescending(row => row.Cve.PublishedAt)
        };

        var items = await ordered
            .ThenBy(row => row.Cve.CveId)
            .Skip(query.Offset)
            .Take(query.Limit)
            .Select(row => new CatalogCveSummary(
                row.Cve.CveId,
                row.Cve.Description,
                row.Cve.PublishedAt,
                row.Cve.CvssScore,
                row.Cve.Severity,
                row.Kev != null,
                row.Kev != null ? row.Kev.DateAdded : null,
                row.Kev != null && row.Kev.KnownRansomware))
            .ToListAsync(cancellationToken);

        return new PagedResult<CatalogCveSummary>(items, total, query.Limit, query.Offset);
    }

    public async Task<CatalogCveDetail?> GetAsync(string cveId, CancellationToken cancellationToken)
    {
        var id = cveId.Trim().ToUpperInvariant();
        var cve = await db.Cves.AsNoTracking().SingleOrDefaultAsync(item => item.CveId == id, cancellationToken);
        if (cve is null)
            return null;

        var kev = await db.Kev.AsNoTracking().SingleOrDefaultAsync(item => item.CveId == id, cancellationToken);
        var affected = await db.Set<CveCpeMatch>().AsNoTracking()
            .Where(match => match.CveId == id)
            .OrderBy(match => match.Vendor).ThenBy(match => match.Product).ThenBy(match => match.Id)
            .Take(500)
            .Select(match => new CatalogAffected(
                match.Part, match.Vendor, match.Product, match.Version,
                match.VersionStartIncluding, match.VersionStartExcluding,
                match.VersionEndIncluding, match.VersionEndExcluding))
            .ToListAsync(cancellationToken);

        return new CatalogCveDetail(
            cve.CveId, cve.Description, cve.PublishedAt, cve.LastModifiedAt, cve.CvssScore, cve.CvssVector,
            cve.Severity, cve.ExploitReference,
            kev is null ? null : new CatalogKevInfo(kev.VendorProject, kev.Product, kev.DateAdded, kev.DueDate, kev.KnownRansomware),
            affected);
    }

    public async Task<CatalogStats> GetStatsAsync(CancellationToken cancellationToken)
    {
        var states = await db.Set<SyncStateRow>().AsNoTracking().ToListAsync(cancellationToken);
        var nvd = states.SingleOrDefault(state => state.Source == "nvd");
        var kev = states.SingleOrDefault(state => state.Source == "kev");

        return new CatalogStats(
            await db.Cves.CountAsync(cancellationToken),
            await db.Kev.CountAsync(cancellationToken),
            await db.Cves.CountAsync(cve => cve.Severity == "CRITICAL", cancellationToken),
            nvd?.LastSuccess,
            kev?.LastSuccess,
            nvd?.Cursor?.StartsWith("full:", StringComparison.Ordinal) == true);
    }

    private static string EscapeLike(string value) =>
        value.Replace(@"\", @"\\").Replace("%", @"\%").Replace("_", @"\_");
}
