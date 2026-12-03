using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using VulnPlatform.Application;

namespace VulnPlatform.Api.Controllers;

/// <summary>Consulta pública (anônima, somente leitura) do catálogo de CVEs e do KEV da CISA.</summary>
[ApiController]
[AllowAnonymous]
[EnableRateLimiting("public")]
[Route("api/catalog")]
public sealed partial class CatalogController(ICatalogStore catalog) : ControllerBase
{
    private static readonly HashSet<string> Severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"];

    [HttpGet("cves")]
    public async Task<ActionResult<PagedResult<CatalogCveSummary>>> Search(
        [FromQuery] string? q = null,
        [FromQuery] string? vendor = null,
        [FromQuery] string? product = null,
        [FromQuery] bool kev = false,
        [FromQuery] string? severity = null,
        [FromQuery] decimal? minCvss = null,
        [FromQuery] string sort = CatalogSort.Recent,
        [FromQuery] int limit = 25,
        [FromQuery] int offset = 0,
        CancellationToken cancellationToken = default)
    {
        if (q?.Trim().Length is > 100 || vendor?.Length > 200 || product?.Length > 200)
            return ValidationProblem("Termos de busca muito longos.");
        if (q is not null && q.Trim().Length is > 0 and < 3)
            return ValidationProblem("A busca precisa de pelo menos 3 caracteres.");
        if (severity is not null && !Severities.Contains(severity.Trim().ToUpperInvariant()))
            return ValidationProblem("Severity deve ser CRITICAL, HIGH, MEDIUM, LOW ou NONE.");
        if (!CatalogSort.All.Contains(sort))
            return ValidationProblem("Sort deve ser recent, cvss ou kev.");

        var query = new CatalogQuery(
            q, vendor, product, kev, severity,
            minCvss is null ? null : Math.Clamp(minCvss.Value, 0m, 10m),
            sort, Math.Clamp(limit, 1, 100), Math.Clamp(offset, 0, 10_000));
        Response.Headers.CacheControl = "public, max-age=60";
        return Ok(await catalog.SearchAsync(query, cancellationToken));
    }

    [HttpGet("cves/{cveId}")]
    public async Task<ActionResult<CatalogCveDetail>> Get(string cveId, CancellationToken cancellationToken)
    {
        if (!CveIdPattern().IsMatch(cveId))
            return NotFound();

        var cve = await catalog.GetAsync(cveId, cancellationToken);
        if (cve is null)
            return NotFound();

        Response.Headers.CacheControl = "public, max-age=300";
        return Ok(cve);
    }

    [HttpGet("stats")]
    public async Task<ActionResult<CatalogStats>> Stats(CancellationToken cancellationToken)
    {
        Response.Headers.CacheControl = "public, max-age=60";
        return Ok(await catalog.GetStatsAsync(cancellationToken));
    }

    [GeneratedRegex(@"^CVE-\d{4}-\d{4,7}$", RegexOptions.IgnoreCase)]
    private static partial Regex CveIdPattern();
}
