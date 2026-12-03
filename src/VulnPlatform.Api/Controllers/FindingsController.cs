using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using VulnPlatform.Application;
using VulnPlatform.Domain;

namespace VulnPlatform.Api.Controllers;

[Route("api/findings")]
public sealed class FindingsController(IFindingStore findings) : TenantControllerBase
{
    [HttpGet]
    public async Task<ActionResult<PagedResult<FindingView>>> List(
        [FromQuery] int limit = 50,
        [FromQuery] int offset = 0,
        [FromQuery] string? status = null,
        [FromQuery] int? minScore = null,
        [FromQuery] Guid? assetId = null,
        CancellationToken cancellationToken = default)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();
        if (status is not null && !FindingStatus.Triage.Contains(status) && status != FindingStatus.Resolved)
            return ValidationProblem("Status inválido.");

        var query = new FindingQuery(Math.Clamp(limit, 1, 200), Math.Max(0, offset), status,
            minScore is null ? null : Math.Clamp(minScore.Value, 0, 100), assetId);
        return Ok(await findings.ListAsync(tenantId, query, cancellationToken));
    }

    [HttpGet("{findingId:guid}")]
    public async Task<ActionResult<FindingView>> Get(Guid findingId, CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        var finding = await findings.GetAsync(tenantId, findingId, cancellationToken);
        return finding is null ? NotFound() : Ok(finding);
    }

    /// <summary>Triagem: Open, Accepted (risco aceito) ou FalsePositive. "Resolved" é definido pelo risk engine.</summary>
    [Authorize(Policy = "InventoryWriter")]
    [HttpPatch("{findingId:guid}/status")]
    public async Task<ActionResult<FindingView>> SetStatus(
        Guid findingId, [FromBody] FindingStatusRequest request, CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();
        if (request.Status is null || !FindingStatus.Triage.Contains(request.Status))
            return ValidationProblem("Status deve ser Open, Accepted ou FalsePositive.");

        var note = string.IsNullOrWhiteSpace(request.Note) ? null : request.Note.Trim();
        if (note?.Length > 1000)
            return ValidationProblem("Note deve ter até 1000 caracteres.");
        if (request.Status is FindingStatus.Accepted or FindingStatus.FalsePositive && note is null)
            return ValidationProblem("Informe uma justificativa (Note) para Accepted/FalsePositive.");

        var updated = await findings.SetStatusAsync(tenantId, findingId, request.Status, note, cancellationToken);
        return updated is null ? NotFound() : Ok(updated);
    }
}

[Route("api/dashboard")]
public sealed class DashboardController(IFindingStore findings) : TenantControllerBase
{
    /// <summary>KPIs de achados abertos. Faixas: crítico ≥ 80, alto 60–79, médio 40–59, baixo &lt; 40.</summary>
    [HttpGet("kpis")]
    public async Task<ActionResult<DashboardKpis>> Kpis(CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        return Ok(await findings.GetKpisAsync(tenantId, cancellationToken));
    }
}
