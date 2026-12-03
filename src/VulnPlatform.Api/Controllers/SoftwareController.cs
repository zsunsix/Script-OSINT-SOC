using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using VulnPlatform.Application;
using VulnPlatform.Domain;

namespace VulnPlatform.Api.Controllers;

[Route("api/assets/{assetId:guid}/software")]
public sealed class SoftwareController(ISoftwareStore software) : TenantControllerBase
{
    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<AssetSoftware>>> List(Guid assetId, CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        var items = await software.ListAsync(tenantId, assetId, cancellationToken);
        return items is null ? NotFound() : Ok(items);
    }

    /// <summary>Vendor/product são normalizados como no CPE do NVD ("HTTP Server" -> "http_server").</summary>
    [Authorize(Policy = "InventoryWriter")]
    [HttpPost]
    public async Task<ActionResult<AssetSoftware>> Add(Guid assetId, [FromBody] SoftwareRequest request, CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        var vendor = Cpe.Normalize(request.Vendor ?? string.Empty);
        var product = Cpe.Normalize(request.Product ?? string.Empty);
        var version = (request.Version ?? string.Empty).Trim();
        if (vendor.Length is 0 or > 200 || product.Length is 0 or > 200)
            return ValidationProblem("Vendor e Product são obrigatórios (até 200 caracteres).");
        if (version.Length is 0 or > 100 || version is "*" or "-")
            return ValidationProblem("Version é obrigatória (até 100 caracteres, valor concreto).");

        var created = await software.AddAsync(new AssetSoftware
        {
            TenantId = tenantId,
            AssetId = assetId,
            Vendor = vendor,
            Product = product,
            Version = version
        }, cancellationToken);
        return created is null ? NotFound() : Ok(created);
    }

    [Authorize(Policy = "InventoryWriter")]
    [HttpDelete("{softwareId:guid}")]
    public async Task<IActionResult> Delete(Guid assetId, Guid softwareId, CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        return await software.DeleteAsync(tenantId, assetId, softwareId, cancellationToken) ? NoContent() : NotFound();
    }
}
