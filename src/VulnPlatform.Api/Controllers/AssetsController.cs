using System.Globalization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using VulnPlatform.Application;
using VulnPlatform.Domain;

namespace VulnPlatform.Api.Controllers;

[ApiController]
[Authorize]
[Route("api/assets")]
public sealed class AssetsController(IAssetStore assets) : ControllerBase
{
    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<Asset>>> List(CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        return Ok(await assets.ListAsync(tenantId, cancellationToken));
    }

    [HttpGet("{assetId:guid}")]
    public async Task<ActionResult<Asset>> Get(Guid assetId, CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        var asset = await assets.GetAsync(tenantId, assetId, cancellationToken);
        return asset is null ? NotFound() : Ok(asset);
    }

    [Authorize(Policy = "InventoryWriter")]
    [HttpPost]
    public async Task<ActionResult<Asset>> Create([FromBody] AssetRequest request, CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        var error = Validate(request);
        if (error is not null)
            return ValidationProblem(error);

        var asset = ToAsset(request, tenantId);
        var created = await assets.CreateAsync(asset, cancellationToken);
        return CreatedAtAction(nameof(Get), new { assetId = created.Id }, created);
    }

    [Authorize(Policy = "InventoryWriter")]
    [HttpPut("{assetId:guid}")]
    public async Task<ActionResult<Asset>> Update(
        Guid assetId,
        [FromBody] AssetRequest request,
        CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        var error = Validate(request);
        if (error is not null)
            return ValidationProblem(error);

        var updated = ToAsset(request, tenantId);
        updated.Id = assetId;
        var result = await assets.UpdateAsync(updated, cancellationToken);
        return result is null ? NotFound() : Ok(result);
    }

    [Authorize(Policy = "InventoryWriter")]
    [HttpDelete("{assetId:guid}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Delete(Guid assetId, CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        return await assets.DeleteAsync(tenantId, assetId, cancellationToken) ? NoContent() : NotFound();
    }

    [Authorize(Policy = "InventoryWriter")]
    [HttpPost("import")]
    [Consumes("text/csv", "application/octet-stream")]
    [ProducesResponseType(typeof(object), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<ActionResult<ImportResult>> Import(CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        using var bodyReader = new StreamReader(Request.Body);
        var csv = await bodyReader.ReadToEndAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(csv))
            return BadRequest("O CSV não pode estar vazio.");

        using var reader = new StringReader(csv);
        var header = await reader.ReadLineAsync();
        if (header is null)
            return BadRequest("Cabeçalho CSV ausente.");

        var names = SplitCsv(header).Select(value => value.Trim().ToLowerInvariant()).ToArray();
        var required = new[] { "name", "hostname", "ipaddress", "operatingsystem", "owner", "criticality", "internetexposed", "datasensitive" };
        if (required.Any(column => !names.Contains(column)))
            return BadRequest($"O CSV deve conter as colunas: {string.Join(", ", required)}.");

        var imported = 0;
        var errors = new List<string>();
        var line = 1;
        string? row;
        while ((row = await reader.ReadLineAsync()) is not null)
        {
            line++;
            if (string.IsNullOrWhiteSpace(row))
                continue;

            var values = SplitCsv(row);
            if (values.Count != names.Length)
            {
                errors.Add($"Linha {line}: número de colunas inválido.");
                continue;
            }

            var rowValues = names.Zip(values, (name, value) => (name, value)).ToDictionary(x => x.name, x => x.value.Trim());
            if (!int.TryParse(rowValues["criticality"], NumberStyles.Integer, CultureInfo.InvariantCulture, out var criticality)
                || criticality is < 1 or > 5
                || !TryBool(rowValues["internetexposed"], out var internetExposed)
                || !TryBool(rowValues["datasensitive"], out var dataSensitive)
                || string.IsNullOrWhiteSpace(rowValues["name"]))
            {
                errors.Add($"Linha {line}: dados inválidos.");
                continue;
            }

            await assets.CreateAsync(new Asset
            {
                TenantId = tenantId,
                Name = rowValues["name"],
                HostName = EmptyToNull(rowValues["hostname"]),
                IpAddress = EmptyToNull(rowValues["ipaddress"]),
                OperatingSystem = EmptyToNull(rowValues["operatingsystem"]),
                Owner = EmptyToNull(rowValues["owner"]),
                Criticality = criticality,
                InternetExposed = internetExposed,
                DataSensitive = dataSensitive
            }, cancellationToken);
            imported++;
        }

        return Ok(new ImportResult(imported, errors));
    }

    private bool TryTenantId(out Guid tenantId)
    {
        var value = User.FindFirst("tid")?.Value;
        return Guid.TryParse(value, out tenantId);
    }

    private static string? Validate(AssetRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Name))
            return "Name é obrigatório.";
        if (request.Criticality is < 1 or > 5)
            return "Criticality deve estar entre 1 e 5.";
        return null;
    }

    private static Asset ToAsset(AssetRequest request, Guid tenantId)
    {
        return new Asset
        {
            TenantId = tenantId,
            Name = request.Name.Trim(),
            HostName = EmptyToNull(request.HostName),
            IpAddress = EmptyToNull(request.IpAddress),
            OperatingSystem = EmptyToNull(request.OperatingSystem),
            Owner = EmptyToNull(request.Owner),
            Criticality = request.Criticality,
            InternetExposed = request.InternetExposed,
            DataSensitive = request.DataSensitive
        };
    }

    private static string? EmptyToNull(string? value)
    {
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }

    private static bool TryBool(string value, out bool result)
    {
        return bool.TryParse(value, out result)
            || (result = string.Equals(value, "1", StringComparison.OrdinalIgnoreCase));
    }

    private static List<string> SplitCsv(string line)
    {
        var fields = new List<string>();
        var current = new System.Text.StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < line.Length; i++)
        {
            var ch = line[i];
            if (ch == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (ch == ',' && !inQuotes)
            {
                fields.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(ch);
            }
        }

        fields.Add(current.ToString());
        return fields;
    }
}

public sealed record ImportResult(int Imported, IReadOnlyList<string> Errors);
