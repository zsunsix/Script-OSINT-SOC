using System.Globalization;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using VulnPlatform.Application;
using VulnPlatform.Domain;

namespace VulnPlatform.Api.Controllers;

[Route("api/assets")]
public sealed class AssetsController(IAssetStore assets) : TenantControllerBase
{
    public const int MaxImportBytes = 5 * 1024 * 1024;
    public const int MaxImportRows = 5000;

    private static readonly string[] RequiredColumns =
        ["name", "hostname", "ipaddress", "operatingsystem", "owner", "criticality", "internetexposed", "datasensitive"];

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

        var created = await assets.CreateAsync(ToAsset(request, tenantId), cancellationToken);
        return CreatedAtAction(nameof(Get), new { assetId = created.Id }, created);
    }

    [Authorize(Policy = "InventoryWriter")]
    [HttpPut("{assetId:guid}")]
    public async Task<ActionResult<Asset>> Update(Guid assetId, [FromBody] AssetRequest request, CancellationToken cancellationToken)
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

    /// <summary>
    /// Importa ativos de um CSV (text/csv). Atômica: se qualquer linha for inválida, nada é gravado e a
    /// resposta 400 lista os erros. Limites: 5 MB e 5.000 linhas.
    /// </summary>
    [Authorize(Policy = "InventoryWriter")]
    [HttpPost("import")]
    [EnableRateLimiting("import")]
    [RequestSizeLimit(MaxImportBytes)]
    [Consumes("text/csv", "application/octet-stream")]
    [ProducesResponseType(typeof(ImportResult), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ImportResult), StatusCodes.Status400BadRequest)]
    public async Task<ActionResult<ImportResult>> Import(CancellationToken cancellationToken)
    {
        if (!TryTenantId(out var tenantId))
            return Unauthorized();

        string csv;
        try
        {
            using var bodyReader = new StreamReader(Request.Body, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            csv = await bodyReader.ReadToEndAsync(cancellationToken);
        }
        catch (BadHttpRequestException exception) when (exception.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return StatusCode(StatusCodes.Status413PayloadTooLarge, Fail("O CSV excede 5 MB."));
        }

        var parsed = ParseCsv(csv, tenantId);
        if (parsed.Errors.Count > 0)
            return BadRequest(new ImportResult(0, parsed.Errors));

        var imported = await assets.CreateManyAsync(tenantId, parsed.Assets, cancellationToken);
        return Ok(new ImportResult(imported, []));
    }

    internal static (List<Asset> Assets, List<string> Errors) ParseCsv(string csv, Guid tenantId)
    {
        var result = new List<Asset>();
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(csv))
            return (result, ["O CSV não pode estar vazio."]);

        using var reader = new StringReader(csv);
        var header = reader.ReadLine();
        if (header is null)
            return (result, ["Cabeçalho CSV ausente."]);

        var names = SplitCsv(header).Select(value => value.Trim().ToLowerInvariant()).ToArray();
        if (RequiredColumns.Any(column => !names.Contains(column)) || names.Distinct().Count() != names.Length)
            return (result, [$"O CSV deve conter exatamente uma vez as colunas: {string.Join(", ", RequiredColumns)}."]);

        var line = 1;
        string? row;
        while ((row = reader.ReadLine()) is not null)
        {
            line++;
            if (string.IsNullOrWhiteSpace(row))
                continue;
            if (result.Count + errors.Count >= MaxImportRows)
                return ([], [$"O CSV excede o limite de {MaxImportRows} linhas."]);

            var values = SplitCsv(row);
            if (values.Count != names.Length)
            {
                errors.Add($"Linha {line}: número de colunas inválido.");
                continue;
            }

            var fields = names.Zip(values, (name, value) => (name, value: value.Trim()))
                .ToDictionary(field => field.name, field => field.value);
            var lineErrors = new List<string>();
            if (string.IsNullOrWhiteSpace(fields["name"]) || fields["name"].Length > 200)
                lineErrors.Add("name obrigatório (até 200 caracteres)");
            if (!int.TryParse(fields["criticality"], NumberStyles.Integer, CultureInfo.InvariantCulture, out var criticality)
                || criticality is < 1 or > 5)
                lineErrors.Add("criticality deve ser 1–5");
            if (!TryBool(fields["internetexposed"], out var internetExposed))
                lineErrors.Add("internetexposed inválido");
            if (!TryBool(fields["datasensitive"], out var dataSensitive))
                lineErrors.Add("datasensitive inválido");
            if (fields["hostname"].Length > 255 || fields["ipaddress"].Length > 45
                || fields["operatingsystem"].Length > 200 || fields["owner"].Length > 200)
                lineErrors.Add("campo excede o tamanho máximo");

            if (lineErrors.Count > 0)
            {
                errors.Add($"Linha {line}: {string.Join("; ", lineErrors)}.");
                continue;
            }

            result.Add(new Asset
            {
                TenantId = tenantId,
                Name = fields["name"],
                HostName = EmptyToNull(fields["hostname"]),
                IpAddress = EmptyToNull(fields["ipaddress"]),
                OperatingSystem = EmptyToNull(fields["operatingsystem"]),
                Owner = EmptyToNull(fields["owner"]),
                Criticality = criticality,
                InternetExposed = internetExposed,
                DataSensitive = dataSensitive
            });
        }

        if (result.Count == 0 && errors.Count == 0)
            errors.Add("O CSV não contém linhas de dados.");
        return (result, errors);
    }

    internal static bool TryBool(string value, out bool result)
    {
        switch (value.Trim().ToLowerInvariant())
        {
            case "true" or "1" or "yes" or "sim" or "s" or "y":
                result = true;
                return true;
            case "false" or "0" or "no" or "não" or "nao" or "n":
                result = false;
                return true;
            default:
                result = false;
                return false;
        }
    }

    private static ImportResult Fail(string error) => new(0, [error]);

    private static string? Validate(AssetRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Name) || request.Name.Trim().Length > 200)
            return "Name é obrigatório (até 200 caracteres).";
        if (request.Criticality is < 1 or > 5)
            return "Criticality deve estar entre 1 e 5.";
        if (request.HostName?.Length > 255 || request.IpAddress?.Length > 45
            || request.OperatingSystem?.Length > 200 || request.Owner?.Length > 200)
            return "Campo excede o tamanho máximo.";
        return null;
    }

    private static Asset ToAsset(AssetRequest request, Guid tenantId) => new()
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

    private static string? EmptyToNull(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    internal static List<string> SplitCsv(string line)
    {
        var fields = new List<string>();
        var current = new StringBuilder();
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
