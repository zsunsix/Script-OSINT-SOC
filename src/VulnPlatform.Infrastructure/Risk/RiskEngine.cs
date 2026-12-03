using System.Text.Json;
using Microsoft.Extensions.Logging;
using Npgsql;
using NpgsqlTypes;
using VulnPlatform.Domain;

namespace VulnPlatform.Infrastructure.Risk;

public sealed record RiskRunResult(int Tenants, int Findings, int Resolved);

/// <summary>
/// Correlaciona software instalado com as faixas de versão do catálogo e grava os achados de cada tenant.
/// Cada tenant é processado na sua própria transação, com app.tenant_id configurado (RLS), sem BYPASSRLS.
/// </summary>
public sealed class RiskEngine(NpgsqlDataSource dataSource, ILogger<RiskEngine> logger)
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public async Task<RiskRunResult> RunAsync(CancellationToken cancellationToken)
    {
        var tenants = new List<Guid>();
        await using (var command = dataSource.CreateCommand("SELECT * FROM active_tenants()"))
        await using (var reader = await command.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
                tenants.Add(reader.GetGuid(0));
        }

        var total = 0;
        var resolved = 0;
        foreach (var tenantId in tenants)
        {
            try
            {
                var (findings, closed) = await RunTenantAsync(tenantId, cancellationToken);
                total += findings;
                resolved += closed;
                logger.LogInformation("Tenant {TenantId}: {Findings} achados ativos, {Resolved} resolvidos", tenantId, findings, closed);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                // Falha de um tenant não impede os demais; a transação dele é revertida.
                logger.LogError(exception, "Falha ao calcular risco do tenant {TenantId}", tenantId);
            }
        }

        return new RiskRunResult(tenants.Count, total, resolved);
    }

    public async Task<(int Findings, int Resolved)> RunTenantAsync(Guid tenantId, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await using (var set = new NpgsqlCommand("SELECT set_config('app.tenant_id', $1, true)", connection, transaction))
        {
            set.Parameters.AddWithValue(tenantId.ToString());
            await set.ExecuteNonQueryAsync(cancellationToken);
        }

        var runStartedAt = DateTimeOffset.UtcNow;
        var software = await LoadSoftwareAsync(connection, transaction, cancellationToken);
        var catalog = await LoadCatalogAsync(connection, transaction, software, cancellationToken);

        var upserts = 0;
        foreach (var item in software)
        {
            if (!catalog.TryGetValue((item.Vendor, item.Product), out var matches))
                continue;

            foreach (var cve in matches.Where(match => match.Match.Matches(item.Version)).GroupBy(match => match.Match.CveId))
            {
                var info = cve.First();
                var breakdown = RiskCalculator.Calculate(new RiskInput(
                    info.CvssScore, info.CvssVector, info.InKev, info.Exploit,
                    item.InternetExposed, item.Criticality, item.DataSensitive));
                await UpsertFindingAsync(connection, transaction, tenantId, item, cve.Key, breakdown, runStartedAt, cancellationToken);
                upserts++;
            }
        }

        // Achados abertos que não foram vistos nesta execução deixaram de casar (software removido/atualizado
        // ou catálogo corrigido): marca como resolvidos. Accepted/FalsePositive são decisões do analista e ficam.
        int resolved;
        await using (var close = new NpgsqlCommand(
            "UPDATE findings SET status = 'Resolved' WHERE status = 'Open' AND last_seen_at < $1", connection, transaction))
        {
            close.Parameters.AddWithValue(runStartedAt);
            resolved = await close.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
        return (upserts, resolved);
    }

    private static async Task<List<SoftwareRow>> LoadSoftwareAsync(
        NpgsqlConnection connection, NpgsqlTransaction transaction, CancellationToken cancellationToken)
    {
        var rows = new List<SoftwareRow>();
        await using var command = new NpgsqlCommand(
            """
            SELECT s.id, s.asset_id, s.vendor, s.product, s.version, a.criticality, a.internet_exposed, a.data_sensitive
            FROM asset_software s JOIN assets a ON a.id = s.asset_id
            """, connection, transaction);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            rows.Add(new SoftwareRow(
                reader.GetGuid(0), reader.GetGuid(1), reader.GetString(2), reader.GetString(3), reader.GetString(4),
                reader.GetInt32(5), reader.GetBoolean(6), reader.GetBoolean(7)));
        }

        return rows;
    }

    private static async Task<Dictionary<(string Vendor, string Product), List<CatalogMatch>>> LoadCatalogAsync(
        NpgsqlConnection connection, NpgsqlTransaction transaction, List<SoftwareRow> software, CancellationToken cancellationToken)
    {
        var result = new Dictionary<(string, string), List<CatalogMatch>>();
        var pairs = software.Select(item => (item.Vendor, item.Product)).Distinct().ToList();
        if (pairs.Count == 0)
            return result;

        await using var command = new NpgsqlCommand(
            """
            SELECT m.cve_id, m.vendor, m.product, m.version, m.version_start_including, m.version_start_excluding,
                   m.version_end_including, m.version_end_excluding,
                   c.cvss_score, c.cvss_vector, c.exploit_reference, (k.cve_id IS NOT NULL) AS in_kev
            FROM cve_cpe_matches m
            JOIN unnest($1::text[], $2::text[]) AS p(vendor, product) ON p.vendor = m.vendor AND p.product = m.product
            JOIN cves c ON c.cve_id = m.cve_id
            LEFT JOIN kev_entries k ON k.cve_id = m.cve_id
            WHERE m.part = 'a'
            """, connection, transaction);
        command.Parameters.Add(new NpgsqlParameter { Value = pairs.Select(pair => pair.Vendor).ToArray(), NpgsqlDbType = NpgsqlDbType.Array | NpgsqlDbType.Text });
        command.Parameters.Add(new NpgsqlParameter { Value = pairs.Select(pair => pair.Product).ToArray(), NpgsqlDbType = NpgsqlDbType.Array | NpgsqlDbType.Text });

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            var match = new CpeMatch(
                reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                NullableString(reader, 4), NullableString(reader, 5), NullableString(reader, 6), NullableString(reader, 7));
            var key = (match.Vendor, match.Product);
            if (!result.TryGetValue(key, out var list))
                result[key] = list = [];
            list.Add(new CatalogMatch(
                match,
                reader.IsDBNull(8) ? null : reader.GetDecimal(8),
                NullableString(reader, 9),
                reader.GetBoolean(10),
                reader.GetBoolean(11)));
        }

        return result;
    }

    private static async Task UpsertFindingAsync(
        NpgsqlConnection connection, NpgsqlTransaction transaction, Guid tenantId, SoftwareRow software, string cveId,
        RiskBreakdown breakdown, DateTimeOffset seenAt, CancellationToken cancellationToken)
    {
        await using var command = new NpgsqlCommand(
            """
            INSERT INTO findings (id, tenant_id, asset_id, software_id, cve_id, risk_score, risk_breakdown, status,
                                  first_seen_at, last_seen_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, 'Open', $8, $8)
            ON CONFLICT (software_id, cve_id) DO UPDATE SET
                risk_score = EXCLUDED.risk_score,
                risk_breakdown = EXCLUDED.risk_breakdown,
                last_seen_at = EXCLUDED.last_seen_at,
                status = CASE WHEN findings.status = 'Resolved' THEN 'Open' ELSE findings.status END
            """, connection, transaction);
        command.Parameters.AddWithValue(Guid.NewGuid());
        command.Parameters.AddWithValue(tenantId);
        command.Parameters.AddWithValue(software.AssetId);
        command.Parameters.AddWithValue(software.Id);
        command.Parameters.AddWithValue(cveId);
        command.Parameters.AddWithValue(breakdown.Total);
        command.Parameters.Add(new NpgsqlParameter { Value = JsonSerializer.Serialize(breakdown, JsonOptions), NpgsqlDbType = NpgsqlDbType.Jsonb });
        command.Parameters.AddWithValue(seenAt);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static string? NullableString(NpgsqlDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private sealed record SoftwareRow(
        Guid Id, Guid AssetId, string Vendor, string Product, string Version,
        int Criticality, bool InternetExposed, bool DataSensitive);

    private sealed record CatalogMatch(CpeMatch Match, decimal? CvssScore, string? CvssVector, bool Exploit, bool InKev);
}
