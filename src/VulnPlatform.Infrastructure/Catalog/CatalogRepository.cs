using Npgsql;
using NpgsqlTypes;

namespace VulnPlatform.Infrastructure.Catalog;

public sealed record SyncState(string Source, string? Cursor, DateTimeOffset? LastSuccess);

/// <summary>Escrita idempotente do catálogo (cves, cve_cpe_matches, kev_entries) e dos checkpoints.</summary>
public sealed class CatalogRepository(NpgsqlDataSource dataSource)
{
    public async Task<SyncState> GetStateAsync(string source, CancellationToken cancellationToken)
    {
        await using var command = dataSource.CreateCommand(
            "SELECT cursor, last_success FROM sync_state WHERE source = $1");
        command.Parameters.AddWithValue(source);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
            return new SyncState(source, null, null);

        return new SyncState(
            source,
            reader.IsDBNull(0) ? null : reader.GetString(0),
            reader.IsDBNull(1) ? null : reader.GetFieldValue<DateTimeOffset>(1));
    }

    public async Task SaveStateAsync(SyncState state, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await SaveStateAsync(connection, null, state, cancellationToken);
    }

    /// <summary>Grava uma página de CVEs e o checkpoint na mesma transação (o cursor só avança se a página persistiu).</summary>
    public async Task UpsertCvesAsync(IReadOnlyList<CatalogCve> cves, SyncState? checkpoint, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);

        foreach (var cve in cves)
        {
            await using (var upsert = new NpgsqlCommand(
                """
                INSERT INTO cves (cve_id, description, published_at, last_modified_at, cvss_score, cvss_vector, severity,
                                  exploit_reference, updated_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
                ON CONFLICT (cve_id) DO UPDATE SET
                    description = EXCLUDED.description,
                    published_at = EXCLUDED.published_at,
                    last_modified_at = EXCLUDED.last_modified_at,
                    cvss_score = EXCLUDED.cvss_score,
                    cvss_vector = EXCLUDED.cvss_vector,
                    severity = EXCLUDED.severity,
                    exploit_reference = EXCLUDED.exploit_reference,
                    updated_at = now()
                """, connection, transaction))
            {
                upsert.Parameters.AddWithValue(cve.CveId);
                upsert.Parameters.Add(new NpgsqlParameter { Value = (object?)cve.Description ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.Text });
                upsert.Parameters.Add(new NpgsqlParameter { Value = (object?)cve.PublishedAt ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.TimestampTz });
                upsert.Parameters.Add(new NpgsqlParameter { Value = (object?)cve.LastModifiedAt ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.TimestampTz });
                upsert.Parameters.Add(new NpgsqlParameter { Value = (object?)cve.CvssScore ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.Numeric });
                upsert.Parameters.Add(new NpgsqlParameter { Value = (object?)cve.CvssVector ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.Varchar });
                upsert.Parameters.Add(new NpgsqlParameter { Value = (object?)cve.Severity ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.Varchar });
                upsert.Parameters.AddWithValue(cve.ExploitReference);
                await upsert.ExecuteNonQueryAsync(cancellationToken);
            }

            await using (var delete = new NpgsqlCommand("DELETE FROM cve_cpe_matches WHERE cve_id = $1", connection, transaction))
            {
                delete.Parameters.AddWithValue(cve.CveId);
                await delete.ExecuteNonQueryAsync(cancellationToken);
            }

            if (cve.Matches.Count == 0)
                continue;

            await using var import = await connection.BeginBinaryImportAsync(
                "COPY cve_cpe_matches (cve_id, criteria, part, vendor, product, version, version_start_including, " +
                "version_start_excluding, version_end_including, version_end_excluding) FROM STDIN (FORMAT BINARY)",
                cancellationToken);
            foreach (var match in cve.Matches)
            {
                await import.StartRowAsync(cancellationToken);
                await import.WriteAsync(cve.CveId, NpgsqlDbType.Varchar, cancellationToken);
                await import.WriteAsync(match.Criteria, NpgsqlDbType.Varchar, cancellationToken);
                await import.WriteAsync(match.Part.ToString(), NpgsqlDbType.Char, cancellationToken);
                await import.WriteAsync(match.Vendor, NpgsqlDbType.Varchar, cancellationToken);
                await import.WriteAsync(match.Product, NpgsqlDbType.Varchar, cancellationToken);
                await import.WriteAsync(match.Version, NpgsqlDbType.Varchar, cancellationToken);
                await WriteNullable(import, match.VersionStartIncluding, cancellationToken);
                await WriteNullable(import, match.VersionStartExcluding, cancellationToken);
                await WriteNullable(import, match.VersionEndIncluding, cancellationToken);
                await WriteNullable(import, match.VersionEndExcluding, cancellationToken);
            }

            await import.CompleteAsync(cancellationToken);
        }

        if (checkpoint is not null)
            await SaveStateAsync(connection, transaction, checkpoint, cancellationToken);

        await transaction.CommitAsync(cancellationToken);
    }

    /// <summary>Substitui o conteúdo do KEV (o feed da CISA é sempre o catálogo completo).</summary>
    public async Task ReplaceKevAsync(IReadOnlyList<KevCatalogEntry> entries, SyncState checkpoint, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);

        await using (var delete = new NpgsqlCommand("DELETE FROM kev_entries", connection, transaction))
            await delete.ExecuteNonQueryAsync(cancellationToken);

        await using (var import = await connection.BeginBinaryImportAsync(
            "COPY kev_entries (cve_id, vendor_project, product, date_added, due_date, known_ransomware) FROM STDIN (FORMAT BINARY)",
            cancellationToken))
        {
            foreach (var entry in entries.DistinctBy(entry => entry.CveId))
            {
                await import.StartRowAsync(cancellationToken);
                await import.WriteAsync(entry.CveId, NpgsqlDbType.Varchar, cancellationToken);
                await WriteNullable(import, entry.VendorProject, cancellationToken);
                await WriteNullable(import, entry.Product, cancellationToken);
                if (entry.DateAdded is { } added) await import.WriteAsync(added, NpgsqlDbType.Date, cancellationToken);
                else await import.WriteNullAsync(cancellationToken);
                if (entry.DueDate is { } due) await import.WriteAsync(due, NpgsqlDbType.Date, cancellationToken);
                else await import.WriteNullAsync(cancellationToken);
                await import.WriteAsync(entry.KnownRansomware, NpgsqlDbType.Boolean, cancellationToken);
            }

            await import.CompleteAsync(cancellationToken);
        }

        await SaveStateAsync(connection, transaction, checkpoint, cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }

    private static async Task SaveStateAsync(
        NpgsqlConnection connection, NpgsqlTransaction? transaction, SyncState state, CancellationToken cancellationToken)
    {
        await using var command = new NpgsqlCommand(
            """
            INSERT INTO sync_state (source, cursor, last_success, updated_at) VALUES ($1, $2, $3, now())
            ON CONFLICT (source) DO UPDATE SET cursor = EXCLUDED.cursor, last_success = EXCLUDED.last_success, updated_at = now()
            """, connection, transaction);
        command.Parameters.AddWithValue(state.Source);
        command.Parameters.Add(new NpgsqlParameter { Value = (object?)state.Cursor ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.Text });
        command.Parameters.Add(new NpgsqlParameter { Value = (object?)state.LastSuccess ?? DBNull.Value, NpgsqlDbType = NpgsqlDbType.TimestampTz });
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static Task WriteNullable(NpgsqlBinaryImporter import, string? value, CancellationToken cancellationToken) =>
        value is null
            ? import.WriteNullAsync(cancellationToken)
            : import.WriteAsync(value, NpgsqlDbType.Varchar, cancellationToken);
}
