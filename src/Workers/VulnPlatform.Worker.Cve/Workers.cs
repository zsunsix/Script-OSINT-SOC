using System.Globalization;
using Microsoft.Extensions.Options;
using VulnPlatform.Infrastructure.Catalog;

namespace VulnPlatform.Worker.Cve;

/// <summary>
/// Sincroniza o NVD. Carga completa paginada (checkpoint = próximo startIndex) e depois incremental por
/// lastModified em janelas de até 120 dias (limite da API). O checkpoint só avança após gravar a página.
/// </summary>
public sealed class NvdSyncWorker(
    NvdClient client, CatalogRepository repository, IOptions<NvdOptions> options, ILogger<NvdSyncWorker> logger)
    : BackgroundService
{
    private const string Source = "nvd";
    private const string FullPrefix = "full:";
    private static readonly TimeSpan MaxWindow = TimeSpan.FromDays(119);
    private static readonly TimeSpan Overlap = TimeSpan.FromMinutes(15);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.Enabled)
        {
            logger.LogInformation("Sincronização NVD desabilitada (Nvd:Enabled=false).");
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await SyncAsync(stoppingToken);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                logger.LogError(exception, "Falha na sincronização NVD; nova tentativa no próximo ciclo.");
            }

            await Task.Delay(TimeSpan.FromMinutes(Math.Max(5, options.Value.IntervalMinutes)), stoppingToken);
        }
    }

    private async Task SyncAsync(CancellationToken cancellationToken)
    {
        var state = await repository.GetStateAsync(Source, cancellationToken);

        if (state.LastSuccess is null && options.Value.FullLoad)
        {
            await FullLoadAsync(state, cancellationToken);
            return;
        }

        var from = state.LastSuccess?.Subtract(Overlap) ?? DateTimeOffset.UtcNow.Subtract(MaxWindow);
        var end = DateTimeOffset.UtcNow;
        while (from < end)
        {
            var to = from + MaxWindow < end ? from + MaxWindow : end;
            var count = await SyncWindowAsync(from, to, cancellationToken);
            await repository.SaveStateAsync(new SyncState(Source, null, to), cancellationToken);
            logger.LogInformation("NVD incremental {From:o}..{To:o}: {Count} CVEs", from, to, count);
            from = to;
        }
    }

    private async Task FullLoadAsync(SyncState state, CancellationToken cancellationToken)
    {
        // Cursor "full:<startIndex>:<início da carga>": retoma do ponto onde parou após reinício.
        var startIndex = 0;
        var loadStartedAt = DateTimeOffset.UtcNow;
        if (state.Cursor is { } cursor && cursor.StartsWith(FullPrefix, StringComparison.Ordinal))
        {
            var parts = cursor[FullPrefix.Length..].Split(':', 2);
            if (parts.Length == 2
                && int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var savedIndex)
                && DateTimeOffset.TryParse(parts[1], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var savedStart))
            {
                startIndex = savedIndex;
                loadStartedAt = savedStart;
            }
        }

        logger.LogInformation("Carga completa do NVD a partir do índice {StartIndex}", startIndex);
        while (true)
        {
            var page = await client.GetPageAsync(startIndex, null, null, cancellationToken);
            var next = page.StartIndex + page.ResultsPerPage;
            var finished = page.ResultsPerPage == 0 || next >= page.TotalResults;
            var checkpoint = finished
                // Fim: marca sucesso com o instante em que a carga começou (alterações durante a carga entram no incremental).
                ? new SyncState(Source, null, loadStartedAt)
                : new SyncState(Source, $"{FullPrefix}{next}:{loadStartedAt:o}", null);
            await repository.UpsertCvesAsync(page.Cves, checkpoint, cancellationToken);
            logger.LogInformation("NVD: {Done}/{Total} CVEs", Math.Min(next, page.TotalResults), page.TotalResults);

            if (finished)
                return;
            startIndex = next;
            await Task.Delay(client.RequestDelay, cancellationToken);
        }
    }

    private async Task<int> SyncWindowAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken cancellationToken)
    {
        var startIndex = 0;
        var count = 0;
        while (true)
        {
            var page = await client.GetPageAsync(startIndex, from, to, cancellationToken);
            await repository.UpsertCvesAsync(page.Cves, null, cancellationToken);
            count += page.Cves.Count;
            startIndex = page.StartIndex + page.ResultsPerPage;
            await Task.Delay(client.RequestDelay, cancellationToken);
            if (page.ResultsPerPage == 0 || startIndex >= page.TotalResults)
                return count;
        }
    }
}

/// <summary>Baixa o catálogo CISA KEV completo e substitui a tabela kev_entries numa transação.</summary>
public sealed class KevSyncWorker(
    KevClient client, CatalogRepository repository, IOptions<KevOptions> options, ILogger<KevSyncWorker> logger)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.Enabled)
        {
            logger.LogInformation("Sincronização KEV desabilitada (Kev:Enabled=false).");
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var entries = await client.GetCatalogAsync(stoppingToken);
                // Proteção contra resposta truncada/vazia: não apaga o catálogo existente.
                if (entries.Count < 100)
                    throw new InvalidDataException($"Catálogo KEV suspeito: apenas {entries.Count} entradas.");

                await repository.ReplaceKevAsync(entries, new SyncState("kev", null, DateTimeOffset.UtcNow), stoppingToken);
                logger.LogInformation("KEV sincronizado: {Count} entradas", entries.Count);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                logger.LogError(exception, "Falha na sincronização KEV; nova tentativa no próximo ciclo.");
            }

            await Task.Delay(TimeSpan.FromMinutes(Math.Max(30, options.Value.IntervalMinutes)), stoppingToken);
        }
    }
}
