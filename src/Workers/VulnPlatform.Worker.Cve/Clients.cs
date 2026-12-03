using System.Globalization;
using System.Net.Http.Headers;
using Microsoft.Extensions.Options;
using VulnPlatform.Infrastructure.Catalog;

namespace VulnPlatform.Worker.Cve;

public sealed class NvdOptions
{
    public bool Enabled { get; set; } = true;
    public string? ApiKey { get; set; }
    /// <summary>Carga completa inicial (~300 mil CVEs). Se false, a primeira execução busca só os últimos 120 dias.</summary>
    public bool FullLoad { get; set; } = true;
    public int PageSize { get; set; } = 2000;
    public int IntervalMinutes { get; set; } = 120;
}

public sealed class KevOptions
{
    public bool Enabled { get; set; } = true;
    public int IntervalMinutes { get; set; } = 720;
}

public sealed class NvdClient(HttpClient http, IOptions<NvdOptions> options)
{
    /// <summary>Intervalo entre requisições exigido pelo NVD: 5 req/30 s sem chave, 50 req/30 s com chave.</summary>
    public TimeSpan RequestDelay => string.IsNullOrWhiteSpace(options.Value.ApiKey)
        ? TimeSpan.FromSeconds(6.5)
        : TimeSpan.FromSeconds(0.7);

    public async Task<NvdPage> GetPageAsync(
        int startIndex, DateTimeOffset? modifiedFrom, DateTimeOffset? modifiedTo, CancellationToken cancellationToken)
    {
        var pageSize = Math.Clamp(options.Value.PageSize, 1, 2000);
        var query = $"rest/json/cves/2.0?startIndex={startIndex}&resultsPerPage={pageSize}";
        if (modifiedFrom is { } from && modifiedTo is { } to)
            query += $"&lastModStartDate={Format(from)}&lastModEndDate={Format(to)}";

        using var request = new HttpRequestMessage(HttpMethod.Get, query);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (!string.IsNullOrWhiteSpace(options.Value.ApiKey))
            request.Headers.Add("apiKey", options.Value.ApiKey);

        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        return NvdParser.Parse(stream);
    }

    private static string Format(DateTimeOffset value) =>
        Uri.EscapeDataString(value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture));
}

public sealed class KevClient(HttpClient http)
{
    public async Task<IReadOnlyList<KevCatalogEntry>> GetCatalogAsync(CancellationToken cancellationToken)
    {
        using var response = await http.GetAsync(
            "sites/default/files/feeds/known_exploited_vulnerabilities.json",
            HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        return NvdParser.ParseKev(stream);
    }
}
