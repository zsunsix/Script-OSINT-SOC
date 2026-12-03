using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using VulnPlatform.Infrastructure.Catalog;
using VulnPlatform.Infrastructure.Risk;

namespace VulnPlatform.Infrastructure.Tests;

/// <summary>
/// Testes contra um PostgreSQL com 000_roles, 001, 002 e o seed aplicados (job "db-rls" do CI).
/// Defina VULN_TEST_API_CONNECTION e VULN_TEST_WORKER_CONNECTION; sem elas os testes são ignorados.
/// </summary>
public sealed class PostgresFactAttribute : FactAttribute
{
    public PostgresFactAttribute()
    {
        if (PostgresIntegrationTests.ApiConnection is null || PostgresIntegrationTests.WorkerConnection is null)
            Skip = "Defina VULN_TEST_API_CONNECTION e VULN_TEST_WORKER_CONNECTION para rodar os testes de integração.";
    }
}

public sealed class PostgresIntegrationTests
{
    public static readonly string? ApiConnection = Environment.GetEnvironmentVariable("VULN_TEST_API_CONNECTION");
    public static readonly string? WorkerConnection = Environment.GetEnvironmentVariable("VULN_TEST_WORKER_CONNECTION");
    private const string AdminKey = "integration-test-admin-key-0123456789";

    [PostgresFact]
    public async Task RiskEngineCreatesAndResolvesFindingsUnderRls()
    {
        var tenant = Guid.NewGuid();
        var product = $"vp_test_{Guid.NewGuid():N}"[..30];
        var cveId = $"CVE-2099-{Random.Shared.Next(10000, 99999)}";
        await using var worker = NpgsqlDataSource.Create(WorkerConnection!);
        await using var api = NpgsqlDataSource.Create(ApiConnection!);
        var catalog = new CatalogRepository(worker);
        var engine = new RiskEngine(worker, NullLogger<RiskEngine>.Instance);

        await catalog.UpsertCvesAsync([Cve(cveId, product, endExcluding: "2.0")], null, CancellationToken.None);
        var assetId = await InsertAssetWithSoftwareAsync(api, tenant, product, "1.5.0");

        var (findings, _) = await engine.RunTenantAsync(tenant, CancellationToken.None);
        Assert.Equal(1, findings);
        Assert.Equal(("Open", 66), await ReadFindingAsync(api, tenant, cveId));

        // Catálogo corrigido: a versão instalada deixa de ser afetada -> achado resolvido.
        await catalog.UpsertCvesAsync([Cve(cveId, product, endExcluding: "1.0")], null, CancellationToken.None);
        var (_, resolved) = await engine.RunTenantAsync(tenant, CancellationToken.None);
        Assert.Equal(1, resolved);
        Assert.Equal("Resolved", (await ReadFindingAsync(api, tenant, cveId)).Status);

        // Outro tenant não enxerga nada disso.
        Assert.Null(await TryReadFindingAsync(api, Guid.NewGuid(), cveId));

        await using var cleanup = await OpenTenantAsync(api, tenant);
        await new NpgsqlCommand($"DELETE FROM assets WHERE id = '{assetId}'", cleanup.Connection, cleanup.Transaction)
            .ExecuteNonQueryAsync();
        await cleanup.Transaction.CommitAsync();
    }

    [PostgresFact]
    public async Task ApiEndToEndWithSeedAndTenantIsolation()
    {
        await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.UseSetting("ConnectionStrings:Default", ApiConnection);
            builder.UseSetting("Admin:Key", AdminKey);
            builder.UseSetting("Admin:TenantId", "22222222-2222-2222-2222-222222222222");
        });
        var client = factory.CreateClient();

        // Catálogo público: sem token.
        var search = await client.GetFromJsonAsync<JsonElement>("/api/catalog/cves?product=log4j&kev=true");
        Assert.Contains(search.GetProperty("items").EnumerateArray(), item => item.GetProperty("cveId").GetString() == "CVE-2021-44228");
        var detail = await client.GetFromJsonAsync<JsonElement>("/api/catalog/cves/cve-2021-44228");
        Assert.True(detail.GetProperty("kev").GetProperty("knownRansomware").GetBoolean());
        Assert.NotEmpty(detail.GetProperty("affected").EnumerateArray());
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/catalog/cves/not-a-cve")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/catalog/stats")).StatusCode);

        // Chave de administrador: errada é recusada; certa dá acesso ao tenant configurado.
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("/auth/admin", new { key = "errada" })).StatusCode);
        var adminLogin = await client.PostAsJsonAsync("/auth/admin", new { key = AdminKey });
        adminLogin.EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            (await adminLogin.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString());
        var adminAssets = await client.GetFromJsonAsync<JsonElement>("/api/assets");
        Assert.All(adminAssets.EnumerateArray(), asset =>
            Assert.Equal("22222222-2222-2222-2222-222222222222", asset.GetProperty("tenantId").GetString()));
        client.DefaultRequestHeaders.Authorization = null;

        var alfa = await TokenAsync(client, "11111111-1111-1111-1111-111111111111", "Analista");
        var beta = await TokenAsync(client, "22222222-2222-2222-2222-222222222222", "Visualizador");

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", beta);
        var betaAssets = await client.GetFromJsonAsync<JsonElement>("/api/assets");
        Assert.All(betaAssets.EnumerateArray(), asset =>
            Assert.Equal("22222222-2222-2222-2222-222222222222", asset.GetProperty("tenantId").GetString()));
        Assert.Equal(HttpStatusCode.NotFound,
            (await client.GetAsync("/api/assets/a1a1a1a1-0000-0000-0000-000000000001")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await client.PostAsJsonAsync("/api/assets", new { name = "x", criticality = 1 })).StatusCode);

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", alfa);
        var created = await client.PostAsJsonAsync("/api/assets", new { name = "IT asset", criticality = 2 });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var assetId = (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetString();

        var software = await client.PostAsJsonAsync($"/api/assets/{assetId}/software",
            new { vendor = "Apache", product = "HTTP Server", version = "2.4.49" });
        Assert.Equal("http_server", (await software.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("product").GetString());

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/dashboard/kpis")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/assets/{assetId}")).StatusCode);

        client.DefaultRequestHeaders.Authorization = null;
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/assets")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health")).StatusCode);
    }

    private static async Task<string> TokenAsync(HttpClient client, string tenantId, string role)
    {
        var response = await client.PostAsJsonAsync("/auth/dev/token", new { tenantId, role });
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString()!;
    }

    private static CatalogCve Cve(string id, string product, string endExcluding) => new(
        id, "teste", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 9.8m,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CRITICAL", false,
        [new CatalogCpeMatch($"cpe:2.3:a:vp_test:{product}:*:*:*:*:*:*:*:*", 'a', "vp_test", product, "*", "1.0", null, null, endExcluding)]);

    private static async Task<Guid> InsertAssetWithSoftwareAsync(NpgsqlDataSource api, Guid tenant, string product, string version)
    {
        var assetId = Guid.NewGuid();
        await using var scope = await OpenTenantAsync(api, tenant);
        await using (var asset = new NpgsqlCommand(
            "INSERT INTO assets (id, tenant_id, name, criticality, internet_exposed, data_sensitive, created_at, updated_at) " +
            "VALUES ($1, $2, 'it', 5, true, false, now(), now())", scope.Connection, scope.Transaction))
        {
            asset.Parameters.AddWithValue(assetId);
            asset.Parameters.AddWithValue(tenant);
            await asset.ExecuteNonQueryAsync();
        }

        await using (var software = new NpgsqlCommand(
            "INSERT INTO asset_software (id, tenant_id, asset_id, vendor, product, version, created_at) " +
            "VALUES ($1, $2, $3, 'vp_test', $4, $5, now())", scope.Connection, scope.Transaction))
        {
            software.Parameters.AddWithValue(Guid.NewGuid());
            software.Parameters.AddWithValue(tenant);
            software.Parameters.AddWithValue(assetId);
            software.Parameters.AddWithValue(product);
            software.Parameters.AddWithValue(version);
            await software.ExecuteNonQueryAsync();
        }

        await scope.Transaction.CommitAsync();
        return assetId;
    }

    private static async Task<(string Status, int Score)> ReadFindingAsync(NpgsqlDataSource api, Guid tenant, string cveId) =>
        await TryReadFindingAsync(api, tenant, cveId) ?? throw new InvalidOperationException("achado não encontrado");

    private static async Task<(string Status, int Score)?> TryReadFindingAsync(NpgsqlDataSource api, Guid tenant, string cveId)
    {
        await using var scope = await OpenTenantAsync(api, tenant);
        await using var command = new NpgsqlCommand(
            "SELECT status, risk_score FROM findings WHERE cve_id = $1", scope.Connection, scope.Transaction);
        command.Parameters.AddWithValue(cveId);
        await using var reader = await command.ExecuteReaderAsync();
        return await reader.ReadAsync() ? (reader.GetString(0), reader.GetInt32(1)) : null;
    }

    private static async Task<TenantConnection> OpenTenantAsync(NpgsqlDataSource dataSource, Guid tenant)
    {
        var connection = await dataSource.OpenConnectionAsync();
        var transaction = await connection.BeginTransactionAsync();
        await using var set = new NpgsqlCommand("SELECT set_config('app.tenant_id', $1, true)", connection, transaction);
        set.Parameters.AddWithValue(tenant.ToString());
        await set.ExecuteNonQueryAsync();
        return new TenantConnection(connection, transaction);
    }

    private sealed record TenantConnection(NpgsqlConnection Connection, NpgsqlTransaction Transaction) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            await Transaction.DisposeAsync();
            await Connection.DisposeAsync();
        }
    }
}
