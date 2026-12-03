using Polly;
using Microsoft.Extensions.Http.Resilience;
using Npgsql;
using VulnPlatform.Infrastructure.Catalog;
using VulnPlatform.Worker.Cve;

var builder = Host.CreateApplicationBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("Default")
    ?? throw new InvalidOperationException("ConnectionStrings:Default must be configured.");
builder.Services.AddSingleton(NpgsqlDataSource.Create(connectionString));
builder.Services.AddSingleton<CatalogRepository>();
builder.Services.Configure<NvdOptions>(builder.Configuration.GetSection("Nvd"));
builder.Services.Configure<KevOptions>(builder.Configuration.GetSection("Kev"));

// Hosts fixos (sem URL configurável) para não abrir SSRF via configuração/entrada.
builder.Services.AddHttpClient<NvdClient>(client =>
    {
        client.BaseAddress = new Uri("https://services.nvd.nist.gov/");
        client.DefaultRequestHeaders.UserAgent.ParseAdd("VulnPlatform-CatalogSync/1.0");
        client.Timeout = Timeout.InfiniteTimeSpan; // controlado pelo pipeline de resiliência
    })
    .AddResilienceHandler("nvd", ConfigureResilience);
builder.Services.AddHttpClient<KevClient>(client =>
    {
        client.BaseAddress = new Uri("https://www.cisa.gov/");
        client.DefaultRequestHeaders.UserAgent.ParseAdd("VulnPlatform-CatalogSync/1.0");
        client.Timeout = Timeout.InfiniteTimeSpan;
    })
    .AddResilienceHandler("kev", ConfigureResilience);

builder.Services.AddHostedService<NvdSyncWorker>();
builder.Services.AddHostedService<KevSyncWorker>();

builder.Build().Run();

static void ConfigureResilience(ResiliencePipelineBuilder<HttpResponseMessage> pipeline)
{
    pipeline.AddRetry(new HttpRetryStrategyOptions
    {
        MaxRetryAttempts = 5,
        Delay = TimeSpan.FromSeconds(10),
        BackoffType = DelayBackoffType.Exponential,
        UseJitter = true
    });
    pipeline.AddTimeout(TimeSpan.FromMinutes(2));
}
