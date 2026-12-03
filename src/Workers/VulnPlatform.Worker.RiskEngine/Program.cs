using Npgsql;
using VulnPlatform.Infrastructure.Risk;

var builder = Host.CreateApplicationBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("Default")
    ?? throw new InvalidOperationException("ConnectionStrings:Default must be configured.");
builder.Services.AddSingleton(NpgsqlDataSource.Create(connectionString));
builder.Services.AddSingleton<RiskEngine>();
builder.Services.AddHostedService<RiskEngineWorker>();

builder.Build().Run();

/// <summary>Roda o risk engine na inicialização e depois a cada RiskEngine:IntervalMinutes (padrão 15).</summary>
public sealed class RiskEngineWorker(RiskEngine engine, IConfiguration configuration, ILogger<RiskEngineWorker> logger)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromMinutes(Math.Max(1, configuration.GetValue("RiskEngine:IntervalMinutes", 15)));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var result = await engine.RunAsync(stoppingToken);
                logger.LogInformation(
                    "Risk engine: {Tenants} tenants, {Findings} achados ativos, {Resolved} resolvidos",
                    result.Tenants, result.Findings, result.Resolved);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                logger.LogError(exception, "Falha no risk engine; nova tentativa no próximo ciclo.");
            }

            await Task.Delay(interval, stoppingToken);
        }
    }
}
