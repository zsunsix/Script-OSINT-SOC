using System.Security.Claims;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using VulnPlatform.Api;
using VulnPlatform.Application;
using VulnPlatform.Infrastructure;

var builder = WebApplication.CreateBuilder(args);

// Limite global de corpo (1 MB); a importação CSV eleva para 5 MB via [RequestSizeLimit].
builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxRequestBodySize = 1 * 1024 * 1024;
    options.Limits.MaxRequestHeadersTotalSize = 32 * 1024;
    options.AddServerHeader = false;
});

builder.Services.AddControllers();
var connectionString = builder.Configuration.GetConnectionString("Default")
    ?? throw new InvalidOperationException("ConnectionStrings:Default must be configured.");
builder.Services.AddDbContext<VulnDbContext>(options =>
    options.UseNpgsql(connectionString).UseSnakeCaseNamingConvention());
builder.Services.AddScoped<IAssetStore, PostgresAssetStore>();
builder.Services.AddScoped<ISoftwareStore, PostgresSoftwareStore>();
builder.Services.AddScoped<IFindingStore, PostgresFindingStore>();
builder.Services.AddScoped<ICatalogStore, PostgresCatalogStore>();
builder.Services.AddSingleton<RefreshTokenStore>();

var jwtSettings = JwtSettings.FromConfiguration(builder.Configuration, builder.Environment);
builder.Services.AddSingleton(jwtSettings);
var adminSettings = AdminSettings.FromConfiguration(builder.Configuration);
builder.Services.AddSingleton(adminSettings);

var oidcAuthority = builder.Configuration["Oidc:Authority"];
var oidcAudience = builder.Configuration["Oidc:Audience"];
var oidcConfigured = !string.IsNullOrWhiteSpace(oidcAuthority);
if (oidcConfigured && string.IsNullOrWhiteSpace(oidcAudience))
    throw new InvalidOperationException("Oidc:Audience is required when Oidc:Authority is configured.");
// Claim do token OIDC que carrega o tenant DA PLATAFORMA. Nunca o "tid" do Entra (que é o diretório do IdP).
var oidcTenantClaim = builder.Configuration["Oidc:TenantClaim"] ?? "vp_tenant";

var authentication = builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultAuthenticateScheme = "DynamicBearer";
        options.DefaultChallengeScheme = "DynamicBearer";
    })
    .AddPolicyScheme("DynamicBearer", "DynamicBearer", options =>
    {
        options.ForwardDefaultSelector = context =>
        {
            if (!oidcConfigured)
                return JwtBearerDefaults.AuthenticationScheme;

            var authorization = context.Request.Headers.Authorization.ToString();
            if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                return JwtBearerDefaults.AuthenticationScheme;

            var token = authorization["Bearer ".Length..].Trim();
            var handler = new Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler();
            if (!handler.CanReadToken(token))
                return JwtBearerDefaults.AuthenticationScheme;

            // Só roteia; a validação (assinatura, emissor, audiência) acontece no esquema escolhido.
            return handler.ReadJsonWebToken(token).Issuer == JwtSettings.Issuer
                ? JwtBearerDefaults.AuthenticationScheme
                : "Oidc";
        };
    })
    .AddJwtBearer(options =>
    {
        options.RequireHttpsMetadata = builder.Environment.IsProduction();
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = JwtSettings.Issuer,
            ValidAudience = JwtSettings.Audience,
            IssuerSigningKey = jwtSettings.SecurityKey,
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
            RoleClaimType = "role",
            NameClaimType = "sub",
            ClockSkew = TimeSpan.FromMinutes(1)
        };
    });

if (oidcConfigured)
{
    authentication.AddJwtBearer("Oidc", options =>
    {
        options.Authority = oidcAuthority;
        options.Audience = oidcAudience;
        options.RequireHttpsMetadata = builder.Environment.IsProduction();
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidAudience = oidcAudience,
            RoleClaimType = "roles",
            NameClaimType = "sub"
        };
        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = context =>
            {
                // Remove o "tid" do IdP e só aceita o tenant da plataforma vindo da claim configurada.
                var identity = (ClaimsIdentity)context.Principal!.Identity!;
                foreach (var claim in identity.FindAll(TenantClaims.TenantId).ToList())
                    identity.RemoveClaim(claim);

                var tenant = identity.FindFirst(oidcTenantClaim)?.Value;
                if (!Guid.TryParse(tenant, out var tenantId))
                {
                    context.Fail($"Token OIDC sem a claim de tenant '{oidcTenantClaim}'.");
                    return Task.CompletedTask;
                }

                identity.AddClaim(new Claim(TenantClaims.TenantId, tenantId.ToString()));
                return Task.CompletedTask;
            }
        };
    });
}

builder.Services.AddAuthorizationBuilder()
    .AddPolicy("InventoryWriter", policy => policy.RequireRole("Administrador", "Analista"))
    .AddPolicy("Administration", policy => policy.RequireRole("Administrador"));

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    // Por usuário autenticado (sub) ou, se anônimo, por IP.
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
    {
        var key = context.User.FindFirst("sub")?.Value
            ?? context.Connection.RemoteIpAddress?.ToString()
            ?? "unknown";
        return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 300,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        });
    });
    options.AddPolicy("auth", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 20, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
    options.AddPolicy("admin", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(5), QueueLimit = 0 }));
    options.AddPolicy("public", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 120, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
    options.AddPolicy("import", context => RateLimitPartition.GetFixedWindowLimiter(
        context.User.FindFirst("sub")?.Value ?? context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
});

var allowedOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>() ?? [];
builder.Services.AddCors(options => options.AddDefaultPolicy(policy =>
{
    if (allowedOrigins.Length > 0)
        policy.WithOrigins(allowedOrigins).AllowAnyHeader().WithMethods("GET", "POST", "PUT", "PATCH", "DELETE");
}));

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    // Proxies confiáveis devem ser declarados em ForwardedHeaders:KnownProxies (lista de IPs).
    foreach (var proxy in builder.Configuration.GetSection("ForwardedHeaders:KnownProxies").Get<string[]>() ?? [])
    {
        if (System.Net.IPAddress.TryParse(proxy, out var address))
            options.KnownProxies.Add(address);
    }
    // Ou redes inteiras (CIDR), p.ex. a rede Docker onde roda o proxy reverso.
    foreach (var network in builder.Configuration.GetSection("ForwardedHeaders:KnownNetworks").Get<string[]>() ?? [])
        options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(network));
    options.ForwardLimit = 1;
});

builder.Services.AddHealthChecks().AddCheck<DatabaseHealthCheck>("postgresql");

var app = builder.Build();

app.UseForwardedHeaders();
app.UseMiddleware<SecurityHeadersMiddleware>();
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler(errorApp => errorApp.Run(context =>
    {
        context.Response.StatusCode = StatusCodes.Status500InternalServerError;
        return context.Response.WriteAsJsonAsync(new { error = "Erro interno." });
    }));
    app.UseHsts();
}

if (app.Configuration.GetValue("HttpsRedirection", false))
    app.UseHttpsRedirection();

app.UseDefaultFiles();
app.UseStaticFiles();
app.UseCors();
app.UseAuthentication();
app.UseRateLimiter();
app.UseAuthorization();
app.MapControllers();
app.MapHealthChecks("/health").DisableRateLimiting();
app.MapGet("/api/info", (IWebHostEnvironment env) => Results.Ok(new
{
    name = "VulnPlatform",
    environment = env.EnvironmentName,
    devLogin = env.IsDevelopment(),
    adminLogin = adminSettings.Enabled
})).AllowAnonymous();

app.Run();

public partial class Program;
