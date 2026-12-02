using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using VulnPlatform.Api;
using VulnPlatform.Application;
using VulnPlatform.Infrastructure;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
var connectionString = builder.Configuration.GetConnectionString("Default")
    ?? throw new InvalidOperationException("ConnectionStrings:Default must be configured.");
builder.Services.AddDbContext<VulnDbContext>(options =>
    options.UseNpgsql(connectionString).UseSnakeCaseNamingConvention());
builder.Services.AddScoped<IAssetStore, PostgresAssetStore>();
builder.Services.AddSingleton<RefreshTokenStore>();

var signingKey = builder.Configuration["Jwt:SigningKey"];
if (string.IsNullOrWhiteSpace(signingKey) && builder.Environment.IsProduction())
    throw new InvalidOperationException("Jwt:SigningKey is required in production.");

signingKey ??= "development-only-key-change-before-deploy";
if (Encoding.UTF8.GetByteCount(signingKey) < 32)
    throw new InvalidOperationException("Jwt:SigningKey must contain at least 32 UTF-8 bytes.");

var signingBytes = Encoding.UTF8.GetBytes(signingKey);
var oidcAuthority = builder.Configuration["Oidc:Authority"];
var oidcAudience = builder.Configuration["Oidc:Audience"];
var oidcConfigured = !string.IsNullOrWhiteSpace(oidcAuthority);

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
            var authorization = context.Request.Headers.Authorization.ToString();
            if (!authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                return JwtBearerDefaults.AuthenticationScheme;

            var token = authorization["Bearer ".Length..].Trim();
            try
            {
                var parsed = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler().ReadJwtToken(token);
                return parsed.Issuer == "VulnPlatform"
                    ? JwtBearerDefaults.AuthenticationScheme
                    : oidcConfigured ? "Oidc" : JwtBearerDefaults.AuthenticationScheme;
            }
            catch
            {
                return JwtBearerDefaults.AuthenticationScheme;
            }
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
            ValidIssuer = "VulnPlatform",
            ValidAudience = "VulnPlatform.Api",
            IssuerSigningKey = new SymmetricSecurityKey(signingBytes),
            ClockSkew = TimeSpan.FromMinutes(1)
        };
    });

if (oidcConfigured)
{
    authentication.AddJwtBearer("Oidc", options =>
    {
        options.Authority = oidcAuthority;
        options.RequireHttpsMetadata = builder.Environment.IsProduction();
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = !string.IsNullOrWhiteSpace(oidcAudience),
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidAudience = oidcAudience
        };
    });
}

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("InventoryWriter", policy =>
        policy.RequireRole("Administrador", "Analista"));
    options.AddPolicy("Administration", policy =>
        policy.RequireRole("Administrador"));
});

builder.Services.AddHealthChecks().AddCheck<DatabaseHealthCheck>("postgresql");

var app = builder.Build();

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.MapHealthChecks("/health");

app.Run();
