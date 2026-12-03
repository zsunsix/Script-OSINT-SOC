using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace VulnPlatform.Api;

public static class TenantClaims
{
    public const string TenantId = "tid";

    public static bool TryGetTenantId(this ClaimsPrincipal user, out Guid tenantId) =>
        Guid.TryParse(user.FindFirst(TenantId)?.Value, out tenantId) && tenantId != Guid.Empty;
}

/// <summary>Configuração única da chave JWT local, validada na inicialização.</summary>
public sealed class JwtSettings
{
    public const string Issuer = "VulnPlatform";
    public const string Audience = "VulnPlatform.Api";
    private const string DevelopmentKey = "development-only-key-change-before-deploy";

    private JwtSettings(byte[] key) => SecurityKey = new SymmetricSecurityKey(key);

    public SymmetricSecurityKey SecurityKey { get; }

    public static JwtSettings FromConfiguration(IConfiguration configuration, IHostEnvironment environment)
    {
        var key = configuration["Jwt:SigningKey"];
        if (string.IsNullOrWhiteSpace(key))
        {
            if (!environment.IsDevelopment())
                throw new InvalidOperationException("Jwt:SigningKey is required outside Development.");
            key = DevelopmentKey;
        }
        else if (!environment.IsDevelopment() && key == DevelopmentKey)
        {
            throw new InvalidOperationException("Jwt:SigningKey must not use the development key.");
        }

        var bytes = Encoding.UTF8.GetBytes(key);
        if (bytes.Length < 32)
            throw new InvalidOperationException("Jwt:SigningKey must contain at least 32 UTF-8 bytes.");
        return new JwtSettings(bytes);
    }
}

/// <summary>
/// Refresh tokens em memória com rotação (uso único). Limitação conhecida: uma instância só, sem revogação
/// persistente; reinício invalida todos os refresh tokens.
/// </summary>
public sealed class RefreshTokenStore
{
    private const int MaxTokens = 100_000;
    private readonly ConcurrentDictionary<string, RefreshTokenRecord> tokens = new();

    public string Issue(Guid tenantId, string role, string subject)
    {
        if (tokens.Count >= MaxTokens)
            PurgeExpired();

        var raw = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        tokens[Hash(raw)] = new RefreshTokenRecord(tenantId, role, subject, DateTimeOffset.UtcNow.AddDays(7));
        return raw;
    }

    public bool Rotate(string? rawToken, out RefreshTokenRecord? record)
    {
        record = null;
        if (string.IsNullOrWhiteSpace(rawToken) || rawToken.Length > 128)
            return false;

        if (!tokens.TryRemove(Hash(rawToken), out var found) || found.ExpiresAt <= DateTimeOffset.UtcNow)
            return false;

        record = found;
        return true;
    }

    private void PurgeExpired()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var (key, value) in tokens)
        {
            if (value.ExpiresAt <= now)
                tokens.TryRemove(key, out _);
        }
    }

    private static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}

public sealed record RefreshTokenRecord(Guid TenantId, string Role, string Subject, DateTimeOffset ExpiresAt);

public sealed class SecurityHeadersMiddleware(RequestDelegate next)
{
    public Task InvokeAsync(HttpContext context)
    {
        var headers = context.Response.Headers;
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        headers["Referrer-Policy"] = "no-referrer";
        headers["Cross-Origin-Opener-Policy"] = "same-origin";
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
        headers["Content-Security-Policy"] =
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
        if (context.Request.Path.StartsWithSegments("/api") || context.Request.Path.StartsWithSegments("/auth"))
            headers["Cache-Control"] = "no-store";
        return next(context);
    }
}
