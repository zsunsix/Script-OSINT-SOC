using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace VulnPlatform.Api.Controllers;

[ApiController]
[Route("auth")]
[EnableRateLimiting("auth")]
public sealed class AuthController(
    JwtSettings jwt, AdminSettings admin, RefreshTokenStore refreshTokens, IWebHostEnvironment environment)
    : ControllerBase
{
    public static readonly string[] Roles = ["Administrador", "Analista", "Visualizador"];

    /// <summary>Emite token local para testes. Existe somente em Development (404 nos demais ambientes).</summary>
    [AllowAnonymous]
    [HttpPost("dev/token")]
    public ActionResult<AuthResponse> DevToken([FromBody] DevTokenRequest request)
    {
        if (!environment.IsDevelopment())
            return NotFound();

        if (request.TenantId == Guid.Empty)
            return BadRequest("TenantId inválido.");
        if (!Roles.Contains(request.Role, StringComparer.Ordinal))
            return BadRequest("Role inválida.");

        return Ok(Issue(request.TenantId, request.Role, $"dev:{Guid.NewGuid():N}"));
    }

    /// <summary>Troca a chave de administrador (Admin:Key) por um token de Administrador.</summary>
    [AllowAnonymous]
    [HttpPost("admin")]
    [EnableRateLimiting("admin")]
    public async Task<ActionResult<AuthResponse>> Admin([FromBody] AdminLoginRequest request)
    {
        if (!admin.Enabled)
            return NotFound();

        if (!admin.Verify(request.Key))
        {
            // Atraso fixo para encarecer tentativa de força bruta (além do rate limit por IP).
            await Task.Delay(TimeSpan.FromSeconds(1));
            return Unauthorized();
        }

        return Ok(Issue(admin.TenantId, "Administrador", "admin"));
    }

    [AllowAnonymous]
    [HttpPost("refresh")]
    public ActionResult<AuthResponse> Refresh([FromBody] RefreshRequest request)
    {
        if (!refreshTokens.Rotate(request.RefreshToken, out var old))
            return Unauthorized();

        return Ok(Issue(old!.TenantId, old.Role, old.Subject));
    }

    [Authorize]
    [HttpGet("me")]
    public ActionResult<object> Me() => Ok(new
    {
        subject = User.FindFirst("sub")?.Value,
        tenantId = User.FindFirst(TenantClaims.TenantId)?.Value,
        roles = User.FindAll("role").Concat(User.FindAll("roles")).Select(claim => claim.Value).Distinct()
    });

    private AuthResponse Issue(Guid tenantId, string role, string subject)
    {
        var now = DateTime.UtcNow;
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = JwtSettings.Issuer,
            Audience = JwtSettings.Audience,
            Subject = new ClaimsIdentity(
            [
                new Claim(JwtRegisteredClaimNames.Sub, subject),
                new Claim(TenantClaims.TenantId, tenantId.ToString()),
                new Claim("role", role)
            ]),
            NotBefore = now,
            IssuedAt = now,
            Expires = now.AddMinutes(15),
            SigningCredentials = new SigningCredentials(jwt.SecurityKey, SecurityAlgorithms.HmacSha256)
        };

        return new AuthResponse(
            new JsonWebTokenHandler().CreateToken(descriptor),
            refreshTokens.Issue(tenantId, role, subject),
            900);
    }
}

public sealed record DevTokenRequest(Guid TenantId, string Role);
public sealed record RefreshRequest(string? RefreshToken);
public sealed record AdminLoginRequest(string? Key);
public sealed record AuthResponse(string AccessToken, string RefreshToken, int ExpiresIn);
