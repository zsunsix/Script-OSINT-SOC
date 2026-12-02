using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;

namespace VulnPlatform.Api.Controllers;

[ApiController]
[Route("auth")]
public sealed class AuthController(IConfiguration configuration, RefreshTokenStore refreshTokens) : ControllerBase
{
    [AllowAnonymous]
    [HttpPost("dev/token")]
    public ActionResult<AuthResponse> DevToken([FromBody] DevTokenRequest request)
    {
        if (!HttpContext.RequestServices.GetRequiredService<IWebHostEnvironment>().IsDevelopment())
            return NotFound();

        var roles = new[] { "Administrador", "Analista", "Visualizador" };
        if (!roles.Contains(request.Role, StringComparer.Ordinal))
            return BadRequest("Role inválida.");

        return Ok(Issue(request.TenantId, request.Role, $"dev:{Guid.NewGuid():N}"));
    }

    [AllowAnonymous]
    [HttpPost("refresh")]
    public ActionResult<AuthResponse> Refresh([FromBody] RefreshRequest request)
    {
        if (!refreshTokens.Rotate(request.RefreshToken, out var old))
            return Unauthorized();

        return Ok(Issue(old!.TenantId, old.Role, old.Subject));
    }

    [AllowAnonymous]
    [HttpPost("mfa/verify")]
    public ActionResult<AuthResponse> VerifyMfa([FromBody] MfaVerifyRequest request)
    {
        if (!Totp.Verify(request.Secret, request.Code))
            return Unauthorized();

        return Ok(Issue(request.TenantId, request.Role, request.Subject));
    }

    [AllowAnonymous]
    [HttpPost("mfa/enroll")]
    public ActionResult<MfaEnrollment> EnrollMfa([FromBody] MfaEnrollRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.AccountName))
            return BadRequest("AccountName é obrigatório.");

        var secretBytes = RandomNumberGenerator.GetBytes(20);
        var secret = EncodeBase32(secretBytes);
        var issuer = Uri.EscapeDataString(configuration["Application:Name"] ?? "VulnPlatform");
        var account = Uri.EscapeDataString(request.AccountName);
        var uri = $"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&digits=6&period=30";
        return Ok(new MfaEnrollment(secret, uri));
    }

    private AuthResponse Issue(Guid tenantId, string role, string subject)
    {
        var signingKey = configuration["Jwt:SigningKey"]
            ?? "development-only-key-change-before-deploy";
        var now = DateTime.UtcNow;
        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, subject),
            new Claim("tid", tenantId.ToString()),
            new Claim(ClaimTypes.Role, role)
        };

        var credentials = new SigningCredentials(
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(signingKey)),
            SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(
            issuer: "VulnPlatform",
            audience: "VulnPlatform.Api",
            claims: claims,
            notBefore: now,
            expires: now.AddMinutes(15),
            signingCredentials: credentials);

        return new AuthResponse(
            new JwtSecurityTokenHandler().WriteToken(token),
            refreshTokens.Issue(tenantId, role, subject),
            900);
    }

    private static string EncodeBase32(ReadOnlySpan<byte> bytes)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var result = new StringBuilder((bytes.Length + 4) / 5 * 8);
        var buffer = 0;
        var bits = 0;

        foreach (var value in bytes)
        {
            buffer = (buffer << 8) | value;
            bits += 8;
            while (bits >= 5)
            {
                result.Append(alphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }

        if (bits > 0)
            result.Append(alphabet[(buffer << (5 - bits)) & 31]);

        return result.ToString();
    }
}

public sealed record DevTokenRequest(Guid TenantId, string Role);
public sealed record RefreshRequest(string RefreshToken);
public sealed record MfaVerifyRequest(Guid TenantId, string Role, string Subject, string Secret, string Code);
public sealed record MfaEnrollRequest(string AccountName);
public sealed record MfaEnrollment(string Secret, string ProvisioningUri);
public sealed record AuthResponse(string AccessToken, string RefreshToken, int ExpiresIn);
