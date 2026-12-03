using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace VulnPlatform.Api.Controllers;

/// <summary>Base para endpoints multi-tenant: o tenant vem exclusivamente do token (claim "tid").</summary>
[ApiController]
[Authorize]
public abstract class TenantControllerBase : ControllerBase
{
    protected bool TryTenantId(out Guid tenantId) => User.TryGetTenantId(out tenantId);
}
