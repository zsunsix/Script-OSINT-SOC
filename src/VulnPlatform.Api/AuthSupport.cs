using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace VulnPlatform.Api;

public sealed class RefreshTokenStore
{
    private readonly ConcurrentDictionary<string, RefreshTokenRecord> tokens = new();

    public string Issue(Guid tenantId, string role, string subject)
    {
        var raw = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var hash = Hash(raw);
        var record = new RefreshTokenRecord(tenantId, role, subject, DateTimeOffset.UtcNow.AddDays(7));
        tokens[hash] = record;
        return raw;
    }

    public bool Rotate(string rawToken, out RefreshTokenRecord? record)
    {
        var oldHash = Hash(rawToken);
        if (!tokens.TryRemove(oldHash, out record) || record.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            record = null;
            return false;
        }

        return true;
    }

    private static string Hash(string value)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexString(bytes);
    }
}

public sealed record RefreshTokenRecord(Guid TenantId, string Role, string Subject, DateTimeOffset ExpiresAt);
