namespace VulnPlatform.Domain;

/// <summary>Uma entrada "cpeMatch" vulnerável de uma CVE, já decomposta.</summary>
public sealed record CpeMatch(
    string CveId,
    string Vendor,
    string Product,
    string Version,
    string? VersionStartIncluding,
    string? VersionStartExcluding,
    string? VersionEndIncluding,
    string? VersionEndExcluding)
{
    /// <summary>Verifica se a versão instalada está coberta por esta entrada.</summary>
    public bool Matches(string installedVersion)
    {
        if (string.IsNullOrWhiteSpace(installedVersion))
            return false;

        var comparer = VersionComparer.Instance;
        // "-" = NA (não se aplica) no CPE: não dá para comparar versões.
        if (Version == "-")
            return false;

        if (Version != "*")
            return comparer.Compare(installedVersion, Version) == 0;

        if (VersionStartIncluding is not null && comparer.Compare(installedVersion, VersionStartIncluding) < 0)
            return false;
        if (VersionStartExcluding is not null && comparer.Compare(installedVersion, VersionStartExcluding) <= 0)
            return false;
        if (VersionEndIncluding is not null && comparer.Compare(installedVersion, VersionEndIncluding) > 0)
            return false;
        if (VersionEndExcluding is not null && comparer.Compare(installedVersion, VersionEndExcluding) >= 0)
            return false;

        // "*" sem limites significa "todas as versões".
        return true;
    }
}
