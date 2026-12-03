namespace VulnPlatform.Domain;

public sealed record RiskInput(
    decimal? CvssScore,
    string? CvssVector,
    bool InKev,
    bool ExploitAvailable,
    bool InternetExposed,
    int AssetCriticality,
    bool DataSensitive);

public sealed record RiskBreakdown(
    decimal Cvss,
    decimal Kev,
    decimal Exposure,
    decimal Criticality,
    decimal Exploit,
    decimal DataSensitivity,
    decimal Ease,
    bool FloorApplied,
    int Total);

/// <summary>
/// Pontuação de risco 0–100. Pesos: CVSS 30, KEV 15, exposição à internet 15, criticidade do ativo 15,
/// exploit público 10, dados sensíveis 8, facilidade de exploração (vetor CVSS) 7.
/// Piso de 81 quando a CVE está no KEV, o ativo está exposto e a criticidade é ≥ 4.
/// </summary>
public static class RiskCalculator
{
    public const int KevExposedCriticalFloor = 81;

    public static RiskBreakdown Calculate(RiskInput input)
    {
        var cvss = Math.Clamp(input.CvssScore ?? 0m, 0m, 10m) / 10m * 30m;
        var kev = input.InKev ? 15m : 0m;
        var exposure = input.InternetExposed ? 15m : 0m;
        var criticality = Math.Clamp(input.AssetCriticality, 1, 5) / 5m * 15m;
        var exploit = input.ExploitAvailable || input.InKev ? 10m : 0m;
        var data = input.DataSensitive ? 8m : 0m;
        var ease = Ease(input.CvssVector);

        var total = (int)Math.Round(cvss + kev + exposure + criticality + exploit + data + ease, MidpointRounding.AwayFromZero);
        var floor = input.InKev && input.InternetExposed && input.AssetCriticality >= 4 && total < KevExposedCriticalFloor;
        if (floor)
            total = KevExposedCriticalFloor;

        return new RiskBreakdown(
            Math.Round(cvss, 2), kev, exposure, Math.Round(criticality, 2), exploit, data, ease, floor,
            Math.Clamp(total, 0, 100));
    }

    /// <summary>Até 7 pontos: AV:N (3), AC:L (2), PR:N (1), UI:N (1). Vetores v2 usam Au:N no lugar de PR.</summary>
    public static decimal Ease(string? vector)
    {
        if (string.IsNullOrWhiteSpace(vector))
            return 0m;

        var metrics = vector.Split('/')
            .Select(part => part.Split(':', 2))
            .Where(pair => pair.Length == 2)
            .GroupBy(pair => pair[0], StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.First()[1], StringComparer.OrdinalIgnoreCase);

        var score = 0m;
        if (metrics.TryGetValue("AV", out var av) && av == "N") score += 3;
        if (metrics.TryGetValue("AC", out var ac) && ac == "L") score += 2;
        if ((metrics.TryGetValue("PR", out var pr) && pr == "N") || (metrics.TryGetValue("Au", out var au) && au == "N")) score += 1;
        if (metrics.TryGetValue("UI", out var ui) && ui == "N") score += 1;
        return score;
    }
}
