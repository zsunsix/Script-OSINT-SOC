using System.Globalization;
using System.Text.Json;
using VulnPlatform.Domain;

namespace VulnPlatform.Infrastructure.Catalog;

public sealed record CatalogCve(
    string CveId,
    string? Description,
    DateTimeOffset? PublishedAt,
    DateTimeOffset? LastModifiedAt,
    decimal? CvssScore,
    string? CvssVector,
    string? Severity,
    bool ExploitReference,
    IReadOnlyList<CatalogCpeMatch> Matches);

public sealed record CatalogCpeMatch(
    string Criteria,
    char Part,
    string Vendor,
    string Product,
    string Version,
    string? VersionStartIncluding,
    string? VersionStartExcluding,
    string? VersionEndIncluding,
    string? VersionEndExcluding);

public sealed record NvdPage(int StartIndex, int ResultsPerPage, int TotalResults, IReadOnlyList<CatalogCve> Cves);

public sealed record KevCatalogEntry(
    string CveId, string? VendorProject, string? Product, DateOnly? DateAdded, DateOnly? DueDate, bool KnownRansomware);

/// <summary>Parser da resposta da NVD CVE API 2.0 (https://nvd.nist.gov/developers/vulnerabilities).</summary>
public static class NvdParser
{
    // Preferência de métricas: CVSS v3.1 > v4.0 > v3.0 > v2. Dentro de cada versão, a "Primary" (NVD) primeiro.
    private static readonly string[] MetricKeys = ["cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"];

    public static NvdPage Parse(Stream json) => Parse(JsonDocument.Parse(json));

    public static NvdPage Parse(string json) => Parse(JsonDocument.Parse(json));

    private static NvdPage Parse(JsonDocument document)
    {
        using (document)
        {
            var root = document.RootElement;
            var cves = new List<CatalogCve>();
            if (root.TryGetProperty("vulnerabilities", out var vulnerabilities))
            {
                foreach (var item in vulnerabilities.EnumerateArray())
                {
                    if (item.TryGetProperty("cve", out var cve) && TryParseCve(cve, out var parsed))
                        cves.Add(parsed);
                }
            }

            return new NvdPage(
                Int(root, "startIndex"), Int(root, "resultsPerPage"), Int(root, "totalResults"), cves);
        }
    }

    private static bool TryParseCve(JsonElement cve, out CatalogCve parsed)
    {
        parsed = null!;
        var id = Str(cve, "id");
        if (string.IsNullOrWhiteSpace(id) || id.Length > 32)
            return false;

        // CVEs rejeitadas continuam no feed, mas não devem gerar achados.
        if (Str(cve, "vulnStatus") is "Rejected")
            return false;

        string? description = null;
        if (cve.TryGetProperty("descriptions", out var descriptions))
        {
            foreach (var entry in descriptions.EnumerateArray())
            {
                if (Str(entry, "lang") == "en")
                {
                    description = Str(entry, "value");
                    break;
                }
            }
        }

        var (score, vector, severity) = ParseMetrics(cve);

        var exploit = false;
        if (cve.TryGetProperty("references", out var references))
        {
            exploit = references.EnumerateArray().Any(reference =>
                reference.TryGetProperty("tags", out var tags)
                && tags.EnumerateArray().Any(tag => tag.GetString() == "Exploit"));
        }

        var matches = new List<CatalogCpeMatch>();
        var seen = new HashSet<CatalogCpeMatch>();
        if (cve.TryGetProperty("configurations", out var configurations))
        {
            foreach (var configuration in configurations.EnumerateArray())
            {
                if (!configuration.TryGetProperty("nodes", out var nodes))
                    continue;
                foreach (var node in nodes.EnumerateArray())
                {
                    if (!node.TryGetProperty("cpeMatch", out var cpeMatches))
                        continue;
                    foreach (var match in cpeMatches.EnumerateArray())
                    {
                        if (!match.TryGetProperty("vulnerable", out var vulnerable) || !vulnerable.GetBoolean())
                            continue;
                        var criteria = Str(match, "criteria");
                        if (criteria is null || criteria.Length > 512 || !Cpe.TryParse(criteria, out var name))
                            continue;
                        if (name.Vendor.Length > 200 || name.Product.Length > 200 || name.Version.Length > 100)
                            continue;

                        var parsedMatch = new CatalogCpeMatch(
                            criteria, name.Part, name.Vendor, name.Product, name.Version,
                            Bound(match, "versionStartIncluding"), Bound(match, "versionStartExcluding"),
                            Bound(match, "versionEndIncluding"), Bound(match, "versionEndExcluding"));
                        if (seen.Add(parsedMatch))
                            matches.Add(parsedMatch);
                    }
                }
            }
        }

        parsed = new CatalogCve(
            id, description, Date(cve, "published"), Date(cve, "lastModified"),
            score, vector, severity, exploit, matches);
        return true;
    }

    private static (decimal? Score, string? Vector, string? Severity) ParseMetrics(JsonElement cve)
    {
        if (!cve.TryGetProperty("metrics", out var metrics))
            return (null, null, null);

        foreach (var key in MetricKeys)
        {
            if (!metrics.TryGetProperty(key, out var list) || list.GetArrayLength() == 0)
                continue;

            var chosen = list.EnumerateArray().FirstOrDefault(metric => Str(metric, "type") == "Primary");
            if (chosen.ValueKind == JsonValueKind.Undefined)
                chosen = list[0];
            if (!chosen.TryGetProperty("cvssData", out var data))
                continue;

            decimal? score = data.TryGetProperty("baseScore", out var baseScore) && baseScore.TryGetDecimal(out var value)
                ? value
                : null;
            var severity = Str(data, "baseSeverity") ?? Str(chosen, "baseSeverity");
            var vector = Str(data, "vectorString");
            if (vector is { Length: > 200 })
                vector = null;
            return (score, vector, severity);
        }

        return (null, null, null);
    }

    public static IReadOnlyList<KevCatalogEntry> ParseKev(Stream json)
    {
        using var document = JsonDocument.Parse(json);
        var entries = new List<KevCatalogEntry>();
        if (!document.RootElement.TryGetProperty("vulnerabilities", out var vulnerabilities))
            return entries;

        foreach (var item in vulnerabilities.EnumerateArray())
        {
            var id = Str(item, "cveID");
            if (string.IsNullOrWhiteSpace(id) || id.Length > 32)
                continue;
            entries.Add(new KevCatalogEntry(
                id,
                Truncate(Str(item, "vendorProject"), 200),
                Truncate(Str(item, "product"), 200),
                DateOnlyValue(Str(item, "dateAdded")),
                DateOnlyValue(Str(item, "dueDate")),
                string.Equals(Str(item, "knownRansomwareCampaignUse"), "Known", StringComparison.OrdinalIgnoreCase)));
        }

        return entries;
    }

    private static string? Bound(JsonElement element, string name)
    {
        var value = Str(element, name);
        return string.IsNullOrWhiteSpace(value) || value.Length > 100 ? null : value;
    }

    private static string? Str(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static int Int(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.TryGetInt32(out var number) ? number : 0;

    private static DateTimeOffset? Date(JsonElement element, string name)
    {
        var value = Str(element, name);
        // NVD usa "2021-12-10T10:15:09.143" sem fuso; é UTC.
        return DateTime.TryParse(value, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date)
            ? new DateTimeOffset(date, TimeSpan.Zero)
            : null;
    }

    private static DateOnly? DateOnlyValue(string? value) =>
        DateOnly.TryParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)
            ? date
            : null;

    private static string? Truncate(string? value, int max) => value is null || value.Length <= max ? value : value[..max];
}
