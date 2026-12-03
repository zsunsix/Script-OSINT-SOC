using VulnPlatform.Infrastructure.Catalog;

namespace VulnPlatform.Infrastructure.Tests;

public sealed class NvdParserTests
{
    private static Stream Fixture(string name) => File.OpenRead(Path.Combine(AppContext.BaseDirectory, "Fixtures", name));

    [Fact]
    public void ParsesPageMetadataAndSkipsRejected()
    {
        using var stream = Fixture("nvd_page.json");
        var page = NvdParser.Parse(stream);

        Assert.Equal(0, page.StartIndex);
        Assert.Equal(3, page.ResultsPerPage);
        Assert.Equal(3, page.TotalResults);
        Assert.Equal(["CVE-2021-44228", "CVE-2099-0001"], page.Cves.Select(cve => cve.CveId));
    }

    [Fact]
    public void ExtractsMetricsDescriptionExploitAndVulnerableMatches()
    {
        using var stream = Fixture("nvd_page.json");
        var log4shell = NvdParser.Parse(stream).Cves[0];

        Assert.Equal(10.0m, log4shell.CvssScore);
        Assert.Equal("CRITICAL", log4shell.Severity);
        Assert.StartsWith("CVSS:3.1/AV:N", log4shell.CvssVector);
        Assert.StartsWith("Apache Log4j2 JNDI", log4shell.Description);
        Assert.True(log4shell.ExploitReference);
        Assert.Equal(new DateTimeOffset(2021, 12, 10, 10, 15, 9, 143, TimeSpan.Zero), log4shell.PublishedAt);

        // Duplicata removida e entrada não vulnerável (plataforma) ignorada.
        Assert.Equal(2, log4shell.Matches.Count);
        var range = log4shell.Matches[0];
        Assert.Equal(("apache", "log4j", "*", "2.13.0", "2.15.0"),
            (range.Vendor, range.Product, range.Version, range.VersionStartIncluding, range.VersionEndExcluding));
        Assert.Equal("2.0", log4shell.Matches[1].Version);
    }

    [Fact]
    public void CveWithoutMetricsHasNullScore()
    {
        using var stream = Fixture("nvd_page.json");
        var cve = NvdParser.Parse(stream).Cves[1];
        Assert.Null(cve.CvssScore);
        Assert.Null(cve.CvssVector);
        Assert.Empty(cve.Matches);
        Assert.False(cve.ExploitReference);
    }

    [Fact]
    public void ParsesKev()
    {
        using var stream = Fixture("kev.json");
        var entries = NvdParser.ParseKev(stream);
        Assert.Equal(2, entries.Count);
        Assert.True(entries[0].KnownRansomware);
        Assert.False(entries[1].KnownRansomware);
        Assert.Equal(new DateOnly(2021, 12, 10), entries[0].DateAdded);
    }
}
