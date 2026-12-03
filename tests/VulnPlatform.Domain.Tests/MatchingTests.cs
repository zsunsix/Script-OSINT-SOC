namespace VulnPlatform.Domain.Tests;

public sealed class VersionComparerTests
{
    [Theory]
    [InlineData("2.4.49", "2.4.49", 0)]
    [InlineData("2.4", "2.4.0", 0)]
    [InlineData("2.4.9", "2.4.49", -1)]
    [InlineData("2.14.1", "2.15.0", -1)]
    [InlineData("2.0-beta9", "2.0", -1)]
    [InlineData("2.0-rc1", "2.0-beta9", 1)]
    [InlineData("1.1.1k", "1.1.1j", 1)]
    [InlineData("10.0", "9.9", 1)]
    [InlineData("2.4.010", "2.4.9", 1)]
    public void ComparesLikeNvdRanges(string left, string right, int expectedSign)
    {
        Assert.Equal(expectedSign, Math.Sign(VersionComparer.Instance.Compare(left, right)));
        Assert.Equal(-expectedSign, Math.Sign(VersionComparer.Instance.Compare(right, left)));
    }
}

public sealed class CpeTests
{
    [Theory]
    [InlineData("Apache", "apache")]
    [InlineData("HTTP Server", "http_server")]
    [InlineData("  Log4j  ", "log4j")]
    [InlineData("Microsoft   SQL  Server", "microsoft_sql_server")]
    public void NormalizesLikeNvd(string input, string expected) => Assert.Equal(expected, Cpe.Normalize(input));

    [Fact]
    public void ParsesFormattedStringWithEscapes()
    {
        Assert.True(Cpe.TryParse(@"cpe:2.3:a:foo\:bar:product:1.0:*:*:*:*:*:*:*", out var name));
        Assert.Equal('a', name.Part);
        Assert.Equal("foo:bar", name.Vendor);
        Assert.Equal("product", name.Product);
        Assert.Equal("1.0", name.Version);
        Assert.Equal("*", name.Update);
    }

    [Theory]
    [InlineData("")]
    [InlineData("cpe:/a:apache:http_server:2.4.49")]
    [InlineData("cpe:2.3:a:apache")]
    public void RejectsInvalidCriteria(string criteria) => Assert.False(Cpe.TryParse(criteria, out _));
}

public sealed class CpeMatchTests
{
    private static CpeMatch Range(string? si = null, string? se = null, string? ei = null, string? ee = null) =>
        new("CVE-X", "apache", "log4j", "*", si, se, ei, ee);

    [Fact]
    public void ExactVersion()
    {
        var match = new CpeMatch("CVE-2021-41773", "apache", "http_server", "2.4.49", null, null, null, null);
        Assert.True(match.Matches("2.4.49"));
        Assert.False(match.Matches("2.4.50"));
    }

    [Theory]
    [InlineData("2.14.1", true)]
    [InlineData("2.13.0", true)]
    [InlineData("2.15.0", false)]
    [InlineData("2.12.9", false)]
    public void HalfOpenRange(string version, bool expected) =>
        Assert.Equal(expected, Range(si: "2.13.0", ee: "2.15.0").Matches(version));

    [Fact]
    public void ExclusiveStartAndInclusiveEnd()
    {
        var match = Range(se: "1.0", ei: "1.5");
        Assert.False(match.Matches("1.0"));
        Assert.True(match.Matches("1.0.1"));
        Assert.True(match.Matches("1.5"));
        Assert.False(match.Matches("1.5.1"));
    }

    [Fact]
    public void WildcardWithoutBoundsMatchesEverythingButNaDoesNot()
    {
        Assert.True(Range().Matches("0.0.1"));
        Assert.False(new CpeMatch("CVE-X", "a", "b", "-", null, null, null, null).Matches("1.0"));
        Assert.False(Range().Matches(""));
    }
}

public sealed class RiskCalculatorTests
{
    private const string NetworkVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";

    [Fact]
    public void MaxInputsYield100()
    {
        var result = RiskCalculator.Calculate(new RiskInput(10m, NetworkVector, true, true, true, 5, true));
        Assert.Equal(100, result.Total);
        Assert.False(result.FloorApplied);
    }

    [Fact]
    public void WeightsMatchDocumentation()
    {
        var result = RiskCalculator.Calculate(new RiskInput(7.5m, NetworkVector, true, true, true, 5, true));
        Assert.Equal(22.5m, result.Cvss);
        Assert.Equal(15m, result.Kev);
        Assert.Equal(15m, result.Exposure);
        Assert.Equal(15m, result.Criticality);
        Assert.Equal(10m, result.Exploit);
        Assert.Equal(8m, result.DataSensitivity);
        Assert.Equal(7m, result.Ease);
        Assert.Equal(93, result.Total);
    }

    [Fact]
    public void KevExposedCriticalAssetHasFloor()
    {
        var result = RiskCalculator.Calculate(new RiskInput(2.0m, "AV:L/AC:H/PR:H/UI:R", true, false, true, 4, false));
        Assert.True(result.FloorApplied);
        Assert.Equal(RiskCalculator.KevExposedCriticalFloor, result.Total);
    }

    [Fact]
    public void LowRiskWithoutContext()
    {
        var result = RiskCalculator.Calculate(new RiskInput(null, null, false, false, false, 1, false));
        Assert.Equal(3, result.Total); // só criticidade mínima (1/5 * 15)
    }

    [Theory]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 7)]
    [InlineData("CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H", 3)]
    [InlineData("AV:N/AC:L/Au:N/C:P/I:P/A:P", 6)]
    [InlineData(null, 0)]
    public void EaseFromVector(string? vector, int expected) => Assert.Equal(expected, RiskCalculator.Ease(vector));
}
