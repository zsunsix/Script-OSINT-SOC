using VulnPlatform.Api.Controllers;

namespace VulnPlatform.Infrastructure.Tests;

public sealed class CsvImportTests
{
    private const string Header = "name,hostname,ipaddress,operatingsystem,owner,criticality,internetexposed,datasensitive";
    private static readonly Guid Tenant = Guid.NewGuid();

    [Fact]
    public void ParsesValidRowsWithQuotesAndPortugueseBooleans()
    {
        var (assets, errors) = AssetsController.ParseCsv(
            $"{Header}\nServidor 01,srv-01,192.0.2.10,Linux,Infra,4,false,sim\n\"Servidor, 02\",,,,,1,yes,não\n", Tenant);

        Assert.Empty(errors);
        Assert.Equal(2, assets.Count);
        Assert.Equal("Servidor, 02", assets[1].Name);
        Assert.True(assets[0].DataSensitive);
        Assert.True(assets[1].InternetExposed);
        Assert.Null(assets[1].HostName);
        Assert.All(assets, asset => Assert.Equal(Tenant, asset.TenantId));
    }

    [Fact]
    public void ColumnOrderIsFlexible()
    {
        var (assets, errors) = AssetsController.ParseCsv(
            "criticality,name,hostname,ipaddress,operatingsystem,owner,internetexposed,datasensitive\n5,Db,,,,,0,1\n", Tenant);
        Assert.Empty(errors);
        Assert.Equal(5, assets.Single().Criticality);
    }

    [Theory]
    [InlineData("")]
    [InlineData("name,hostname\nx,y")]
    [InlineData(Header + "\n")]
    [InlineData(Header + "\nA,,,,,6,true,true")]
    [InlineData(Header + "\nA,,,,,3,talvez,true")]
    [InlineData(Header + "\nA,,,,3,true,true")]
    public void RejectsInvalidInput(string csv)
    {
        var (_, errors) = AssetsController.ParseCsv(csv, Tenant);
        Assert.NotEmpty(errors);
    }

    [Fact]
    public void RejectsMoreThanMaxRows()
    {
        var rows = string.Join('\n', Enumerable.Range(0, AssetsController.MaxImportRows + 1).Select(i => $"A{i},,,,,1,0,0"));
        var (assets, errors) = AssetsController.ParseCsv($"{Header}\n{rows}", Tenant);
        Assert.Empty(assets);
        Assert.Single(errors);
    }

    [Theory]
    [InlineData("SIM", true)]
    [InlineData("Nao", false)]
    [InlineData("1", true)]
    [InlineData("0", false)]
    public void Booleans(string value, bool expected)
    {
        Assert.True(AssetsController.TryBool(value, out var result));
        Assert.Equal(expected, result);
    }
}
