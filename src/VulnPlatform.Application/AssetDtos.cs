namespace VulnPlatform.Application;

public sealed record AssetRequest(
    string Name,
    string? HostName,
    string? IpAddress,
    string? OperatingSystem,
    string? Owner,
    int Criticality,
    bool InternetExposed,
    bool DataSensitive);
